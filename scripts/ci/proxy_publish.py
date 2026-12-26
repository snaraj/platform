"""Publish one signed proxy candidate per protected release attempt."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

_spec = importlib.util.spec_from_file_location("proxy_release", Path(__file__).with_name("platform_release_tip.py"))
T = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = T
_spec.loader.exec_module(T)
require = T.require
REPO = T.E.NEW_REPOSITORY
WORKFLOW = ".github/workflows/proxy-image.yml"
IDENTITY = f"{REPO}/{WORKFLOW}@{T.C.PROTECTED_REF}"
IMAGE = "ghcr.io/snaraj/platform-obsync-proxy"
INPUTS = ("scripts/proxy", "scripts/ci/proxy_publish.py", WORKFLOW)
OCI = "application/vnd.oci.image."


def eligible(api, env, event, root, source):
    expected = dict(API_URL=T.API_ROOT, REPOSITORY=REPO, REPOSITORY_ID=str(T.E.REPOSITORY_ID),
                    WORKFLOW_REF=IDENTITY, WORKFLOW_SHA=source, REF=T.C.PROTECTED_REF,
                    REF_PROTECTED="true", ACTOR="snaraj", TRIGGERING_ACTOR="snaraj")
    require(all(env["GITHUB_" + key] == value for key, value in expected.items()), "foreign workflow")
    require(event["repository"]["visibility"] == "public" and
            event["repository"]["id"] == T.E.REPOSITORY_ID, "foreign repository")
    require(T.git(root, "rev-parse", "HEAD") == source == T.main_tip(api), "stale source")
    if env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        require(event["inputs"]["source"] == source, "wrong dispatch revision")
        return True
    require(env["GITHUB_EVENT_NAME"] == "workflow_run", "unexpected trigger")
    run = event["workflow_run"]
    require(run["head_repository"]["id"] == T.E.REPOSITORY_ID and run["head_sha"] == source
            and run["head_branch"] == "main" and run["path"] in (
                T.E.PUBLISHER_WORKFLOW, T.E.PUBLISHER_WORKFLOW + "@" + T.C.PROTECTED_REF)
            and run["event"] in T.E.TIP_PUBLISHER_EVENTS and run["conclusion"] == "success",
            "foreign release run")
    path = f"/actions/runs/{T.positive(run['id'])}/attempts/{T.positive(run['run_attempt'])}/jobs?per_page=100"
    jobs = api.json("GET", path)
    require(len(jobs["jobs"]) == jobs["total_count"], "incomplete job list")
    states = [job["conclusion"] for job in jobs["jobs"] if job["name"] == "publish"]
    require(states in (["skipped"], ["success"]), "ambiguous publication")
    return states == ["success"]


def digest(value):
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", value) is not None, "invalid digest")
    return value


def command(*argv):
    return subprocess.check_output(argv, timeout=240)


def platforms(index, *layout):
    raw = command("oras", "manifest", "fetch", *layout)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == index, "index bytes differ")
    obj = json.loads(raw)
    require(obj["schemaVersion"] == 2 and obj["mediaType"] == OCI + "index.v1+json", "invalid index")
    images, subjects, seen = {}, {}, set()
    for desc in obj["manifests"]:
        key, platform = digest(desc["digest"]), desc["platform"]
        require(key not in seen and desc["mediaType"] == OCI + "manifest.v1+json", "invalid descriptor")
        seen.add(key)
        if platform == {"os": "unknown", "architecture": "unknown"}:
            annotations = desc["annotations"]
            require(annotations["vnd.docker.reference.type"] == "attestation-manifest", "foreign artifact")
            target = digest(annotations["vnd.docker.reference.digest"])
            require(target not in subjects, "duplicate attestation")
            subjects[target] = key
        else:
            arch = platform["architecture"]
            require(platform["os"] == "linux" and arch not in images, "invalid platform")
            images[arch] = key
    require(set(images) == {"amd64", "arm64"} and sorted(images.values()) == sorted(subjects),
            "expected one attested image per platform")
    return images, subjects


def read_record(key, *, blob=False):
    ref = IMAGE + "@" + digest(key)
    raw = (command("oras", "blob", "fetch", "--output", "-", ref) if blob
           else command("oras", "manifest", "fetch", ref))
    require("sha256:" + hashlib.sha256(raw).hexdigest() == key, "provenance bytes differ")
    return json.loads(raw)


def verify_subjects(subjects, images, destination):
    package = "pkg:docker/" + destination.replace(":", "@") + "?platform=linux%2F"
    for arch, target in images.items():
        record = subjects[target]
        manifest = read_record(record)
        require(manifest.get("subject", {}).get("digest") == target and len(manifest["layers"]) == 1,
                "unbound attestation manifest")
        layer = manifest["layers"][0]
        require(layer["mediaType"] == "application/vnd.in-toto+json", "unexpected provenance format")
        statement = read_record(layer["digest"], blob=True)
        names = statement.get("subject", [])
        require(statement.get("_type") == "https://in-toto.io/Statement/v1"
                and statement.get("predicateType") == "https://slsa.dev/provenance/v1"
                and statement.get("predicate") and len(names) == 1
                and names[0].get("name") == package + arch
                and names[0].get("digest") == {"sha256": target[7:]}, "unbound provenance statement")


def verify_configs(images, source, *layout):
    for arch in images:
        cfg = json.loads(command("oras", "manifest", "fetch-config", "--platform", "linux/" + arch, *layout))
        labels = cfg["config"]["Labels"]
        require((cfg["os"], cfg["architecture"], cfg["config"]["User"]) == ("linux", arch, "101:101")
                and labels["org.opencontainers.image.source"] == "https://github.com/" + REPO
                and labels["org.opencontainers.image.revision"] == source, "foreign runtime config")


def publish(phase, api, source, tag, env):
    destination = f"{IMAGE}:sha-{source}-{tag}"
    if phase == "upload":
        temp = Path(env["RUNNER_TEMP"])
        index = digest(json.loads((temp / "build.json").read_bytes())["containerimage.digest"])
        archive = f"{temp}/proxy.tar@{index}"
        local, _ = platforms(index, "--oci-layout", archive)
        verify_configs(local, source, "--oci-layout", archive)
        require(T.main_tip(api) == source, "superseded before upload")
        command("oras", "cp", "--from-oci-layout", archive, destination)
    else:
        index = digest(env["INDEX_DIGEST"])
    images, subjects = platforms(index, destination)
    if phase == "upload":
        return f"digest={index}\nattempt={env['GITHUB_RUN_ATTEMPT']}"
    pin = IMAGE + "@" + index
    verify_configs(images, source, pin)
    verify_subjects(subjects, images, destination)
    require(T.main_tip(api) == source, "superseded before signing")
    command("cosign", "sign", "--yes", pin)
    command("cosign", "verify", "--certificate-identity", "https://github.com/" + IDENTITY,
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--certificate-github-workflow-sha", source, "--certificate-github-workflow-trigger",
            env["GITHUB_EVENT_NAME"], pin)
    require(T.main_tip(api) == source and platforms(index, destination) == (images, subjects), "candidate changed")
    T.log(f"PROXY_IMAGE_PIN={pin} source={source} amd64={images['amd64']} arm64={images['arm64']}")
    return "verified=true"


def execute(phase, api, env, event, root):
    require(phase in ("admit", "upload", "sign"), "unknown phase")
    source = T.C.require_sha(env["GITHUB_SHA"], "source")
    if not eligible(api, env, event, root, source):
        require(phase == "admit", "no release published")
        return "publish=false"
    previous, latest = T.C._platform_tag_boundaries(root)[-2:]
    require(latest.source_sha == source and T.E.identity(latest.tag)["version"] == 5, "unreleased tip")
    if env["GITHUB_EVENT_NAME"] == "workflow_run":
        changed = T.git(root, "diff", "--name-only", previous.source_sha, source, "--", *INPUTS)
        if not changed:
            require(phase == "admit", "unchanged inputs")
            return "publish=false"
    if phase == "admit":
        return "publish=true"
    commit = api.json("GET", f"/commits/{source}")
    require(commit["sha"] == source and commit["commit"]["verification"]["verified"] is True, "unsigned tip")
    require(T.prove_ci(api, source)[0] == "ok", "missing successful main checks")
    T.prove_published(root, api, latest, previous)
    run, current = env["GITHUB_RUN_ID"], env["GITHUB_RUN_ATTEMPT"]
    # A retry of signing alone must verify the original build's unique tag.
    build = env["BUILD_ATTEMPT"] if phase == "sign" else current
    require(all(re.fullmatch("[1-9][0-9]*", part) for part in (run, current, build))
            and int(build) <= int(current), "invalid run identity")
    with tempfile.TemporaryDirectory() as private:
        os.environ["DOCKER_CONFIG"] = private
        subprocess.run(["oras", "login", "ghcr.io", "--username", "snaraj", "--password-stdin"],
                       input=api.token.encode(), check=True, timeout=60)
        return publish(phase, api, source, f"{run}-{build}", env)


if __name__ == "__main__":
    client = T.Api(os.environ.pop("GH_TOKEN"), T.ADMIT_BUDGET)
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    result = execute(sys.argv[1], client, os.environ, payload, Path.cwd())
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(result, file=output)
