"""Exercise the candidate publisher without registry, signing or GitHub access."""
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("proxy_publish", ROOT / "scripts/ci/proxy_publish.py")
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
SOURCE = "a" * 40


def index():
    descriptors = []
    for i, arch in enumerate(("amd64", "arm64")):
        image = {"mediaType": P.OCI + "manifest.v1+json", "digest": "sha256:" + str(i) * 64,
                 "platform": {"os": "linux", "architecture": arch}}
        proof = dict(image, digest="sha256:" + str(i + 2) * 64,
                     platform={"os": "unknown", "architecture": "unknown"},
                     annotations={"vnd.docker.reference.type": "attestation-manifest",
                                  "vnd.docker.reference.digest": image["digest"]})
        descriptors.extend([image, proof])
    return {"schemaVersion": 2, "mediaType": P.OCI + "index.v1+json", "manifests": descriptors}


def encode(doc):
    raw = json.dumps(doc).encode()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


class Publisher(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ))
        self.records = {}
        self.build_records()
        (self.temp / "build.json").write_text(json.dumps({"containerimage.digest": self.digest}))
        self.env = dict(GITHUB_API_URL=P.T.API_ROOT, GITHUB_REPOSITORY="snaraj/platform",
                        GITHUB_REPOSITORY_ID=str(P.T.E.REPOSITORY_ID), GITHUB_SHA=SOURCE,
                        GITHUB_REF="refs/heads/main", GITHUB_REF_PROTECTED="true", GITHUB_ACTOR="snaraj",
                        GITHUB_TRIGGERING_ACTOR="snaraj", GITHUB_WORKFLOW_REF=P.IDENTITY,
                        GITHUB_WORKFLOW_SHA=SOURCE, GITHUB_EVENT_NAME="workflow_run",
                        GITHUB_RUN_ID="300", GITHUB_RUN_ATTEMPT="2", BUILD_ATTEMPT="2", INDEX_DIGEST=self.digest,
                        RUNNER_TEMP=str(self.temp))
        repo = dict(id=P.T.E.REPOSITORY_ID, visibility="public")
        self.event = dict(repository=repo, workflow_run=dict(
            id=100, run_attempt=1, head_repository=repo, head_sha=SOURCE, head_branch="main",
            path=".github/workflows/platform-release.yml", event="workflow_run", conclusion="success"))
        self.jobs = [dict(name="publish", conclusion="success")]
        self.commit = {"sha": SOURCE, "commit": {"verification": {"verified": True}}}
        self.api = Mock(token="")
        self.api.json.side_effect = lambda method, path: (
            self.commit if path.startswith("/commits/") else dict(total_count=1, jobs=self.jobs))
        self.tip = self.enterContext(patch.object(P.T, "main_tip", return_value=SOURCE))
        self.git = self.enterContext(patch.object(P.T, "git", return_value=SOURCE))
        self.latest = SimpleNamespace(tag="v0.1.121", source_sha=SOURCE)
        self.enterContext(patch.object(P.T.C, "_platform_tag_boundaries",
                                       return_value=[SimpleNamespace(source_sha="b" * 40), self.latest]))
        self.ci = self.enterContext(patch.object(P.T, "prove_ci", return_value=("ok", 1, 1)))
        self.release = self.enterContext(patch.object(P.T, "prove_published"))
        self.login = self.enterContext(patch.object(P.subprocess, "run"))
        self.labels = {"org.opencontainers.image.source": "https://github.com/snaraj/platform",
                       "org.opencontainers.image.revision": SOURCE}
        self.command = self.enterContext(patch.object(P, "command", side_effect=self.response))
        self.log = self.enterContext(patch.object(P.T, "log"))

    def build_records(self, defect=None):
        obj = index()
        pairs = iter(obj["manifests"])
        for image, proof in zip(pairs, pairs, strict=True):
            target = image["digest"]
            arch = image["platform"]["architecture"]
            package = f"pkg:docker/ghcr.io/snaraj/platform-obsync-proxy@sha-{SOURCE}-300-2?platform=linux%2F{arch}"
            name = {"name": package, "digest": {"sha256": target[7:]}}
            if defect == "arm64 name" and arch == "arm64":
                name["name"] = package.replace("snaraj/", "other/")
            if defect == "stale tag":
                name["name"] = package.replace("-300-2", "-300-1")
            if defect == "wrong arch" and arch == "arm64":
                name["name"] = package.replace("arm64", "amd64")
            statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [name],
                         "predicateType": "https://slsa.dev/provenance/v1", "predicate": {"buildDefinition": {}}}
            if defect == "empty":
                statement["subject"] = []
            if defect == "missing":
                del statement["subject"]
            if defect == "swapped":
                name["digest"]["sha256"] = obj["manifests"][2]["digest"][7:]
            raw, blob = encode(statement)
            self.records[blob] = raw if defect != "layer bytes" else raw + b" "
            parent = obj["manifests"][2]["digest"] if defect == "wrong parent" else target
            raw, record = encode({"subject": {"digest": parent},
                                  "layers": [{"mediaType": "application/vnd.in-toto+json", "digest": blob}]})
            self.records[record] = raw if defect != "manifest bytes" else raw + b" "
            proof["digest"] = record
        self.raw, self.digest = encode(obj)

    def response(self, *argv):
        if argv[-1].startswith(P.IMAGE + "@") and argv[2] == "fetch":
            return self.records[argv[-1].split("@")[1]]
        if argv[:3] == ("oras", "manifest", "fetch-config"):
            return json.dumps({"os": "linux", "architecture": argv[4].split("/")[1],
                               "config": {"Labels": self.labels, "User": "101:101"}})
        return self.raw

    def execute(self, phase="admit"):
        return P.execute(phase, self.api, self.env, self.event, self.temp)

    def test_release_interval_and_dispatch(self):
        self.assertEqual(self.execute(), "publish=true")
        self.assertEqual(self.git.call_args.args[1:], ("diff", "--name-only", "b"*40, SOURCE,
                                                      "--", *P.INPUTS))
        with patch.dict(self.event["workflow_run"], path=P.T.E.PUBLISHER_WORKFLOW + "@refs/heads/main"):
            self.assertEqual(self.execute(), "publish=true")
        with patch.dict(self.event["workflow_run"], path=P.T.E.PUBLISHER_WORKFLOW + "@refs/heads/other"):
            self.assertRaises(P.T.Refusal, self.execute)
        self.jobs[0]["conclusion"] = "skipped"
        self.assertEqual(self.execute(), "publish=false")
        self.jobs[0]["conclusion"] = "success"
        self.git.side_effect = lambda _, op, *args: SOURCE if op == "rev-parse" else ""
        self.assertEqual(self.execute(), "publish=false")
        self.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        self.event["inputs"] = {"source": SOURCE}
        self.assertEqual(self.execute(), "publish=true")
        self.event["inputs"]["source"] = "b" * 40
        self.assertRaises(P.T.Refusal, self.execute)
        self.login.assert_not_called()

    def test_foreign_and_unreleased(self):
        for key in self.env:
            if key.startswith("GITHUB_") and "RUN_" not in key:
                with self.subTest(key=key), patch.dict(self.env, {key: "foreign"}):
                    self.assertRaises(P.T.C.ContractError, self.execute)
        for key in ("path", "head_branch", "head_sha", "conclusion", "event"):
            with self.subTest(key=key), patch.dict(self.event["workflow_run"], {key: "foreign"}):
                self.assertRaises(P.T.Refusal, self.execute)
        self.latest.source_sha = "b" * 40
        self.assertRaises(P.T.Refusal, self.execute, "sign")
        self.login.assert_not_called()

    def test_requires_proven_tip_before_writes(self):
        for phase in ("upload", "sign"):
            with patch.dict(self.commit["commit"]["verification"], verified=False):
                self.assertRaises(P.T.Refusal, self.execute, phase)
            self.ci.return_value = ("red",)
            self.assertRaises(P.T.Refusal, self.execute, phase)
            self.ci.return_value = ("ok", 1, 1)
            self.release.side_effect = P.T.Refusal("invalid signed release")
            self.assertRaises(P.T.Refusal, self.execute, phase)
            self.release.side_effect = None
        self.login.assert_not_called()
        self.command.assert_not_called()

    def test_rejects_unbound_records_before_signing(self):
        for defect in ("empty", "missing", "swapped", "wrong parent", "layer bytes", "manifest bytes",
                       "arm64 name", "stale tag", "wrong arch"):
            with self.subTest(defect=defect):
                self.build_records(defect)
                self.env["INDEX_DIGEST"] = self.digest
                self.assertRaises(P.T.Refusal, self.execute, "sign")
        self.assertFalse(any(c.args[0] == "cosign" for c in self.command.call_args_list))
        self.log.assert_not_called()

    def test_stale_at_commit_point(self):
        for phase in ("upload", "sign"):
            self.tip.side_effect = [SOURCE, "b" * 40]
            self.assertRaises(P.T.Refusal, self.execute, phase)
        self.assertTrue(all(c.args[:2] in (("oras", "manifest"), ("oras", "blob")) for c in self.command.call_args_list))
        self.log.assert_not_called()

    def test_foreign_config_and_future_build(self):
        with patch.dict(self.env, BUILD_ATTEMPT="3"):
            self.assertRaises(P.T.Refusal, self.execute, "sign")
        self.login.assert_not_called()
        for key in self.labels.copy():
            with patch.dict(self.labels, {key: "other"}):
                for phase in ("sign", "upload"):
                    self.assertRaises(P.T.Refusal, self.execute, phase)
        self.assertTrue(all(c.args[1] == "manifest" for c in self.command.call_args_list))

    def test_upload_sign_and_verify(self):
        self.assertEqual(P.IMAGE, "ghcr.io/snaraj/platform-obsync-proxy")
        self.assertEqual(P.IDENTITY, "snaraj/platform/.github/workflows/proxy-image.yml@refs/heads/main")
        self.assertEqual(self.execute("upload"), "digest=" + self.digest + "\nattempt=2")
        destination = f"{P.IMAGE}:sha-{SOURCE}-300-2"
        self.assertEqual(self.command.call_args_list[3].args, (
            "oras", "cp", "--from-oci-layout", f"{self.temp}/proxy.tar@{self.digest}", destination))
        self.command.reset_mock()
        self.env["GITHUB_RUN_ATTEMPT"] = "3"
        self.assertEqual(self.execute("sign"), "verified=true")
        read, first, second, *records, sign, verify, reread = [c.args for c in self.command.call_args_list]
        self.assertEqual([a[1:3] for a in records], [("manifest", "fetch"), ("blob", "fetch")] * 2)
        self.assertEqual({first[4], second[4]}, {"linux/arm64", "linux/amd64"})
        self.assertEqual(first[-1], sign[-1])
        self.assertEqual(read, reread)
        self.assertEqual(read[-1], destination)
        self.assertEqual(sign, ("cosign", "sign", "--yes", P.IMAGE + "@" + self.digest))
        self.assertEqual(verify, ("cosign", "verify", "--certificate-identity", "https://github.com/" + P.IDENTITY,
                                  "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
                                  "--certificate-github-workflow-sha", SOURCE,
                                  "--certificate-github-workflow-trigger", "workflow_run", sign[-1]))
        self.assertIn("PROXY_IMAGE_PIN=" + sign[-1], self.log.call_args.args[0])

    def test_unverified_candidate_never_announced(self):
        def altered_index(*argv):
            if argv[:3] == ("oras", "manifest", "fetch") and argv[-1].startswith(P.IMAGE + ":sha-"):
                return self.raw + b" "
            return self.response(*argv)

        self.command.side_effect = altered_index
        self.assertRaises(P.T.Refusal, self.execute, "sign")

        def reject_signature(*argv):
            if argv[:2] == ("cosign", "verify"):
                raise subprocess.CalledProcessError(1, "cosign")
            return self.response(*argv)

        self.command.side_effect = reject_signature
        self.assertRaises(subprocess.CalledProcessError, self.execute, "sign")
        self.log.assert_not_called()

    def test_incomplete_or_foreign_descriptors(self):
        for field in ("missing", "duplicate", "extra", "digest", "subject", "os", "architecture"):
            doc = index()
            items = doc["manifests"]
            if field == "missing":
                del items[2:]
            elif field == "duplicate":
                items.append(items[0])
            elif field == "extra":
                items[3]["annotations"]["vnd.docker.reference.type"] = "foreign"
            elif field == "subject":
                items[3]["annotations"]["vnd.docker.reference.digest"] = items[0]["digest"]
            elif field == "digest":
                items[0]["digest"] = "latest"
            else:
                items[0]["platform"][field] = "foreign"
            self.command.side_effect = None
            self.command.return_value, value = encode(doc)
            with self.subTest(field=field):
                self.assertRaises(P.T.Refusal, P.platforms, value, "image")

    def test_workflow_grants_and_build_context(self):
        text = (ROOT / P.WORKFLOW).read_text()
        self.assertNotIn("pull_request", text)
        self.assertNotIn("contents: write", text)
        self.assertIn("permissions: {}", text)
        self.assertIn("github.triggering_actor == github.repository_owner", text)
        self.assertEqual(text.count("packages: write"), 2)
        self.assertEqual(text.count("id-token: write"), 1)
        admit, rest = text.split("\n  build:\n")
        build, sign = rest.split("\n  sign:\n")
        self.assertNotIn(": write", admit)
        self.assertNotIn("id-token:", build)
        self.assertIn("needs.admit.outputs.publish == 'true'", build)
        self.assertIn('--tag "ghcr.io/snaraj/platform-obsync-proxy:sha-$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"', build)
        self.assertIn("linux/amd64,linux/arm64 --provenance=mode=max", build)
        self.assertIn('dest=$RUNNER_TEMP/proxy.tar" scripts/proxy\n', build)
        self.assertIn("needs.build.outputs.digest", sign)
        self.assertIn("needs.build.outputs.attempt", sign)
        self.assertEqual({p.name for p in (ROOT / "scripts/proxy").iterdir()},
                         {"Dockerfile", "amd64.sha256", "arm64.sha256"})
