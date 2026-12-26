"""Offline comparison of a private MPX plan with an independently approved selection."""
import hashlib
import json
from pathlib import Path
import re
import sys


def require(ok):
    if not ok:
        raise ValueError("invalid handoff")


def canonical(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def read(path):
    require(not path.is_symlink() and path.is_file())
    with path.open("rb") as stream:
        data = stream.read(65537)
    require(0 < len(data) <= 65536)
    return data


def directory(path, *names):
    require(not path.is_symlink() and path.is_dir())
    require({entry.name for entry in path.iterdir()} == set(names))


def selection(raw):
    # Require the same sorted, two-space format as the reviewed controller.
    approved = json.loads(raw.decode("utf-8"))
    require(isinstance(approved, dict) and canonical(approved) == raw)
    require(set(approved) == {"bundle", "pin", "version", "release"})
    release = approved["release"]
    require(isinstance(release, dict) and set(release) == {
        "application", "platform", "sourceSha", "ociImageDigest",
        "archiveSha256", "helmManifestSha256"})
    require(release["application"] == "mpx" and release["platform"] == "linux/arm64")
    commits = (approved["bundle"], approved["pin"], release["sourceSha"])
    for sha in commits:
        require(re.fullmatch("[a-f0-9]{40}", sha) and sha != "0" * 40)
    require(len(set(commits)) == 3)
    image = release["ociImageDigest"]
    require(image.startswith("sha256:"))
    digests = (release["helmManifestSha256"], release["archiveSha256"], image[7:])
    for digest in digests:
        require(re.fullmatch("[a-f0-9]{64}", digest) and digest != "0" * 64)
    require(len(set(digests)) == 3)
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}",
                         approved["version"]))
    return approved


def unique(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def handoff(root, raw, pin):
    approved = selection(raw)
    release = approved["release"]
    digest = release["helmManifestSha256"]
    image = "localhost/mpx@" + release["ociImageDigest"]
    # The archive is absent from the sparse artifact. Check all four fields
    # against a separate signed library pin before trusting the projection.
    require(json.loads(pin.decode("utf-8"), object_pairs_hook=unique) == {
        "source": release["sourceSha"], "archive": release["archiveSha256"],
        "image": image, "manifest": digest})
    relative = "mpx/" + digest
    path = root / relative
    directory(root, "controller.json", "mpx")
    directory(root / "mpx", digest)
    directory(path, "kustomization.yaml", "library.yaml")
    manifest = read(path / "library.yaml")
    require(hashlib.sha256(manifest).hexdigest() == digest)
    # Confirm that the two independent inputs describe the same build.
    require(re.findall(rb'^ +image: "(.*)"$', manifest, re.M) == [image.encode()])
    require(re.findall(rb'^ +mpx\.local/version: "(.*)"$', manifest, re.M)
            == [approved["version"].encode()] * 2)
    require(read(path / "kustomization.yaml") == canonical({
        "apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization",
        "resources": ["library.yaml"]}))
    # Compare the complete generated file, including JSON types and final newline.
    # Never forward caller-supplied controller fields into a source.
    expected = {
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1", "kind": "Kustomization",
        "metadata": {"name": "library-mpx", "namespace": "flux-system", "annotations": {
            "mpx.local/version": approved["version"],
            "mpx.local/pin-commit": approved["pin"], "mpx.local/source-commit": release["sourceSha"],
            "mpx.local/image": image}},
        "spec": {
            "sourceRef": {"kind": "GitRepository", "name": "mpx-bundle"},
            "serviceAccountName": "mpx-reconciler", "targetNamespace": "mpx",
            "path": "./" + relative, "suspend": True, "prune": False, "force": False,
            "deletionPolicy": "Orphan", "interval": "2m", "retryInterval": "1m", "timeout": "3m",
            "healthChecks": [{"apiVersion": "apps/v1", "kind": "Deployment",
                              "name": "library-mpx", "namespace": "mpx"}]}}
    require(read(root / "controller.json") == canonical(expected))
    return {
        "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "GitRepository",
        "metadata": {"namespace": "flux-system", "name": "mpx-bundle"},
        "spec": {"url": "https://github.com/snaraj/platform-k8s-infra.git",
                 "interval": "2m", "suspend": True, "ref": {"commit": approved["bundle"]},
                 "sparseCheckout": [relative]}}


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 4)
        proposal = handoff(Path(sys.argv[1]), read(Path(sys.argv[2])), read(Path(sys.argv[3])))
        sys.stdout.buffer.write(canonical(proposal))
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        sys.exit("MPX handoff refused")
