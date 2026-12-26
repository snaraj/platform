"""Render or compare one suspended MPX bootstrap. No Git or cluster client."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import stat
import sys


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "docs/runbooks/artifacts/mpx-bootstrap.json"
ARTIFACT_SHA = "8ac99346f98ba914ab8907976df0c4361ccec38b3849d01c530baca05870618b"
# Public zero-image input, including the document header. This pins the whole
# inert Deployment, including its pod spec. It is NOT an image or release pin.
INERT_SHA = "f80512d8042b82f53c3a6c13133ca9fa92846ee2f6bbc9b1d3c2da9cfd3bfced"
INDEX = (b"apiVersion: kustomize.config.k8s.io/v1beta1\n"
         b"kind: Kustomization\nresources:\n  - library.yaml\n")
SENTINEL = b"localhost/mpx@sha256:" + b"0" * 64
VERSIONS = ("0.4.0", "0.3.0")
LIMIT = 16384

# Share the existing closed approval schema, without changing the old plan.
HANDOFF = runpy.run_path(str(ROOT / "scripts/mpx_handoff.py"))
require = HANDOFF["require"]
canonical = HANDOFF["canonical"]


def digest(data):
    return sha256(data).hexdigest()


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o111)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(0 < len(data) <= LIMIT)
    return data


def record(path):
    return json.loads(regular(path).decode("utf-8"), object_pairs_hook=HANDOFF["unique"])


def static_pair(root, version):
    """Check a private export of both alternatives, never a live source tree."""
    require(version in VERSIONS)
    directory = HANDOFF["directory"]
    directory(root, *VERSIONS)
    files = {}
    for name in VERSIONS:
        folder = root / name
        directory(folder, "library.yaml", "kustomization.yaml")
        require(regular(folder / "kustomization.yaml") == INDEX)
        files[name] = regular(folder / "library.yaml")
    current = files["0.4.0"]
    require(digest(current) == INERT_SHA)
    annotation = b'mpx.local/version: "0.4.0"'
    require(current.count(annotation) == 2 and current.count(SENTINEL) == 1)
    require(files["0.3.0"] == current.replace(annotation, b'mpx.local/version: "0.3.0"'))
    return files[version]


def proposal(root, selection_path, pin_path, receipt_path):
    raw = regular(selection_path)
    approved = HANDOFF["selection"](raw)
    release = approved["release"]
    bundle, version = approved["bundle"], approved["version"]
    image = "localhost/mpx@" + release["ociImageDigest"]
    require(record(pin_path) == {
        "source": release["sourceSha"], "image": image,
        "archive": release["archiveSha256"], "manifest": release["helmManifestSha256"]})

    # The Helm pin covers more than the Deployment. Bind the latter separately
    # to the operator's independent admission evidence, before emitting any RBAC.
    deployed = static_pair(root, version).replace(SENTINEL, image.encode("ascii"))
    expected = {
        "subject": "system:serviceaccount:flux-system:mpx-reconciler",
        "target": "apps/v1/namespaces/mpx/deployments/library-mpx",
        "bundle": bundle, "version": version, "image": image,
        "selectionSha256": digest(raw), "deploymentSha256": digest(deployed),
        "existingOnly": True, "failClosed": True, "pinnedPodOnly": True,
        "denyOtherChanges": True,
    }
    # Canonical JSON distinguishes true from 1, including in a nested value.
    require(canonical(record(receipt_path)) == canonical(expected))

    template = regular(ARTIFACT)
    require(digest(template) == ARTIFACT_SHA)
    objects = json.loads(template)["objects"]
    source, controller = objects[3]["spec"], objects[4]["spec"]
    source["ref"]["commit"] = bundle
    source["sparseCheckout"] = ["mpx/" + version]
    controller["path"] = "./mpx/" + version
    controller["images"][0]["digest"] = release["ociImageDigest"]
    return canonical({"apiVersion": "v1", "kind": "List", "items": objects})


def main(args):
    try:
        require((len(args) == 5 and args[0] == "render") or
                (len(args) == 6 and args[0] == "verify"))
        paths = [Path(arg) for arg in args[1:]]
        # Work from immutable local inputs. Reject links even above the two
        # version directories and never pass an input path to another process.
        for path in paths:
            require(".." not in path.parts and not any(p.is_symlink() for p in path.parents))
        output = proposal(*paths[:4])
        if args[0] == "verify":
            require(regular(paths[4]) == output)
        else:
            sys.stdout.buffer.write(output)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        print("MPX bootstrap refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
