"""Exercise the operator entry point against an isolated, synthetic plan."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "mpx_handoff.py"


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


class Handoff(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "proposal"
        self.pin = self.root.parent / "selection"
        raw = (b'  mpx.local/version: "0.4.0"\n' * 2
               + b'  image: "localhost/mpx@sha256:' + b'd'*64 + b'"\n')
        self.digest = hashlib.sha256(raw).hexdigest()
        self.path = self.root / "mpx" / self.digest
        self.path.mkdir(parents=True)
        (self.path / "library.yaml").write_bytes(raw)
        write(self.path / "kustomization.yaml", {
            "kind": "Kustomization", "apiVersion": "kustomize.config.k8s.io/v1beta1",
            "resources": ["library.yaml"]})
        self.approved = {"bundle": "a"*40, "pin": "b"*40, "version": "0.4.0",
                         "release": {"sourceSha": "c"*40, "ociImageDigest": "sha256:"+"d"*64,
                                     "archiveSha256": "f"*64, "helmManifestSha256": self.digest,
                                     "platform": "linux/arm64",
                                     "application": "mpx"}}
        write(self.pin, self.approved)
        self.library = self.root.parent / "library.json"
        self.fields = {"source": "c"*40, "image": "localhost/mpx@sha256:"+"d"*64,
                       "archive": "f"*64, "manifest": self.digest}
        write(self.library, self.fields)
        self.plan = {
            "kind": "Kustomization", "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "metadata": {"namespace": "flux-system", "name": "library-mpx", "annotations": {
                "mpx.local/source-commit": "c"*40, "mpx.local/pin-commit": "b"*40,
                "mpx.local/image": "localhost/mpx@sha256:"+"d"*64, "mpx.local/version": "0.4.0"}},
            "spec": {"path": "./mpx/" + self.digest, "serviceAccountName": "mpx-reconciler",
                     "targetNamespace": "mpx", "interval": "2m", "timeout": "3m", "retryInterval": "1m",
                     "sourceRef": {"name": "mpx-bundle", "kind": "GitRepository"},
                     "suspend": True, "prune": False, "force": False, "deletionPolicy": "Orphan",
                     "healthChecks": [{"name": "library-mpx", "namespace": "mpx",
                                       "kind": "Deployment", "apiVersion": "apps/v1"}]}}
        write(self.root / "controller.json", self.plan)

    def invoke(self, valid=False):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), self.root, self.pin, self.library],
                                capture_output=True, timeout=10)
        if valid:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b"")
            return result.stdout
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"", b"MPX handoff refused\n"))

    def expect_source(self, commit, digest):
        expected = {
            "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "GitRepository",
            "metadata": {"namespace": "flux-system", "name": "mpx-bundle"},
            "spec": {"url": "https://github.com/snaraj/platform-k8s-infra.git",
                     "interval": "2m", "suspend": True, "ref": {"commit": commit},
                     "sparseCheckout": ["mpx/" + digest]}}
        self.assertEqual(self.invoke(True), (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode())

    def test_source_is_inactive_and_narrow(self):
        self.expect_source("a"*40, self.digest)

    def test_new_release_must_match_the_actual_manifest(self):
        annotations = self.plan["metadata"]["annotations"]
        release = self.approved["release"]
        self.approved.update(bundle="1"*40, pin="2"*40)
        annotations["mpx.local/pin-commit"] = "2"*40
        self.fields["source"] = release["sourceSha"] = annotations["mpx.local/source-commit"] = "3"*40
        self.fields["archive"] = release["archiveSha256"] = "4"*64

        def publish():
            write(self.pin, self.approved)
            write(self.library, self.fields)
            write(self.root / "controller.json", self.plan)

        publish()
        self.expect_source("1"*40, self.digest)
        self.approved["version"] = annotations["mpx.local/version"] = "0.5.0"
        publish()
        self.invoke()  # Old version in both workload annotations.
        self.approved["version"] = annotations["mpx.local/version"] = "0.4.0"
        release["ociImageDigest"] = "sha256:" + "5"*64
        self.fields["image"] = annotations["mpx.local/image"] = "localhost/mpx@" + release["ociImageDigest"]
        publish()
        self.invoke()  # Old image in workload.
        self.approved["version"] = annotations["mpx.local/version"] = "0.5.0"
        raw = (b'  mpx.local/version: "0.5.0"\n' * 2
               + b'  image: "localhost/mpx@sha256:' + b'5'*64 + b'"\n')
        digest = hashlib.sha256(raw).hexdigest()
        self.fields["manifest"] = release["helmManifestSha256"] = digest
        self.plan["spec"]["path"] = "./mpx/" + digest
        (self.path / "library.yaml").write_bytes(raw)
        self.path.rename(self.path.parent / digest)
        publish()
        self.expect_source("1"*40, digest)

    def test_controller_drift(self):
        for key, value in (("suspend", False), ("suspend", 1), ("path", "./mpx"),
                           ("force", True), ("prune", True), ("serviceAccountName", "default"),
                           ("sourceRef", dict(self.plan["spec"]["sourceRef"], namespace="other")),
                           ("postBuild", {}), ("healthChecks", []), ("targetNamespace", "other")):
            with self.subTest(field=key):
                write(self.root / "controller.json", dict(self.plan, spec=dict(self.plan["spec"], **{key: value})))
                self.invoke()

    def test_pin_drift(self):
        for key, value in (("bundle", "main"), ("pin", "a"*40), ("bundle", "0"*40),
                           ("pin", "e"*40), ("application", "other"),
                           ("sourceSha", "e"*40), ("ociImageDigest", "sha256:"+"e"*64),
                           ("ociImageDigest", None), ("version", "0.4.1"), ("version", "00.4.0"),
                           ("platform", "other"), ("helmManifestSha256", "../x"), ("archiveSha256", self.digest)):
            with self.subTest(field=key):
                pin = json.loads(json.dumps(self.approved))
                (pin if key in pin else pin["release"])[key] = value
                write(self.pin, pin)
                self.invoke()
        for data in (b"", b"\xff", b"{"*1200, b"x"*65537, b'{"bundle":1,"bundle":2}'):
            self.pin.write_bytes(data)
            self.invoke()

    def test_independent_library_pin(self):
        for key in self.fields:
            with self.subTest(field=key):
                original = self.fields[key]
                changed = original[:-1] + ("1" if original[-1] != "1" else "2")
                write(self.library, dict(self.fields, **{key: changed}))
                self.invoke()
        write(self.library, dict(self.fields, extra=True))
        self.invoke()
        self.library.write_text('{"archive":"other",' + json.dumps(self.fields)[1:])
        self.invoke()
        write(self.library, self.fields)
        self.approved["release"]["archiveSha256"] = "e"*64
        write(self.pin, self.approved)
        self.invoke()

    def test_invalid_archive_even_with_an_agreeing_pin(self):
        for value in (self.digest, "d"*64, "0"*64, "f"*63, "z"*64):
            with self.subTest(archive=value[:3], length=len(value)):
                self.approved["release"]["archiveSha256"] = value
                write(self.pin, self.approved)
                write(self.library, dict(self.fields, archive=value))
                self.invoke()

    def test_bundle_drift(self):
        extra = self.path / "other.yaml"
        extra.touch()
        self.invoke()
        extra.unlink()
        file = self.path / "library.yaml"
        outside = self.root.parent / "outside"
        file.rename(outside)
        file.symlink_to(outside)
        self.invoke()
        file.unlink()
        file.write_bytes(outside.read_bytes() + b"\n")
        self.invoke()
        file.write_bytes(outside.read_bytes())
        write(self.path / "kustomization.yaml", {"resources": ["other.yaml"]})
        self.invoke()
