"""Offline operator contract. The fixtures contain no actual workload or release."""
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bootstrap", ROOT / "scripts/mpx_bootstrap.py")
BOOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOT)


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Bootstrap(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        scratch = Path(temp.name).resolve()
        self.root = scratch / "mpx"
        self.selection, self.pin, self.receipt, self.plan = (
            scratch / key for key in ("selection", "pin", "admission", "plan"))
        self.args = list(map(str, (self.root, self.selection, self.pin, self.receipt)))
        self.files = {}
        for version in ("0.4.0", "0.3.0"):
            path = self.root / version
            path.mkdir(parents=True)
            (path / "kustomization.yaml").write_bytes(
                b"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
                b"resources:\n  - library.yaml\n")
            self.files[version] = path / "library.yaml"
            self.files[version].write_bytes(self.workload(version, "localhost/mpx@sha256:" + "0"*64))
        self.approve("0.4.0")
        # Keep operational manifests out of this fixture. Substitute only the
        # public zero-template fingerprint for the miniature synthetic bytes.
        self.synthetic = sha(self.files["0.4.0"].read_bytes())
        self.assertEqual(BOOT.INERT_SHA, "f80512d8042b82f53c3a6c13133ca9fa92846ee2f6bbc9b1d3c2da9cfd3bfced")

    @staticmethod
    def workload(version, image):
        return (f'mpx.local/version: "{version}"\n' * 2 + f'image: "{image}"\n').encode()

    def approve(self, version):
        # Change every identity for the rollback so no projection can freeze
        # the commit or digest at the forward fixture and still pass.
        a, b, c, d, e, f = "123456" if version == "0.3.0" else "abcdef"
        image = "localhost/mpx@sha256:" + d*64
        approval = {"bundle": a*40, "pin": b*40, "version": version,
                    "release": {"sourceSha": c*40, "application": "mpx",
                                "platform": "linux/arm64", "ociImageDigest": "sha256:"+d*64,
                                "archiveSha256": e*64, "helmManifestSha256": f*64}}
        self.selection.write_bytes(encode(approval))
        self.pin.write_bytes(encode({"source": c*40, "image": image,
                                     "manifest": f*64, "archive": e*64}))
        self.receipt.write_bytes(encode({
            "subject": "system:serviceaccount:flux-system:mpx-reconciler",
            "target": "apps/v1/namespaces/mpx/deployments/library-mpx",
            "bundle": a*40, "version": version, "image": image,
            "selectionSha256": sha(encode(approval)),
            "deploymentSha256": sha(self.workload(version, image)),
            "existingOnly": True, "failClosed": True, "pinnedPodOnly": True,
            "denyOtherChanges": True}))

    def invoke(self, ok=False, verify=False, synthetic=True):
        stdout, stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
        args = ["verify", *self.args, str(self.plan)] if verify else ["render", *self.args]
        with patch.object(BOOT, "INERT_SHA", self.synthetic if synthetic else BOOT.INERT_SHA), \
                patch.object(sys, "stdout", stdout), patch.object(sys, "stderr", stderr):
            status = BOOT.main(args)
        self.assertEqual(status, 0 if ok else 1)
        self.assertEqual(stderr.getvalue(), "" if ok else "MPX bootstrap refused\n")
        data = stdout.buffer.getvalue()
        if not ok or verify:
            self.assertEqual(data, b"")
        return data

    def test_complete_projection_in_both_directions(self):
        for version, commit, image in (("0.4.0", "a", "d"), ("0.3.0", "1", "4")):
            self.approve(version)
            data = self.invoke(ok=True)
            ns = "flux-system"
            sa = "mpx-reconciler"
            def obj(api, kind, space, name, **fields):
                return dict(apiVersion=api, kind=kind, metadata=dict(name=name, namespace=space), **fields)
            def grants(space, name, group, resource, target, verbs, subject):
                api = "rbac.authorization.k8s.io"
                role = obj(api+"/v1", "Role", space, name, rules=[dict(
                    apiGroups=[group], resources=[resource], resourceNames=[target], verbs=verbs)])
                binding = obj(api+"/v1", "RoleBinding", space, name,
                              roleRef=dict(apiGroup=api, kind="Role", name=name),
                              subjects=[dict(kind="ServiceAccount", namespace=ns, name=subject)])
                return role, binding
            r1, b1 = grants(ns, "mpx-impersonation", "", "serviceaccounts", sa,
                            ["impersonate"], "kustomize-controller")
            r2, b2 = grants("mpx", "mpx-deployment", "apps", "deployments", "library-mpx",
                            ["get", "patch"], sa)
            source = obj("source.toolkit.fluxcd.io/v1", "GitRepository", ns, "mpx-bundle",
                         spec=dict(url="https://github.com/snaraj/platform-k8s-infra.git",
                                   interval="2m", suspend=True, ref=dict(commit=commit*40),
                                   sparseCheckout=["mpx/"+version]))
            controller = obj("kustomize.toolkit.fluxcd.io/v1", "Kustomization", ns, "library-mpx",
                             spec=dict(interval="2m", force=False, prune=False, wait=False, suspend=True,
                                       deletionPolicy="Orphan", serviceAccountName=sa, targetNamespace="mpx",
                                       path="./mpx/"+version, sourceRef=dict(kind="GitRepository", name="mpx-bundle"),
                                       images=[dict(name="localhost/mpx", digest="sha256:"+image*64)]))
            account = obj("v1", "ServiceAccount", ns, sa, automountServiceAccountToken=False)
            self.assertEqual(data, encode(dict(apiVersion="v1", kind="List",
                                               items=[account, r1, r2, source, controller, b1, b2])))
            self.plan.write_bytes(data)
            self.invoke(ok=True, verify=True)

    def test_deny_modified_proposal(self):
        baseline = json.loads(self.invoke(ok=True))
        for index, key, value in (
                (0, "automountServiceAccountToken", 0), (1, "rules", []),
                (2, "rules", [{"verbs": ["create", "delete", "list", "watch"]}]),
                (3, "spec", {"sparseCheckout": ["mpx"]}), (4, "spec", {"wait": True}),
                (5, "subjects", []), (6, "roleRef", {"kind": "ClusterRole"})):
            forged = deepcopy(baseline)
            forged["items"][index][key] = value
            self.plan.write_bytes(encode(forged))
            self.invoke(verify=True)
        self.plan.write_bytes(encode(baseline).rstrip())
        self.invoke(verify=True)
        self.plan.write_bytes(encode(baseline))
        self.approve("0.3.0")
        self.invoke(verify=True)

    def test_independent_inputs_are_closed(self):
        for path in (self.selection, self.pin, self.receipt):
            original = path.read_bytes()
            obj = json.loads(original)
            for field, value in obj.items():
                with self.subTest(record=path.name, key=field):
                    wrong = 1 if value is True else "9"*len(value)
                    path.write_bytes(encode({**obj, field: wrong}))
                    self.invoke()
                    path.write_bytes(encode({k: v for k, v in obj.items() if k != field}))
                    self.invoke()
            key = next(iter(obj))
            for raw in (encode({**obj, "extra": True}), b"{" + json.dumps(key).encode() + b":0," + original[1:],
                        b"["*1200+b"]"*1200, b""):
                path.write_bytes(raw)
                self.invoke()
            path.unlink()
            self.invoke()
            path.write_bytes(original)

    def test_pin_size_boundary(self):
        # Both inputs are valid JSON. Pin the limit independently of the verifier.
        original = self.pin.read_bytes()
        padded = original.ljust(16384, b" ")
        self.assertEqual(len(padded), 16384)
        self.pin.write_bytes(padded)
        self.invoke(ok=True)
        self.pin.write_bytes(padded + b" ")
        self.invoke()

    def test_pin_linked_parent(self):
        direct = self.pin.parent / "direct"
        direct.mkdir()
        pin = self.pin.rename(direct / "pin")
        self.args[2] = str(pin)
        self.invoke(ok=True)
        alias = direct.parent / "alias"
        alias.symlink_to(direct, target_is_directory=True)
        self.args[2] = str(alias / "pin")
        self.invoke()

    def test_nonregular_before_open(self):
        # Only the reported file type changes. Never open a real special file.
        self.assertEqual(BOOT.regular(self.pin), self.pin.read_bytes())
        info = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_nlink=1)
        with patch.object(Path, "lstat", return_value=info), patch.object(Path, "open") as opened:
            with self.assertRaises(ValueError):
                BOOT.regular(self.pin)
            opened.assert_not_called()

    def test_refuse_other_versions_and_unapproved_projection(self):
        self.approve("0.5.0")
        self.invoke()
        self.approve("0.4.0")
        for key in json.loads(self.selection.read_bytes())["release"]:
            self.approve("0.4.0")
            obj = json.loads(self.selection.read_bytes())
            obj["release"][key] = ("sha256:"+"8"*64 if key == "ociImageDigest"
                                   else "8"*len(obj["release"][key]))
            self.selection.write_bytes(encode(obj))
            receipt = json.loads(self.receipt.read_bytes())
            receipt["selectionSha256"] = sha(self.selection.read_bytes())
            self.receipt.write_bytes(encode(receipt))
            self.invoke()

    def test_no_static_drift_even_in_unselected_release(self):
        self.invoke(synthetic=False)
        for path in self.root.glob("*/*.yaml"):
            original = path.read_bytes()
            path.write_bytes(original+b"---\n")
            self.invoke()
            path.unlink()
            self.invoke()
            path.write_bytes(original)
        for path in (self.root / "0.5.0", self.root / "0.3.0" / ".extra"):
            path.mkdir()
            self.invoke()
            path.rmdir()
        self.files["0.3.0"].write_bytes(self.files["0.4.0"].read_bytes())
        self.invoke()

    def test_closed_evidence_and_argument_boundaries(self):
        self.receipt.write_bytes(self.receipt.read_bytes().replace(b"true", b"false"))
        self.invoke()
        self.approve("0.4.0")
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.args[0] = str(alias)
        self.invoke()
        self.args[0] = str(self.root)
        self.args.append("extra")
        self.invoke()
        self.args.pop()
        self.args[1] = str(self.selection.parent / ".." / self.selection.parent.name / self.selection.name)
        self.invoke()

    def test_links_modes_and_template_drift(self):
        with patch.object(BOOT, "ARTIFACT", self.pin):
            self.invoke()
        path = self.files["0.4.0"]
        path.chmod(0o700)
        self.invoke()
        path.chmod(0o600)
        link = self.root.parent / "extra"
        link.hardlink_to(path)
        self.invoke()
        link.unlink()
        path.rename(link)
        path.symlink_to(link)
        self.invoke()
