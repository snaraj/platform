"""Exercise the standalone renderer through its real command boundary."""

from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]

# Keep this proof cheap: record each external call without booting a Python
# interpreter for every simulated Kubernetes tool.
ADAPTER = r'''#!/bin/bash
set -eu
tool=${0##*/}
case "$tool" in
  python3) tool=${2##*/} ;;
  conftest) tool=${3##*/} ;;
esac
echo "$tool" >> "$TMPDIR/calls"
case "$tool" in
  validate_release_transition.py)
    if [[ $3 == select-mode ]]; then echo "$TEST_MODE"; exit; fi
    [[ "$3 $4 $5" == "plan --expect-mode $TEST_MODE" ]]
    phase=initial
    if [[ -f $TMPDIR/first && $FAULT == plan ]]; then phase=staged; fi
    printf '%s\n' "mode=$TEST_MODE" "cloudflare-public=$phase" platform-services-suspended=true any-workload-active=false ;;
  render_obsync_private_connector.py)
    if [[ -f $TMPDIR/first ]]; then
      case "$FAULT" in
        error) exit 21 ;;
        empty) exit 0 ;;
        drift) echo different-manifest-content ;;
      esac
    fi
    : > "$TMPDIR/first"
    echo connector ;;
  helm|kustomize|validate_release_state.py) echo fixture ;;
  validate_signature_policy.py) ;;
  kubeconform)
    [[ $# == 6 && "$1 $2 $3 $4" == "-strict -summary -ignore-missing-schemas -cache" ]] || exit 23
    [[ -d $5 && $5 == "$TMPDIR"/render-schemas-?????? && -f $6 ]] || exit 23
    if [[ -f $TMPDIR/schema-inputs ]]; then
      [[ -f $5/entry && $(<"$5/entry") == "$5" ]] || exit 23
    else
      shopt -s nullglob dotglob
      entries=("$5"/*)
      [[ ${#entries[@]} == 0 ]] || exit 23
      echo "$5" > "$5/entry"
    fi
    echo "$6" >> "$TMPDIR/schema-inputs"
    if [[ $FAULT == connector && $6 == */obsync-private-connector.yaml ]]; then exit 24; fi
    if [[ $FAULT == mutate ]]; then echo changed >> "$6"; fi
    [[ "$FAULT" != "$tool" ]] ;;
  conftest|fixtures)
    if [[ $tool == conftest ]]; then echo "${!#}" >> "$TMPDIR/policy-inputs"; fi
    [[ "$FAULT" != "$tool" ]] ;;
  rm)
    command -p rm "$@"
    if [[ $FAULT == cleanup-* && ${!#} == "$TMPDIR"/"${FAULT#cleanup-}"* ]]; then exit 25; fi ;;
  release-conftest)
    if [[ $TEST_MODE != release ]]; then
      case "${!#}" in
        */missing-readiness.yaml) echo 'Deployment readiness-missing is not marked ready' ;;
        */helm-cloudflare-public.yaml) echo 'cloudflared tunnel token revision remains unresolved' ;;
        */kubernetes-platform-cloudflare-public-release.yaml) echo 'HelmRelease cloudflare-public remains suspended' ;;
      esac
      exit 1
    fi ;;
  *) exit 22 ;;
esac
'''


class RenderDeterminismTests(unittest.TestCase):
    def prove(self, mode="scaffold", fault="", *, plain=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "scripts/ci").mkdir(parents=True)
            for name in ("render-manifests.sh", "render-kubernetes.sh", "ci/verify-render-determinism.sh"):
                shutil.copyfile(ROOT / "scripts" / name, root / "scripts" / name)
            for name in ("kubernetes/platform/cloudflare-public/chart/Chart.yaml",
                         "tests/kubernetes/fixtures/release-deny/missing-readiness.yaml",
                         *(f"kubernetes/{target}/kustomization.yaml" for target in (
                             "flux-system/canary", "flux-system/egress", "platform/prerequisites",
                             "platform/obsync-tls-proxy", "platform/cloudflare-public/release"))):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("fixture")
            (root / ".artifacts/rendered").mkdir(parents=True)
            (root / ".artifacts/rendered/stale").touch()
            (root / "scripts/test-policy-fixtures.sh").write_text("exec fixtures\n")
            for name in ("python3", "helm", "kustomize", "kubeconform", "conftest", "fixtures", "rm"):
                tool = root / name
                tool.write_text(ADAPTER)
                tool.chmod(0o700)
            command = (["scripts/render-kubernetes.sh", "--" + mode] if plain
                       else ["scripts/ci/verify-render-determinism.sh"])
            result = subprocess.run(
                ["bash", *command],
                env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                     "TMPDIR": "." if mode == "transition" else str(root),
                     "FAULT": fault, "TEST_MODE": mode},
                cwd=root, capture_output=True, text=True, timeout=30)
            if fault in ("drift", "mutate"):
                self.assertIn("obsync-private-connector.yaml", result.stderr)
                self.assertNotIn(str(root), result.stderr)
            if result.returncode == 0:
                inputs = (root / "schema-inputs").read_text().splitlines()
                self.assertCountEqual(inputs, map(str, (root / ".artifacts/rendered").glob("*.yaml")))
                self.assertEqual(inputs, (root / "policy-inputs").read_text().splitlines())
            self.assertFalse(list(root.glob("render-schemas-*")))
            self.assertFalse(list(root.glob("render-determinism-*")))
            self.assertFalse(list(root.glob("website-infra-release-values.*")))
            return result, (root / "calls").read_text().splitlines()

    def test_plain_render_shares_schemas_and_stops_before_policy_on_refusal(self):
        result, calls = self.prove(plain=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls.count("render_obsync_private_connector.py"), 1)
        for plain in (True, False):
            with self.subTest(plain=plain):
                result, calls = self.prove(fault="connector", plain=plain)
                self.assertEqual(result.returncode, 24, result.stderr)
                checks = [tool for tool in calls if tool in ("kubeconform", "conftest")]
                self.assertEqual(checks, ["kubeconform", "conftest", "kubeconform"])

    def test_cleanup_failure_still_removes_other_scratch_files(self):
        for fault, plain in (("render-determinism", False), ("render-schemas", False),
                             ("website-infra-release-values", True)):
            with self.subTest(fault=fault):
                result, calls = self.prove("release", "cleanup-" + fault, plain=plain)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(calls.count("release-conftest"), 7)

    def test_checks_one_set_after_two_independent_renders(self):
        for mode, releases in (("scaffold", 3), ("transition", 1), ("release", 7)):
            with self.subTest(mode=mode):
                result, calls = self.prove(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("byte-identical", result.stdout)
                for tool, count in {"validate_release_transition.py": 3, "render_obsync_private_connector.py": 2,
                                    "helm": 4, "kustomize": 10, "kubeconform": 7, "conftest": 7,
                                    "release-conftest": releases, "fixtures": 1}.items():
                    self.assertEqual(calls.count(tool), count, tool)

    def test_rejects_drift_failed_checks_and_partial_second_render(self):
        for fault in ("plan", "error", "empty", "drift", "mutate", "kubeconform", "conftest", "fixtures"):
            with self.subTest(fault=fault):
                result, calls = self.prove(fault=fault)
                if fault in ("plan", "error", "empty", "drift"):
                    self.assertNotIn("kubeconform", calls)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("byte-identical", result.stdout)
                self.assertNotIn("different-manifest-content", result.stdout + result.stderr)
