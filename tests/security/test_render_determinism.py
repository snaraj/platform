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
  kubeconform|conftest|fixtures)
    if [[ $FAULT == mutate && $tool == kubeconform ]]; then echo changed >> "${!#}"; fi
    [[ "$FAULT" != "$tool" ]] ;;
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
    def prove(self, mode="scaffold", fault=""):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "scripts/ci").mkdir(parents=True)
            for name in ("render-manifests.sh", "ci/verify-render-determinism.sh"):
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
            for name in ("python3", "helm", "kustomize", "kubeconform", "conftest", "fixtures"):
                tool = root / name
                tool.write_text(ADAPTER)
                tool.chmod(0o700)
            result = subprocess.run(
                ["bash", str(root / "scripts/ci/verify-render-determinism.sh")],
                env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"],
                     "TMPDIR": "." if mode == "transition" else str(root),
                     "FAULT": fault, "TEST_MODE": mode},
                cwd=root, capture_output=True, text=True, timeout=30)
            if fault in ("drift", "mutate"):
                self.assertIn("obsync-private-connector.yaml", result.stderr)
                self.assertNotIn(str(root), result.stderr)
            self.assertFalse(list(root.glob("render-determinism-*")))
            self.assertFalse(list(root.glob("website-infra-release-values.*")))
            return result, (root / "calls").read_text().splitlines()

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
