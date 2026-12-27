#!/usr/bin/env bash
set -euo pipefail

# Canonical offline render gate for every desired-state root. This proves
# source/schema/policy properties only; runtime convergence/readiness is supplied
# separately by release-gate.sh.

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
ARTIFACT_ROOT="${REPO_ROOT}/.artifacts/rendered"
MODE="${1:---scaffold}"

die() {
  printf 'render-manifests: %s\n' "$*" >&2
  exit 1
}

case "$MODE" in
  --scaffold|--transition|--release) ;;
  -h|--help)
    printf '%s\n' \
      'Usage: scripts/render-manifests.sh [--scaffold|--transition|--release] [--prove-determinism]' \
      '  --scaffold  require all three releases and both sites to remain inert (default)' \
      '  --transition require the exact safe phase of each independently staged release' \
      '  --release   require release-state policy to accept every rendered artifact' \
      '  --prove-determinism  require two independent matching renders in that mode'
    exit 0
    ;;
  *) die "unknown mode: ${MODE}" ;;
esac
(($# <= 1)) || [[ $# == 2 && "$2" == --prove-determinism ]] || die 'only one mode argument is accepted'

case "$ARTIFACT_ROOT" in
  "${REPO_ROOT}"/.artifacts/rendered) ;;
  *) die "refusing unsafe artifact path: ${ARTIFACT_ROOT}" ;;
esac
rm -rf -- "$ARTIFACT_ROOT"
mkdir -p -- "$ARTIFACT_ROOT"

comparison=''
schema_cache=''
temporary_values=()
cleanup_temporary_values() {
  local status=$?
  local temporary_value
  trap - EXIT
  case "${1:-}" in
    "") ;;
    "${TMPDIR:-/tmp}"/render-determinism-??????) rm -rf -- "$1" || status=1 ;;
    *) printf 'render-manifests: refusing unsafe comparison cleanup path\n' >&2; status=1 ;;
  esac
  case "$schema_cache" in
    "") ;;
    "${TMPDIR:-/tmp}"/render-schemas-??????) rm -rf -- "$schema_cache" || status=1 ;;
    *) printf 'render-manifests: refusing unsafe schema cleanup path\n' >&2; status=1 ;;
  esac
  for temporary_value in "${temporary_values[@]}"; do
    case "$temporary_value" in
      "${TMPDIR:-/tmp}"/website-infra-release-values.*) rm -f -- "$temporary_value" || status=1 ;;
      *)
        printf 'render-manifests: refusing unsafe temporary values cleanup path\n' >&2
        status=1
        ;;
    esac
  done
  exit "$status"
}
trap 'cleanup_temporary_values "$comparison"' EXIT

for tool in helm kustomize kubeconform conftest python3 mktemp; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

# The site charts (and their schema negative controls) live in the
# standalone site repositories and are validated by their own CI; this
# renderer covers the platform chart and the platform's Flux objects.

declare -a CHART_ROWS=(
  "cloudflare-public|cloudflare-public|kubernetes/platform/cloudflare-public/chart"
)
declare -a KUSTOMIZE_TARGETS=(
  kubernetes/flux-system/canary
  kubernetes/flux-system/egress
  kubernetes/platform/prerequisites
  kubernetes/platform/obsync-tls-proxy
  kubernetes/platform/cloudflare-public/release
)

render_set() {
  local destination="$1"
  # The workflow selects a mode once. Reclassifying here and requiring that exact
  # mode closes both direct-invocation mistakes and a state change between the CI
  # selector and renderer. The four-line record is parsed as data, never sourced.
  mode_name="${MODE#--}"
  release_plan=''
  if ! release_plan="$(
    python3 -B "${REPO_ROOT}/scripts/validate_release_transition.py" plan \
      --expect-mode "$mode_name"
  )"; then
    die "authoritative release state does not permit ${MODE}"
  fi
  mapfile -t release_plan_lines <<<"$release_plan"
  ((${#release_plan_lines[@]} == 4)) || die 'release transition plan has an invalid shape'
  [[ "${release_plan_lines[0]}" == "mode=${mode_name}" ]] || die 'release transition mode does not match'
  [[ "${release_plan_lines[1]}" =~ ^cloudflare-public=(initial|staged|active)$ ]] || \
    die 'cloudflare-public transition phase is invalid'
  cloudflare_phase="${BASH_REMATCH[1]}"
  [[ "${release_plan_lines[2]}" =~ ^platform-services-suspended=(true|false)$ ]] || \
    die 'platform-services suspension summary is invalid'
  [[ "${release_plan_lines[3]}" =~ ^any-workload-active=(true|false)$ ]] || \
    die 'workload activation summary is invalid'
  any_workload_active="${BASH_REMATCH[1]}"

  python3 -B "${REPO_ROOT}/scripts/validate_signature_policy.py" flux-system-kustomization \
    --file "${REPO_ROOT}/kubernetes/flux-system/kustomization.yaml"
  rendered_files=()
  row='' release_name='' namespace='' relative_chart='' chart_path='' output=''
  release_values=''
  for row in "${CHART_ROWS[@]}"; do
    IFS='|' read -r release_name namespace relative_chart <<<"$row"
    chart_path="${REPO_ROOT}/${relative_chart}"
    [[ -f "${chart_path}/Chart.yaml" ]] || die "missing required chart: ${relative_chart}"
    # Packaged/subchart dependencies are deliberately absent so this gate never
    # fetches mutable remote content while rendering a reviewed checkout.
    [[ ! -f "${chart_path}/Chart.lock" ]] || die "chart dependencies are not permitted: ${relative_chart}/Chart.lock"
    if [[ -d "${chart_path}/charts" ]] && find "${chart_path}/charts" -mindepth 1 -print -quit | grep -q .; then
      die "vendored chart dependencies are not permitted: ${relative_chart}/charts"
    fi
    helm_values_args=()
    if [[ "$MODE" != '--scaffold' ]]; then
      release_values="$(mktemp "${TMPDIR:-/tmp}/website-infra-release-values.${release_name}.XXXXXX")"
      temporary_values+=("$release_values")
      python3 -B "${REPO_ROOT}/scripts/validate_release_state.py" emit-values \
        --release "$release_name" >"$release_values"
      [[ -s "$release_values" ]] || die "effective HelmRelease values are empty for ${release_name}"
      helm_values_args=(--values "$release_values")
    fi
    helm lint "$chart_path" "${helm_values_args[@]}"
    output="${destination}/helm-${release_name}.yaml"
    helm template "$release_name" "$chart_path" --namespace "$namespace" \
      "${helm_values_args[@]}" >"$output"
    [[ -s "$output" ]] || die "Helm produced an empty render for ${release_name}"
    rendered_files+=("$output")
  done

  # The private connector's owner artifact derives from the same chart but emits
  # only its own policy and Deployment. The synthetic revision is offline gate
  # data, never a credential-installation or private-route readiness claim.
  output="${destination}/obsync-private-connector.yaml"
  python3 -B "${REPO_ROOT}/scripts/render_obsync_private_connector.py" \
    --token-revision rev-offline-validation >"$output"
  [[ -s "$output" ]] || die 'private connector selection produced an empty render'
  rendered_files+=("$output")

  target='' output_name=''
  for target in "${KUSTOMIZE_TARGETS[@]}"; do
    [[ -f "${REPO_ROOT}/${target}/kustomization.yaml" ]] || die "missing required Kustomize root: ${target}"
    output_name="${target//\//-}"
    output_name="${output_name//\\/-}"
    output="${destination}/${output_name}.yaml"
    kustomize build "${REPO_ROOT}/${target}" >"$output"
    [[ -s "$output" ]] || die "Kustomize produced an empty render for ${target}"
    rendered_files+=("$output")
  done

  # Flux bootstrap output is generated rather than handwritten. A scaffold can be
  # statically checked without it, but release-gate.sh refuses release readiness
  # until the generated controller artifact exists and is rendered here.
  if [[ -f "${REPO_ROOT}/kubernetes/flux-system/controllers/gotk-components.yaml" ]]; then
    output="${destination}/kubernetes-flux-system.yaml"
    kustomize build "${REPO_ROOT}/kubernetes/flux-system" >"$output"
    [[ -s "$output" ]] || die 'Flux Kustomize render was empty'
    rendered_files+=("$output")
  else
    [[ "$MODE" == '--scaffold' || "$any_workload_active" == 'false' ]] || \
      die 'Flux controller artifact is required whenever a workload is active'
    printf 'render-manifests: PENDING Flux controller render (gotk-components.yaml is absent)\n'
  fi
}

# The second render starts in a fresh directory, re-reads the release plan
# and never shares output files or temporary values with the canonical set.
render_again() (
  local expected_plan="$release_plan"
  local -a temporary_values=()
  trap cleanup_temporary_values EXIT
  render_set "$comparison"
  [[ "$release_plan" == "$expected_plan" ]] || die 'release plan changed between renders'
)

compare_renders() {
  # TMPDIR can be relative. Keep the caller's working directory and report
  # differing filenames without the checkout or scratch directory path.
  local detail
  diff -qr -- "$ARTIFACT_ROOT" "$comparison" 2>/dev/null |
    while IFS= read -r detail; do
      detail=${detail//"$ARTIFACT_ROOT"/first}
      printf '%s\n' "${detail//"$comparison"/second}"
    done >&2 || die "two ${MODE#--} renders differ"
}

render_set "$ARTIFACT_ROOT"
if [[ "${2:-}" == --prove-determinism ]]; then
  comparison="$(mktemp -d "${TMPDIR:-/tmp}/render-determinism-XXXXXX")"
  render_again
  compare_renders
fi

# Each file has its own validator process. Share schemas only within this run.
schema_cache="$(mktemp -d "${TMPDIR:-/tmp}/render-schemas-XXXXXX")"
rendered=''
for rendered in "${rendered_files[@]}"; do
  kubeconform -strict -summary -ignore-missing-schemas -cache "$schema_cache" "$rendered"
  conftest test --policy "${REPO_ROOT}/policies/conftest" "$rendered"
done

bash "${REPO_ROOT}/scripts/test-policy-fixtures.sh"

expect_release_rejection() {
  local manifest="$1"
  local expected_fragment="$2"
  local result
  # An absent artifact makes Conftest exit non-zero for a reason that is not a
  # policy denial at all, which would otherwise be read as evidence of a
  # fail-closed property this gate never actually proved.
  [[ -s "$manifest" ]] || die "missing artifact for release proof: $(basename -- "$manifest")"
  if result="$(conftest test --policy "${REPO_ROOT}/policies/release-conftest" "$manifest" 2>&1)"; then
    die "release policy unexpectedly accepted fail-closed artifact $(basename -- "$manifest")"
  fi
  if ! grep -Fq -- "$expected_fragment" <<<"$result"; then
    printf '%s\n' "$result" >&2
    die "release policy rejected $(basename -- "$manifest") without proving: ${expected_fragment}"
  fi
}

if [[ "$MODE" == '--scaffold' ]]; then
  expect_release_rejection "${REPO_ROOT}/tests/kubernetes/fixtures/release-deny/missing-readiness.yaml" \
    'Deployment readiness-missing is not marked ready'
  expect_release_rejection "${ARTIFACT_ROOT}/helm-cloudflare-public.yaml" \
    'cloudflared tunnel token revision remains unresolved'
  expect_release_rejection "${ARTIFACT_ROOT}/kubernetes-platform-cloudflare-public-release.yaml" \
    'HelmRelease cloudflare-public remains suspended'
elif [[ "$MODE" == '--release' ]]; then
  for rendered in "${rendered_files[@]}"; do
    conftest test --policy "${REPO_ROOT}/policies/release-conftest" "$rendered"
  done
else
  if [[ "$cloudflare_phase" == 'initial' ]]; then
    expect_release_rejection "${ARTIFACT_ROOT}/helm-cloudflare-public.yaml" \
      'cloudflared tunnel token revision remains unresolved'
  else
    conftest test --policy "${REPO_ROOT}/policies/release-conftest" \
      "${ARTIFACT_ROOT}/helm-cloudflare-public.yaml"
  fi
  if [[ "$any_workload_active" == 'true' ]]; then
    conftest test --policy "${REPO_ROOT}/policies/release-conftest" \
      "${ARTIFACT_ROOT}/kubernetes-flux-system.yaml"
    conftest test --policy "${REPO_ROOT}/policies/release-conftest" \
      "${ARTIFACT_ROOT}/kubernetes-platform-prerequisites.yaml"
  fi
fi

# Check again so a validator cannot leave modified evidence behind.
if [[ -n "$comparison" ]]; then
  compare_renders
fi

printf 'render-manifests: %s static artifact(s) passed schema/exposure/policy gates in %s\n' \
  "${#rendered_files[@]}" "$ARTIFACT_ROOT"
printf 'render-manifests: runtime convergence/readiness remains unproven by design\n'
