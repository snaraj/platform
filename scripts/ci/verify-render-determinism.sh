#!/usr/bin/env bash
# Prove the canonical render is deterministic: two independent renders must
# produce byte-identical artifacts. Nondeterminism in rendered manifests would
# make every hash-bound review and the assurance ledger's evidence hashes
# unreproducible, so a mismatch fails closed with the exact differing files
# (never their contents, which could be lengthy).
#
# The render mode is read from the authoritative release state rather than
# pinned. Scaffold is only the authoritative mode while every release is still
# inert; once one site is promoted the renderer refuses --scaffold by design,
# so a hardcoded flag would report a release-state refusal as a determinism
# failure on every later pull request. Selecting the mode keeps this a
# determinism proof in every state and keeps it fail-closed: an unavailable or
# unrecognized mode stops the gate instead of silently falling back.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

die() {
  printf 'render-determinism: NO-GO: %s\n' "$*" >&2
  exit 1
}

mode=''
mode="$(python3 -B "${repo_root}/scripts/validate_release_transition.py" select-mode)" ||
  die 'authoritative release transition mode is unavailable'
case "$mode" in
  scaffold|transition|release) ;;
  *) die "unsafe release transition mode: ${mode}" ;;
esac

bash "${repo_root}/scripts/render-manifests.sh" "--${mode}" --prove-determinism >/dev/null
printf 'render-determinism: PASS two independent %s renders are byte-identical\n' "$mode"
