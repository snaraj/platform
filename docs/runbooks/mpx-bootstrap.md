# Verify a suspended MPX bootstrap

[ADR 0019](../adr/0019-mpx-bootstrap.md) defines the boundary. This procedure
produces a private review document. It changes no cluster state. Keep the
existing writer in control. Never apply the [template](artifacts/mpx-bootstrap.json),
pipe the output to a cluster, or add these objects to a shared reconciler.

## Establish the independent inputs

Use private immutable scratch space with restricted permissions. Supply real
paths without links or parent traversal. Files must be regular, single-link,
non-executable and at most 16 KiB. Keep every approval, digest, dry-run result
and generated document out of Git. Authenticate the inputs independently of
the submitting worker. The checker validates agreement and cannot authenticate
the operator, the evidence or an export's Git origin.

1. Verify the protected composition commit, its review and tree. Export only
   its `mpx` subtree as `MPX_DIR`. The export must contain both `0.4.0/` and
   `0.3.0/`, each with only `library.yaml` and `kustomization.yaml`. The
   public Deployment fingerprint fixes every byte including the zero image
   digest. Only the two version annotations vary. Each local index names
   just that file. Compare the exported bytes with Git independently.
2. Verify the signed application source, library pin commit, ARM64 archive,
   loaded image, Helm render and rollback material separately for each version.
   Use the [handoff](mpx-handoff.md) selection JSON format for `SELECTION`.
   Its only fields are `bundle` (full composition commit), `pin` (full pin
   commit), `version` and `release`. The release fields are `application`,
   `platform`, `sourceSha`, `ociImageDigest`, `archiveSha256` and
   `helmManifestSha256`. Use sorted keys recursively, two spaces of indentation
   and a final newline. Supply the separately authenticated library JSON
   containing `source`, `image`, `archive` and `manifest` as `LIBRARY_PIN`.
   Check the exact release projection against the composition checker.
3. Independently reproduce the selected Deployment. Replace only the one
   zero-digest image string in the selected `library.yaml` with the full
   `localhost/mpx@sha256:…` image from the pin, retaining every other byte.
   Compare this with the Deployment in the verified Helm render. Its full
   Helm hash also covers policy and differs from this Deployment hash.
   Confirm the preloaded image and the retained storage and network isolation
   already exist. Neither policy nor storage belongs in this source.

## Require the admission decision first

The operator responsible for runtime protection must independently prove
enforcement for the impersonated identity before generating any grants.
Check the current object's identity and ownership, exact effective permissions,
the complete allowed Deployment and pod template, denied changes and denial
on admission failure. Require refusal of creation, other targets, arbitrary
pod edits, extra containers, different images, volume or service account
changes and any unapproved metadata or spec change. Bind the decision privately
to the current cluster, object UID, enforcement revision and validity window.
Stop if any binding is absent, stale or changes. A supplied JSON file alone
cannot prove enforcement.

Supply `ADMISSION` as a separately authenticated JSON record with exactly
these fields. The receipt summarizes the operator's private proof.

| Field | Required value |
| --- | --- |
| `subject` | `system:serviceaccount:flux-system:mpx-reconciler` |
| `target` | `apps/v1/namespaces/mpx/deployments/library-mpx` |
| `bundle`, `version`, `image` | Exact composition commit, selected version and full local image |
| `selectionSha256` | Lowercase SHA-256 of the exact selection file |
| `deploymentSha256` | Lowercase SHA-256 of the independently projected Deployment bytes |
| `existingOnly`, `failClosed`, `pinnedPodOnly`, `denyOtherChanges` | All four JSON booleans must be true |

## Render and verify privately

Choose an unused output path. Review each object against the independent
authorization. A refusal invalidates the entire output, including any partial
file. Verification requires the exact canonical bytes and succeeds silently.

```sh
umask 077
set -C
python3 -IBS scripts/mpx_bootstrap.py render "$MPX_DIR" "$SELECTION" "$LIBRARY_PIN" "$ADMISSION" > "$PLAN" &&
python3 -IBS scripts/mpx_bootstrap.py verify "$MPX_DIR" "$SELECTION" "$LIBRARY_PIN" "$ADMISSION" "$PLAN"
```

There are seven objects. The account and two Roles carry no bindings by
themselves. Both Flux resources are suspended. The two RoleBindings come last.
Verify the exact grants before considering either binding. The sole source
uses an anonymous commit pin and one sparse directory. The Kustomization
selects that same path with a single digest override. It orphans on deletion,
never forces or prunes and has no health watch. Check that the installed
controller supports these fields and that the built output matches the
projected Deployment with no additional resources.

## Operator gates and rollback

Any installation, dry run or activation is separate work. Require independent
server-side dry-run comparison, intact admission protection, absent conflicting
bindings, the exact existing Deployment, tested recovery and an exclusive
writer handoff. Check final admitted fields, field ownership, source revision
and actual artifact contents before allowing reconciliation. Stop if the
controller needs another permission, a policy exception or network change.
The operator must separately verify rollout, application health, playback
and retained data. A successful reconciliation alone cannot prove those.

Rehearse both selections in isolation. For rollback, fence the writer, suspend
and drain reconciliation, then verify a fresh selection, pin and receipt for
`0.3.0`. Reuse the same object names. Switch the sparse directory, path and
digest together while suspended. Never run parallel sources or merge both
directories. Verify the new artifact before any separate resume decision.
On lost enforcement or failed proof, stop the writer, withdraw the new
bindings under operator control and retain admission protection until access
is proven absent. Leave the workload and data intact. Never force ownership,
delete the Deployment or fall back to a broader account.
