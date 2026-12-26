# ADR 0019 — One existing Deployment for the MPX reconciler

Proposed for offline review under [issue #470](https://github.com/snaraj/platform/issues/470).
Runtime admission and activation require separate operator decisions.

## Decision

Keep the [operator artifact](../runbooks/artifacts/mpx-bootstrap.json)
outside every reconciliation root. It describes a dedicated, suspended source
and reconciler under ADRs 0003 and 0004. The existing controller installation,
application source, selectors, grants and network policies remain unchanged.
The release operator authenticates both inputs. The public composition tree
contains a zero image digest. The private selection supplies one verified
digest to Flux. The reconciler sees only one version at a time.

Use an isolated ServiceAccount with token automount disabled. A separate Role
in the controller namespace permits only the Kustomize controller to impersonate
that account. Another Role grants it get and patch on the named Deployment
in the workload namespace. There is no workload creation, deletion, status,
scale, Secret, policy or storage grant. Omit health checks and disable waiting.
The operator must prove convergence independently. A controller version that
needs more verbs stops the handoff.

## Threat model

A Deployment patch can replace the entire pod template. A name restriction
alone cannot enforce the image, command, mounts or workload identity. Even
server-side apply can attempt creation if an object disappears. Require an
independently verified, fail-closed admission restriction for this specific
caller **before either binding**. Require the existing object, reject creation
and any edit outside the approved projection, and constrain the final admitted
pod shape including mutations and defaults. Confirm the effective permissions
of both identities, including every group membership and inherited grant.
A second binding or another writer can invalidate an otherwise correct plan.

An exact source commit and two byte comparisons limit what Flux should build.
They cannot stop a malicious second reconciler, prove a pin authentic, prove
controller behavior or establish enforcement. The independent restriction
must still hold if the Git objects or a controller drift. Any mismatch, stale
evidence, lost enforcement or inability to prove a single writer blocks use.
Never add a broader fallback role. See the [bootstrap procedure](../runbooks/mpx-bootstrap.md)
for the admission gate, order of operations and rollback.

## Consequences

The two static directories support a reversible selection without a parallel
writer. Moving between releases requires a new approval and admission check.
The previous [offline handoff](../runbooks/mpx-handoff.md) stays separate.
An earlier controller plan, a successful render or a platform source release
cannot activate this path.
