# ADR 0020 — Keep the private MPX listener disabled

Proposed under [issue #482](https://github.com/snaraj/platform/issues/482).
**Access remains blocked.** This decision defines what would have to be
proved for one designated phone to play a selected library with the desktop
player closed. It grants no access and changes no endpoint or policy.

## Decision

Keep the service absent by default. Evaluate a dedicated Cloudflare One
private hostname route, a dedicated outbound connector and an isolated
read-only MPX service. The only candidate application flow is from the
designated phone to that exact private name on one fixed TCP port. The
phone receives no administrative rights. Keep administration on the
existing Mac-only path. The desktop player is never a relay.

Cloudflare documents [private hostname routing][private] separately from
[publishing an application][public]. The latter exposes a public hostname.
Exclude public DNS, public addressing, CDN delivery, shared connectors,
subnet routes, wildcard or subdomain matches and alternate paths. Keep
[ADR 0015](0015-per-site-tunnels.md) unchanged. Disabling caching would
leave a public route public.

A route determines where traffic goes. Cloudflare describes broad access
for [enrolled devices][private] by default. Require independent proof of denial
**before** admitting a phone. Only the approved user on the designated
device with current posture may reach this single destination and port.
Verify both name resolution and effective forwarding. Stop if the design
requires expanding a resolver route or changing an existing policy.
A hostname route alone cannot prove port or device restrictions.

The connector may forward application traffic only to the reader. Confine
its own transport dependencies independently. The reader accepts only
that connector, has no outbound or administrative access and authenticates
the app end to end. Bind a short-lived, revocable read grant to the peer,
channel, library and session. Reject control, writes and caller-selected
authority. Preserve existing access under [ADR 0018](0018-host-hardening-and-segment-isolation.md).

## Options

| Option | Value | Cost or limitation |
| --- | --- | --- |
| Isolated read-only catalog projection | Publish a complete immutable view of only approved recordings. Keep the sole catalog writer separate. | Needs verified generation and file identity, space for updates and withdrawal of stale views. It supplies no transport or authorization. |
| Opt-in reader service | A separate process can enforce grants and cancel individual reads independently of desktop playback. | Adds a workload, connector, peer authentication and recovery obligations. Reject a proxy to operator commands or a sidecar that inherits write access. |
| Leave disabled | Preserves denial and existing service behavior. | Independent phone listening remains unavailable. This is the selected state. |

If the gates become achievable, evaluate the reader **with** the projection.
A read-only media mount alone lacks a catalog. A shared writable catalog
would let the reader affect the writer. Keep derived caches and session
state separate. Serve only a verified generation and reject an unavailable,
changed or unprepared copy.

## What blocks admission

- **Terms and price.** [ADR 0006](0006-cloudflare-zero-spend.md) supplies
  no permission for this use. Require affirmative terms for sustained
  private audio and permanent zero-cost entitlement for every dependency.
  Private routing, small ranges and a zero invoice prove none of these.
- **Audit coverage.** The [account audit](../../scripts/cloudflare-account-audit.sh)
  checks an exact tunnel set and rejects private routes and custom device
  profiles. The candidate would conflict in that scope. Preserve those
  findings. Require a reviewed way to account for the entire proposed
  boundary and prove existing decisions unchanged. Unknown scope blocks use.
- **Isolation and capacity.** [ADR 0019](0019-mpx-bootstrap.md) provides
  no authority to create this service. Require independent admission,
  default denial and measured headroom for the entire path, including
  competing workloads and recovery. No capacity is reserved here.

Platform owns provider assurance, enforcement prerequisites and recovery.
Application composition needs a separate reviewed workload decision.
MPX owns the reader, projection and grant lifecycle. The client owns peer
verification, explicit selection and output retirement. The related
[listener](https://github.com/snaraj/mpx/issues/37),
[trial](https://github.com/snaraj/mpx/issues/78) and
[phone work](https://github.com/snaraj/mpx/issues/92) retain their own gates.

## Consequences

Apply the [acceptance plan](../assurance/private-mpx-listener.md) before
reconsidering access. Require synthetic qualification, verified restoration
and a new grant before any authorized collection trial. Failure or unknown
evidence keeps access disabled. Revisit through review when the evidence,
provider terms or isolation design changes. Publishing this record neither
deploys a service nor completes playback acceptance.

[private]: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/private-net/cloudflared/connect-private-hostname/
[public]: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/routing-to-tunnel/
