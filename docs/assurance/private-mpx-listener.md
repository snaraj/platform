# Acceptance plan for private MPX listening

[ADR 0020](../adr/0020-private-mpx-listener.md) keeps access disabled.
All checks below are pending. They describe evidence for a future authorized
trial. They do not authorize enrollment, traffic or changes to live systems.

An independent verifier records pass, fail or unknown for each gate against
the exact builds, policy generation and observation window. Keep source
checks, model results, provider evidence, deployed enforcement and physical
playback distinct. Report only redacted outcomes, synthetic counts, timings
and limitations. Stop on missing, stale, incomplete or contradictory proof.
After any partial setup, complete recovery even if a deadline has passed.

## 1. Establish eligibility and the original baseline

- Confirm current terms for sustained private audio. Require permanent free
  entitlement without metering, trials, paid components or automatic upgrades.
  Require complete schema-verified, read-only account evidence across all
  pages for subscriptions, current billable cost, billing history, unpaid
  balances, debt and certificates. Verify every subscription is permanently
  zero-priced, every amount is zero and no paid certificate product exists.
  Omit a monetary field or inventory page in a synthetic case and require
  unknown. An audit conflict blocks progression.
- Compare the default render with the approved baseline. Require no new route,
  listener, grant, storage or connector. Repeat with absent selection,
  invalid inputs and restart. Independently verify admission of the exact
  signed workload and denial of altered identity, privileges or mounts.
  Establish resource limits and measure peak demand and recovery headroom
  under concurrent use before accepting capacity.
- Record effective access for existing clients and endpoints, including
  policy order, resolution, fallback and administration. Preserve this
  comparison through every stage. A changed existing decision fails even
  if the proposed phone path works.

## 2. Prove denial before allowing a synthetic read

Use independently checked policy decisions and isolated fixtures for
excluded targets. Do not contact unrelated endpoints. Prove denial before
enrollment and again with the phone enrolled but no access granted.

| Vary one condition at a time | Required result |
| --- | --- |
| Same user on another device, different user, stale posture or removed device | No access. An identity match alone never suffices. |
| Other hostname, subdomain, alias, raw address, alternate address family outside the binding, wrong port or non-TCP traffic | No alternate path through resolution, routing or fallback. |
| Other client, other connector, unrelated service or administrative destination | No new access. Existing clients keep precisely their original permissions. |
| Wrong peer, changed pin, expired identity or missing device proof | Mutual authentication fails before disclosure. No fallback to a less restrictive transport. |
| All conditions satisfied in an authorized synthetic window | Correlate the exact private route, connector, service and authenticated session. Verify absence of public ingress, CDN delivery and transport interception. |

## 3. Qualify one synthetic recording

Use a disposable catalog and a silent recording with independently known
bytes, frame count and duration. Keep the desktop player closed. Require
explicit selection in the phone app, an empty isolated session and only
the expected read scopes. Deny control, edits and additional recordings.

- Admit one claim when requests compete for one grant. Refuse a second
  claim, a different channel and reuse after restart or restoration of old
  state. Require independent issuance evidence beyond a local replay test.
- Verify identity, generation, digest, offsets, lengths and final integrity.
  Test an equal-size replacement, a stale generation, a truncated reply
  and interruption during final delivery separately. Require refusal and
  discard of unverified output.
- Set reviewed limits before the trial. Measure from final validation
  through confirmed drain, including startup. Reject equality at a deadline,
  clock reversal and any extension of an earlier cutoff. Measure received,
  verified, submitted and drained frames separately. Require the reference
  count and terminal completion.
  Silent output cannot establish audibility.

## 4. Withdraw and restore

Test expiry, explicit revocation and device removal separately during a
blocked read, active playback and final drain. Verify that new requests
fail and established access ends within independently approved bounds.
Verify device removal at the provider and grant retirement at the service
independently, even with a stalled reader or absent client. Stop scheduling,
discard queued output and reject late completions. Measure the last accepted
byte and output stop. Account for already delivered bytes and hardware buffering.

Restore denial first. Withdraw the grant, close the session and reconcile
only the trial additions. Verify no residual access after restart. Compare
all existing decisions, endpoints, administrative access, collection state
and costs with the original baseline. Repeat after interrupted setup and
interrupted teardown. Missing restoration evidence blocks any next trial.

## 5. Consider a separate authorized library trial

Only after synthetic success and independent restoration, recheck eligibility
and denial. Require separate authorization, a fresh grant and a verified
read-only projection. With the desktop player closed, select one authorized
recording in the ordinary phone app. Confirm playback starts before full
fetch, then verify pause, seek, resume and stop. Reject stale copies without
substitution. Verify unchanged originals and no unintended retained copy.
Repeat withdrawal and baseline verification. Record any remaining playback
acceptance separately.
