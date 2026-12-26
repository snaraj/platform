# Review an MPX handoff offline

Keep the existing writer in control. This helper has no cluster or Git client.
It cannot authorize a handoff, establish image provenance or prove that a
composition release exists. It never modifies the shared application source.

1. Independently verify the signed application source and pin, ARM64 image,
   archive, smoke results, Helm bytes and rollback copy. Run the composition
   repository's static input check against that pin. Keep its complete
   six-field release projection. The archive, OCI image and Helm render have
   different SHA-256 values. Never substitute one for another. Supply the
   exact four-field library pin from the verified application pin commit
   separately as `LIBRARY_PIN`. The helper compares all four identities
   including the archive digest. It cannot verify a signature or fetch bytes.
2. Obtain the proposed composition revision from independent review of the
   protected composition repository. Inspect the exact tree at that commit.
   Only a separately admitted release may supply the two static resources.
   Never put the controller, selection, local build artifacts or catalog there.
   If no such revision exists, stop at synthetic validation.
3. In private scratch space create an independently reviewed selection JSON
   with keys `bundle` (full composition commit), `pin` (full application pin
   commit), `version` (three-part workload version), and `release` (the exact
   projection above). Use sorted keys recursively, two spaces of indentation
   and a final newline. Keep it separate from the candidate.
4. Supply a private immutable MPX plan directory containing only
   `controller.json` and `mpx/<Helm SHA-256>/` with the generated
   `library.yaml` and `kustomization.yaml`. Match those two files byte for
   byte against the separately reviewed composition tree. The plan must use
   the dedicated `mpx-bundle` source and `mpx-reconciler` identity in
   `flux-system`. The helper does not create that identity.

Run in a private terminal. The only successful output is a suspended source
proposal. A failed check emits no proposal. Never pipe the output to a cluster.

```sh
python3 -IBS scripts/mpx_handoff.py "$PLAN" "$SELECTION" "$LIBRARY_PIN"
```

## Stop conditions and recovery

Review the [source fields](https://fluxcd.io/flux/components/source/gitrepositories/)
against installed APIs. Verify the independently approved commit and sparse
path again against the actual ready artifact before considering any controller.
Reject extra files, stale revisions, substitutions, undeclared credential
references and any need to expand access. Leave both objects suspended
until separate activation review. No bootstrap, service, new permission,
new source path in the shared selector or live change is part of this procedure.

Require the existing restricted identity and admission proof, verified
deny-all enforcement, retained volumes, tested backup restore and both
current and rollback images already present on the bound node. Quiesce and
fence the prior writer only during a separately approved handoff. Compare
server-side dry runs to the signed output and stop on any ownership conflict.
Never force adoption. On failure discard the proposal. If activation was
separately authorized, suspend and drain the sole writer before restoring
the previous reviewed commit, exact image and path. Verify rollout,
read-only playback and collection integrity before resuming a single writer.
