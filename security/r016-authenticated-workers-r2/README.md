# R016 authenticated-workers security variant, revision 2

This directory defines a derived security variant of the historical R016 release. The parent is Git commit
`dc725eb24d165bb1ea75cc3fd500a24cacd5f93a`; no file in the checked-in `r016/` tree or its historical provenance is
relabelled or replaced.

Revision 2 authenticates every R014 `/origin` and `/commit` request with a role-specific per-run controller MAC. The
MAC binds the HTTP method, path, canonical body, worker role, worker epoch, and a 192-bit nonce. The worker stores a
nonce only in the same SQLite transaction as the authorized operation, so failed authentication has no origin,
effect, nonce, or wire-ledger side effect. TARGET commits additionally require a dispatch MAC over the complete
effect body and `COMMITTED` outcome. The controller emits that capability only after its existing `SENDING` state and
`u_dispatch` payload/revision binding are durable.

## Assemble and use

From the repository root, build a separate checkout directory:

```sh
python3 -I -B -S security/r016-authenticated-workers-r2/assemble.py \
  --repository . --destination /tmp/p1-r016-auth-r2
```

The assembler reads the exact parent commit through Git, verifies every patched parent blob, applies `source.patch`
only in the destination, and verifies every result hash. Run R016 entry points from `/tmp/p1-r016-auth-r2`, not from
the frozen historical tree.

The isolated integration gate is:

```sh
R016_AUTH_R2_ROOT=/tmp/p1-r016-auth-r2 \
python3 -I -B -S security/r016-authenticated-workers-r2/tests/test_runtime.py
```

Revision 1 is identified in `revision-1.json` by the exact digest of the hosted reviewed patch. Revision 2 replaces
its in-place publication model with this overlay, retains the same enforcement design, adds nonce-side-effect and
successful restart/recovery assertions, and keeps all runtime evidence explicitly unclaimed until the gate is run.

## Files

- `manifest.json` is the machine-readable parent/result provenance and changed-source inventory.
- `source.patch` is the complete source and historical-gate diff applied to the parent checkout.
- `assemble.py` is the fail-closed assembly and migration mechanism.
- `tests/test_runtime.py` is the isolated integration entry point.
- `VERIFICATION.md` records the static review and the intentionally unexecuted runtime command.
- `revision-1.json` preserves the identity and inventory of the reviewed revision-1 proposal.
