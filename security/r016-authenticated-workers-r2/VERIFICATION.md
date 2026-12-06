# Revision 2 verification report

Parent commit: `dc725eb24d165bb1ea75cc3fd500a24cacd5f93a`

Verification mode: static. Runtime checks were not performed, and this report does not claim an observed test result.

## Static source result

- `SERVICE_R014.Node.authenticate` rejects missing, malformed, forged, and replayed controller credentials before
  endpoint dispatch. Its nonce insert shares the operation transaction, while the handler rolls back and suppresses
  wire logging for failures before authentication.
- `dispatch_binding` covers the complete commit body, TARGET role and epoch, method, path, and committed outcome.
  `VALUE_ADAPTER_R013.Adapter.remote_commit` checks durable `SENDING` and `u_dispatch` payload/revision state before
  minting that MAC.
- Existing origin and effect uniqueness checks remain after authentication. A legitimate retry uses a fresh nonce and
  reaches the original idempotent receipt path; replaying an already-consumed nonce is refused.
- The R014 integration gate asserts unsigned side-effect freedom (including the nonce table), forged dispatch
  refusal, nonce replay refusal, valid origin/commit, fresh-nonce idempotence, successful restart after
  `SEND_STARTED_DURABLE`, stale-generation recovery, and the existing class/publication behavior.
- `assemble.py` verifies the immutable parent blobs, applies the complete patch only to a separate destination, and
  verifies result hashes. Historical R016 paths and provenance remain parent bytes in this checkout.

## Runtime command retained for execution

Environment: an isolated temporary assembly rooted at `/tmp/p1-r016-auth-r2`, CPython isolated mode, no third-party
dependency installation, and per-test temporary worker state.

```sh
python3 -I -B -S security/r016-authenticated-workers-r2/assemble.py \
  --repository . --destination /tmp/p1-r016-auth-r2
R016_AUTH_R2_ROOT=/tmp/p1-r016-auth-r2 \
python3 -I -B -S security/r016-authenticated-workers-r2/tests/test_runtime.py
```

Outcome: not run under the requested static verification mode. No runtime log or result artifact was produced.
