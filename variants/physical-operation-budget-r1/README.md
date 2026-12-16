# Physical operation budget, revision 1

This optional R014 research variant combines the existing Issue 01 and authenticated-workers R2 variants with the E1 HTTP launcher and a shared operation-admission budget. It does not replace the historical `r016/` tree or its evidence.

The durable SQLite ledger charges each newly admitted physical A, B or TARGET origin attempt before computation. A failed or interrupted attempt may consume an admission without a completed origin record. Returning an existing matching receipt does not consume another admission. The limit covers these origin admissions, not CPU time, every HTTP message, storage, or external effects.

A fresh session may have a finite cap, an explicit increasing cumulative budget plan, or unlimited admissions. Budget exhaustion is a typed refusal and not an execution result. The restart command is limited to the fixed, ordinary R014 reference fixture and reopens only a controlled, sealed pause in the same logical session. An unsealed interruption, changed source, changed state or invalid grant is refused. The local inventory seal is an integrity check for a trusted operator, not protection against someone who can rewrite the complete state and seal. No arbitrary crash recovery or exactly-once guarantee for external services is claimed.

The research fixture retains the original research behavior, including the known mismatched initial deliveries. Budget accounting is not a new correctness or safety guarantee for those deliveries.

## Assemble and use

Run from the repository root with CPython 3.10 or later on Linux or macOS. Use a new directory outside the checkout:

```sh
python3 -I -B -S variants/physical-operation-budget-r1/assemble.py --destination /tmp/p1-budget
python3 -I -B -S /tmp/p1-budget/run.py verify
python3 -I -B -S /tmp/p1-budget/run.py restart-run --work /tmp/p1-budget-session --cap 0
# A qualified pause exits with code 75. A separate operator grant allows the next segment.
python3 -I -B -S /tmp/p1-budget/run.py restart-run --work /tmp/p1-budget-session --cap 159 --resume --previous-cap 0 --grant-id first
```

For a fresh, unlimited reference session, use `run --work /tmp/p1-budget-unlimited`. `run --cap N` stops if the cap is exhausted; use `restart-run` from the start if controlled whole-group restart is required. `run --budget-plan FILE` accepts an increasing JSON array of cumulative caps and retries within the live worker group. These are explicit operator-approved grants.

## Verification

```sh
python3 -I -B -S variants/physical-operation-budget-r1/verify.py --repository . --work /tmp/p1-budget-gate
```

The gate checks the assembled source inventory, three reference runs (unlimited, live retry and six controlled restarts), operation identity and ledger projections, negative restart cases, typed refusal protocol, zero-cap behavior, concurrent admissions and grants, and receipt replay and rollback behavior. The reference regression checks existing semantics, not perfect application-level correctness. Public reference fixtures do not establish superiority over competing execution engines.

The overlay is restricted to the exact combined R016 source inventory and two pinned public launcher assets. The parent and new-source hashes are in `manifest.json`. See the [license](../../LICENSE) and [copyright notice](../../NOTICE) for this distribution.
