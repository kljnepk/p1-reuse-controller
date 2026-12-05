# Issue 01 — idempotent dispatch overlay

This directory carries the locally reviewed Issue 01 implementation as an explicit overlay on the immutable P1 R016 v0.2.0 source. The historical `r016/` tree remains byte-for-byte unchanged. No claim is made here that the broader R014 runtime can reach every RETRY path; the accepted no-effect TARGET path observed FALLBACK.

## Contents

- `sources/r016/KOD/`: the four Issue 01 modules, including the accepted 4A changes and the small unsampled-result correction from the 4A receipt.
- `issue-01-overlay.patch`: reviewable source diff from v0.2.0 to those four overlay modules. It is a zero-context review patch for a copy only; apply it only after checking `source-pins.json`, with `git apply --unidiff-zero --check --whitespace=error`. The deterministic reconstruction script does not use this patch. Never apply it to the frozen repository tree.
- `source-pins.json`: base and variant SHA-256 pins.
- `reconstruct.py`: verifies pins and creates a separate corrected R016 tree; it refuses to overwrite a path or write inside this checkout.

## Reconstruct and test

From the repository root, choose a new output directory outside this checkout:

```sh
python -I -B -S variants/issue-01-idempotent-dispatch/reconstruct.py --dest /private/tmp/p1-issue-01-r016
python -I -B -S -m unittest discover -s tests/r016 -p test_issue01_value_outcome.py -v
```

The regression test imports `VALUE_OUTCOME_R013.py` directly from the pinned overlay and exercises the real `build()` and `stored()` functions with isolated SQLite `:memory:` fixtures. It covers an unsampled effect with no POST observation, reconstruction of a pre-existing durable result, and audited cases with equal and distinct request/effect IDs. The integration test does not run services or claim runtime reachability of RETRY.

The top-level public manifest includes this overlay, its test and reconstruction helper. Historical source and source-manifest entries retain their original hashes.
