# Runtime acceptance of the R2 variants

From a Git checkout containing the historical parent commit:

```sh
python3 -I -B -S security/r016-authenticated-workers-r2/verify_variants.py --work ../p1-r2-check
```

The command verifies the public manifest, reconstructs both variants in temporary directories, checks all R016 hashes, and runs the five original integration methods for each variant. Logs and a JSON receipt are written to the new work directory. Use `--variant r2` or `--variant combined` for an individual run.

The original fixture calibrates at 1 and 5, so the intended dispatch at point 5 takes the physical fallback path before the restart boundary. The source-pinned test adapter retains the original assertions, widens the domain to 1–7, calibrates at 1 and 7, and uses point 6 for the later neighbour. It recomputes the test contract's point budget and context. Neither historical nor patched runtime sources are changed. The original unadapted failure remains recorded in `SECURITY-R2-002-RESULTS.md`.

Run the historical reproduction profiles and Issue 01 negative control on the unchanged public checkout. A historical pin rejection or a negative control bound to already-corrected code is not a functional regression result.

These tests cover local worker authentication, dispatch binding, nonce replay, legitimate operations and recovery for the specified fixture. They do not establish isolation from processes with access to the keys or exactly-once behavior for arbitrary targets. See `THREAT-MODEL.md`.
