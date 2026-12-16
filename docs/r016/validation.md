# Validating this candidate

The public suites exercise the native controller, physical A/B/TARGET processes, independent readers and the baselines. Reconstruct the frozen inputs from a Git checkout and run the [instructions](guide.md). SHA-256 checks establish file identity. The acceptance programs also check what was observed and what reached the external client.

| Evidence | What it establishes |
| --- | --- |
| [R016 reference](../../evidence/reference/r016.json) | Native iMac summary projected from the original result. The public runner evaluates each fresh trace and checks its measured fields. Historical parent metrics stay identified as R015 observations. |
| [R017 reference](../../evidence/reference/r017.json) | Six phase results projected from the frozen Linux audit. The public runner separately checks the trace and reruns the original assessment. |
| [R018 reference](../../evidence/reference/r018.json) | Frozen per-layout, per-policy and outage metrics. The public runner obtains new observations from SQLite, the target parser and the receiver. |
| [Public acceptance procedure](../../reproduction/suite.py) | Fresh runs, separate processes per profile, retained diagnostics, nonzero exit on failure. The code and data live in the public checkout. |

The source archive has SHA-256 `49f4083d855186d46a9bcf41736dd37e2dea0816cb1a5615ccb699c3588b1dd0`. Its manifest has SHA-256 `b5cf5fecaa47166a779abef695ecea61b86020e3adbe84423eeeeed2cd396f83`. The public manifest covers the tracked publication, including its documentation, reference metrics and provenance. Its own digest is verified against the identified Git commit or release record. Work directories, machine-specific traces and service credentials are generated outside the Git checkout.

## Observed candidate results

Four clean local clones of scientific commit `29348a355f4d55704816a50278938eaf3c1c8d54` completed all 13 suite entries and the joint R018 check. The Linux x86-64 container ran Debian with CPython 3.10.21, no external network, an unprivileged user and a read-only source mount. The macOS x86-64 machine ran three separate environments with 3.10.11, 3.12.10 and 3.12.16. All eleven portable JSON summaries have identical SHA-256 across the four runs. The unit suite had 10 tests, the demonstrator had 14. Integrity verification passed before and after each run and Git reported a clean checkout. [Acceptance receipts](../../evidence/validation/acceptance.json) · [Fresh portable results](../../evidence/validation/portable-results.json) · [Original source integrity](../../provenance/r016/source-verification.json)

- On the two-spelling migration trial R015 returned 8/9 correct and R016 9/9. Both used 54 physical parser calls, and the independent direct method obtained 9/9 with 13. The ordinary two-class run returned nine correct final answers, recorded two initial wrong sends, and kept the healthy class available during a real interruption.
- After hidden parser drift R018 measured 23/24 with periodic control and 75 parser calls, 24/24 with pre-delivery checking and 80 calls, and 24/24 with direct parsing and 28 calls. Both P1 policies made two wrong initial sends.
- For each of two SQL generators, P1 served 27/27 in-scope cases early and classified 198/198 held-out cases with its frozen rule. The fitted classical model also achieved 198/198. P1 used 71 training calls per generator. The independent active learner used 11 and 10. The budget and designed hypothesis family define this comparison.
- The public Git fixture matched every one of the 25 client decisions in each of three configurations against direct Git. The GTFS comparison passed all four pairs for each of two questions. The two R012 parser panels matched their original trace hashes.

The audit profile crosswalk is D0 = `demo`, T1 = `unit`, C1 = `quickstart`, C2 = `classes`, C3 = `values`, C4 = `files`, C5 = `git`, C6 = `gtfs`, C7 = `parser`, C8 = `r016`, C9 = `r017`, C10 = `sql` and C11 = `policy`. N1 is the separate private formal receipt. The public replacement for the historical Git bundle has different objects and an independently defined identity. [Disposition of historical inputs](historical-evidence.md)

The private reference was independently reconstructed from the SHA-256-pinned developer archive. A fresh native macOS R016 run passed all ten phases and matched the original iMac summary. Its formal R017 identity check covered 2327 files, 671 core paths and six measurement phases. The original Linux R017 `--zapisz` and R018 `--powtorz` entry points also passed in a local container without external networking. Their output archives verified 14 and 13 entries respectively. Only the aggregate receipt is included here. [Formal reference receipt](../../evidence/validation/formal.json)

The hosted R016 suite uses CPython 3.10.21 on Ubuntu 24.04 (x64 and Arm64) and 3.12.10 on macOS 26 (Intel and Apple silicon) and macOS 15 (Apple silicon). Both workflows check the runner, kernel and Python architecture and record their values in the job summary. The full acceptance job then verifies the manifest, exercises every public profile and compares the eleven portable summaries. [R016 workflow](../../.github/workflows/r016.yml) · [Demonstrator workflow](../../.github/workflows/verify.yml)

The macOS R016 jobs use the SHA-256-pinned native python-build-standalone distribution. The GTFS worker starts a loopback HTTP server before reporting readiness and has 30 seconds to do so. Each macOS acceptance job records the loopback reverse-lookup time for both the standalone interpreter and the setup-python framework build. The demonstrator continues to use the framework build. [Runtime setup and digests](../../.github/scripts/setup_macos_python.sh) · [GitHub Actions investigation](https://github.com/actions/setup-python/issues/1223)

A separate Linux system-call observation covered `quickstart`, `values`, `sql` and `r017`, including child processes. It recorded checkout paths opened successfully, executed Python entry points, SQLite database names and IPv4/IPv6 addresses seen by `connect` or `bind`. All four used only `127.0.0.1`, and reproduced their portable digests. The values run opened the derived R009 verifier ZIP. The SQL profile also opens original sources when copying its laboratory tree, and these copies contribute to its observed file count. [Observed dependencies](../../evidence/validation/linux-observed.json)

The original compact demonstrator opened a TCP connection for every stage POST. Its SQL example timed out at TCP connection setup on macOS, including in an isolated run. In a separate diagnostic, three of eight unchanged SQL runs crossed the five-second handshake timeout. The remaining five produced the archived JSON. The candidate reuses one HTTP/1.1 connection per client and stage. Each operation still crosses a real HTTP boundary. Errors after a POST propagate to the caller. Acceptance includes concurrent calls, a second client and a deliberately lost response after delivery. [Transport measurements](../../evidence/validation/demo-transport.json) · [Regression tests](../../tests/r016/test_demo_transport.py)

With the same measurement program, four of eight original runs returned the expected report and used 1,595 successful TCP connections each. All eight corrected runs returned the same report using eight connections each. Another 24 runs across three macOS Python versions produced that result. Run `python3 -I -B -S reproduction/demo_transport.py --runs 8` to repeat the measurement. Add `--checkout /path/to/clean/old/checkout` to measure a historical revision. A timeout or a different result makes the command exit nonzero. [Measurement program](../../reproduction/demo_transport.py) · [Measured results](../../evidence/validation/demo-transport.json)

## Independent acceptance

1. Obtain the identified candidate commit and record its hash. Run the integrity check from a clean checkout. Use a new environment and empty work directories.
2. Run the example and read the completed ID after the services have stopped. Compare its value to an independent parser result. Confirm that retrying adds zero new physical TARGET events.
3. Run all scientific and software profiles. Keep exit codes, measured counts, comparison results, environment versions and the SHA-256 of each portable result. Inspect the first wrong delivery separately from the final answer.
4. Repeat on another supported operating system. Compare semantic receipts and exclude host timings from cross-machine equality. Document any divergent outcome, including a too-small execution budget or an undeclared file read.

A local clone is sufficient before publication. Replace the source argument below with the path to the candidate.

```sh
git clone --no-local --branch publication/r016-full-implementation /path/to/candidate p1-clean
cd p1-clean
python3 -I -B -S reproduction/verify.py
python3 -I -B -S reproduction/suite.py --suite all --jobs 2 --work ../p1-validation
```

## Historical release preparation for v0.2.0

These instructions document the original release. For the current checkout, see the [software license](../../LICENSE).

The full R016 C81 research implementation is prepared for the proposed `0.2.0` release. It is distinct from the original compact demonstrator `v0.1.0`, which remains available under its historical tag. This metadata change does not create a Git tag or GitHub Release.

After this metadata PR is merged and its CI passes, create `v0.2.0` from the exact reviewed `main` commit. Record the tag, commit, public manifest SHA-256 and exact archived files. Preserve the existing PolyForm Noncommercial license and authorship. Configure Zenodo for this repository only after separate publication approval. Add a DOI to citation metadata only after Zenodo or another DOI registration agency actually issues it. [GitHub guidance on archiving and citing software](https://docs.github.com/en/repositories/archiving-a-github-repository/referencing-and-citing-content)
