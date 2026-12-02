# Validating this candidate

The public suites exercise the native controller, physical A/B/TARGET processes, independent readers and the baselines. Reconstruct the frozen inputs from a Git checkout and run the [instructions](guide.md). SHA-256 checks establish file identity. The acceptance programs also check what was observed and what reached the external client.

| Evidence | What it establishes |
| --- | --- |
| [R016 reference](../../evidence/reference/r016.json) | Native iMac summary projected from the original result. The public runner evaluates each fresh trace and checks its measured fields. Historical parent metrics stay identified as R015 observations. |
| [R017 reference](../../evidence/reference/r017.json) | Six phase results projected from the frozen Linux audit. The public runner separately checks the trace and reruns the original assessment. |
| [R018 reference](../../evidence/reference/r018.json) | Frozen per-layout, per-policy and outage metrics. The public runner obtains new observations from SQLite, the target parser and the receiver. |
| [Public acceptance procedure](../../reproduction/suite.py) | Fresh runs, separate processes per profile, retained diagnostics, nonzero exit on failure. The code and data live in the public checkout. |

The source archive has SHA-256 `49f4083d855186d46a9bcf41736dd37e2dea0816cb1a5615ccb699c3588b1dd0`. Its manifest has SHA-256 `b5cf5fecaa47166a779abef695ecea61b86020e3adbe84423eeeeed2cd396f83`. The public manifest covers the tracked publication, including its documentation, reference metrics and provenance. Its own digest is verified against the identified Git commit or release record. Work directories, machine-specific traces and service credentials are generated outside the Git checkout.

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

## Release preparation

Review the controlled public fixture and third-party notices, retain the original license and authorship, and inspect the CI results for the proposed commit. The candidate version is `0.2.0-rc.1`; the original `v0.1.0` remains the demonstrator release. At an approved release, record the tag, commit, public manifest SHA-256 and exact archived files. Configure Zenodo for the existing repository only when publication is approved. Add the DOI to citation metadata after an identifier is actually issued. [GitHub guidance on archiving and citing software](https://docs.github.com/en/repositories/archiving-a-github-repository/referencing-and-citing-content)

