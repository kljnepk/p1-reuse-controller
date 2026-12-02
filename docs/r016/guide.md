# Running the full R016 controller

Use a clean checkout, a system Git with local clones and Trace2, and CPython with SQLite, the SQLite JSON functions, multiprocessing, loopback TCP, POSIX signals and `fcntl`. The program runs on Linux and macOS. The services generate local authentication material for one run and bind to loopback. The standard library supplies all runtime dependencies. The parser under test is separately pinned. [Component versions and terms](../../THIRD_PARTY_NOTICES.md)

From the repository root, an isolated environment can be created without installing packages. Keep work directories outside this checkout. Every command below uses a different new work directory.

```sh
python3 -m venv --without-pip ../p1-venv
../p1-venv/bin/python -I -B -S reproduction/verify.py
../p1-venv/bin/python -I -B -S reproduction/r016/quickstart.py --work ../p1-example --example
```

The example creates a public contract, launches A, B and TARGET, initializes C81, submits a request for 40, reads the durable response and sends the identical request again. It independently evaluates the pinned parser. The expected numeric value is 40.0, encoded as binary64 `0x1.4000000000000p+5`. The retry adds zero TARGET wire events. Services stop when the command exits. The JSON result is saved in `../p1-example/example.json`. The work directory holds SQLite state and per-run service credentials and belongs to the caller.

To submit a different supported coordinate, choose another work directory. The ordinary contract defines the admissible values. [Example input](../../examples/r016/ordinary.json) · [Experiment protocol](../../r016/POMIARY/KLASY_R014/PROTOKOL.json)

```sh
../p1-venv/bin/python -I -B -S reproduction/r016/quickstart.py --work ../p1-custom --id sample-02 --coord "$(cat examples/r016/ordinary.json)"
```

The native entry point is `r016/KOD/CONTROLLER_C81.py`. A deployment supplies a valid `PUBLIC_CONTRACT.json`, service readiness records and role processes. The public starter constructs these inputs through the original worker manager. After a successful example the completed request is available from the persisted router state.

```sh
../p1-venv/bin/python -I -B -S r016/KOD/CONTROLLER_C81.py --code r016/KOD --work ../p1-example --read-result first-public-client
```

## Experiments and tests

```sh
../p1-venv/bin/python -I -B -S reproduction/suite.py --suite fast --work ../p1-fast
../p1-venv/bin/python -I -B -S reproduction/suite.py --suite all --jobs 2 --work ../p1-full
../p1-venv/bin/python -I -B -S reproduction/compare_results.py ../p1-full
../p1-venv/bin/python -I -B -S reproduction/science.py sql --work ../p1-sql
```

The suite saves one log per profile, the full locally observed traces for scientific trials, a portable summary per profile and an overall `receipt.json` with process exit codes. A nonzero exit indicates failure. Start a fresh suite in a new directory to repeat a measurement. The native controller's mid-request restart and state migration are exercised within the `classes`, `r016` and `git` profiles. A host failure during the suite leaves completed summaries and logs for diagnosis. Re-run the affected profiles using `--profiles PROFILE ...` with a new work directory.

| Profile | Observable behaviour and independent check |
| --- | --- |
| `unit`, `demo` | R016 relation synthesis, calibration, source checks and five HTTP transport tests, including switching a running client between two services and back. The separate demonstrator suite runs its original 14 tests and checks three reference reports. |
| `quickstart`, `classes`, `values`, `files` | Actual local client and three services, independent parser, two isolated classes during interruption, application errors and physical file reads. |
| `r016` | Five parser worlds and policies followed by restart, changed source version, an R015 to R016 migration, the next client, errors and two classes. All ten phase results are checked against the native reference. |
| `r017` | Six technical phases from the original audit. Re-evaluates receipts, class ownership, checkpoint probes and effects from fresh outputs. |
| `sql`, `policy` | R018 SQLite and parser policies. Independent SQL truth, classical active learner, hidden drift and temporary source outage. |
| `parser` | Recreates the technical runtime of R012, runs both parser panels and verifies their full preregistered trace hashes and budgets. |
| `gtfs` | Recreates the R006 environment, builds an index from nine real GTFS tables, runs two questions and four pairs per question, then checks the original semantic acceptance record. |
| `git` | Rebuilds the technical R003 controller and a public Git history, compares three controller configurations with actual Git and exercises restart, cache invalidation and the counterfactual monitoring control. |

The original `r016/CZYTAJ_MNIE.md` documents the author's historical package. Some installer commands there default to a project under the user's home directory. The commands in this guide keep new state under explicit work directories. The historical developer bundles contain formal audits tied to their exact ZIP bytes and filing documents. The offline public acceptance uses the same scientific functions and separate public provenance. [Architecture guide](architecture.md) · [Validation record](validation.md)
