# P1 Reuse Controller

A cached decision says `DENY`. The service says `ALLOW`. P1 tests which inputs a reuse rule overlooked and checks the revised rule against fresh decisions.

For a small example, start with [checkout](#the-original-demonstrator). For the full controller, use the R016 guide. The two SQL experiments use different controllers, protocols and cost accounting.

| Implementation | Entry point | Start here |
| --- | --- | --- |
| Full R016 research implementation | `r016/KOD/CONTROLLER_C81.py` | [Install, submit a request and reproduce the experiments](docs/r016/guide.md) |
| Compact demonstrator from v0.1.0 | `python3 -m p1 checkout` | [Demonstrator method and reference experiments](docs/method.md) · [Transport update](CHANGELOG.md) |

The commands below run the historical R016 research implementation. Use an isolated test environment. The [authenticated worker variant](security/r016-authenticated-workers-r2/README.md) requires a separate build.

From a clean checkout, the full implementation can be verified and run with CPython 3.10 or later on Linux or macOS. Use a new work directory outside the checkout for each run.

```sh
python3 -I -B -S reproduction/verify.py
python3 -I -B -S reproduction/r016/quickstart.py --work ../p1-first-run --example
```

[Architecture and algorithm](docs/r016/architecture.md) · [Validation and limitations](docs/r016/validation.md) · [External components and data](THIRD_PARTY_NOTICES.md)

## The original demonstrator

P1 diagnoses incorrect cache reuse in multi-stage services. When an audit finds a wrong answer, P1 suspends the affected rule and tests replacements by varying selected inputs. If a read-only decision can be replayed from a checkpoint, these trials can skip the earlier service calls.

In the checkout experiment, both replay strategies made 18 decision-service calls and produced identical inputs and results at that service. Resuming from the checkpoint avoided 54 upstream HTTP calls across those 18 trials. The count excludes initialization and detection of the original error. [Recorded measurements](examples/checkout.json)

![HTTP calls across 18 checkout trials. Full replay made 18 decision calls and 54 upstream calls, for 72 total. Checkpoint replay made 18 decision calls and zero upstream calls.](docs/figures/checkout-replay.png)

## Experiments

Run from the repository root with Python 3.10 or later. The examples use the standard library and four local HTTP services.

| Command | Result |
| --- | --- |
| `python3 -m p1 checkout` | The cache returned `DENY` for a request the service approved. Four mixed-input trials, two adaptive trials and twelve validation calls identified and checked the missing credit condition. [Trace](examples/checkout.json) |
| `python3 -m p1 watch` | With 10% sampling and fixed request IDs, the third incorrect reply triggered suspension. The next request went directly to the service. [Trace](examples/watch.json) |
| `python3 -m p1 sql` | In each of two query layouts, the rules learned by P1 and an independent learner both classified 198/198 held-out inputs correctly. P1 used 10 and 11 service calls through validation. The learner used 7 and 8. P1 served 18 requests from cache per layout. [Results](examples/sql.json) |

Use `--report FILE` to write a JSON report. The test suite reproduces all three reports.

```sh
python3 -m unittest discover -s tests -v
```

[Method, baselines and scope](docs/method.md)

## Provenance

Piotr Wyszyński described P1 in Polish patent application P.457011, filed 16 September 2026. [Citation](CITATION.cff)

## License

**This checkout.** The covered software is free for noncommercial use under the [software license](LICENSE). Commercial use requires a separate paid agreement negotiated and signed with Piotr Wyszyński in advance. The software license grants no patent rights.

**Archived releases.** [v0.2.0](https://github.com/kljnepk/p1-reuse-controller/blob/v0.2.0/LICENSE) and [v0.1.0](https://github.com/kljnepk/p1-reuse-controller/blob/v0.1.0/LICENSE) ship under PolyForm Noncommercial 1.0.0, which includes a patent license provision. Earlier copies retain their original terms.

## Contact

For licensing or collaboration, email [kolejnaepoka@proton.me](mailto:kolejnaepoka@proton.me) with the version and a non-confidential description of the use case. [Open an issue](https://github.com/kljnepk/p1-reuse-controller/issues/new) for public technical questions.
