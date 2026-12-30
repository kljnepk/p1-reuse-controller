# P1 Reuse Controller

In the checkout demo, a VIP customer wants to spend 60. The account holds 40 and the customer has 25 in available credit. The cache says `DENY`. The service says `ALLOW`.

The old rule checked the balance and missed the credit available to VIP customers. P1 suspends that rule, tests alternatives and checks the replacement against the service. In [18 trials](examples/checkout.json), starting from a saved checkpoint cut the number of HTTP calls from **72 to 18**. Both runs still made all 18 calls to the decision service.

To try it, run `python3 -m p1 checkout` from the repository root with Python 3.10 or later. [See the call counts](#the-original-demonstrator) or [run the full R016 controller](docs/r016/guide.md). The two implementations use different SQL experiments and count costs differently.

[Compare the two replay methods on a past incident](#replay-a-past-incident)

| Implementation | Entry point | Start here |
| --- | --- | --- |
| Compact demonstrator from v0.1.0 | `python3 -m p1 checkout` | [Demonstrator method and reference experiments](docs/method.md) · [Transport update](CHANGELOG.md) |
| Full R016 research implementation | `r016/KOD/CONTROLLER_C81.py` | [Install, submit a request and reproduce the experiments](docs/r016/guide.md) |

## Run the full controller

The commands below run the historical R016 research implementation. Use an isolated test environment. The [authenticated worker variant](security/r016-authenticated-workers-r2/README.md) requires a separate build.

From a clean checkout, the full implementation can be verified and run with CPython 3.10 or later on Linux or macOS. Use a new work directory outside the checkout for each run.

```sh
python3 -I -B -S reproduction/verify.py
python3 -I -B -S reproduction/r016/quickstart.py --work ../p1-first-run --example
```

[Architecture and algorithm](docs/r016/architecture.md) · [Validation and limitations](docs/r016/validation.md) · [External components and data](THIRD_PARTY_NOTICES.md)

## The original demonstrator

The [checkout example](examples/checkout.json) uses four services. A full replay calls all four for each trial. In this example, P1 can resume just before the last service and repeat that step alone. The 18 trials gave the same inputs and results at the decision service in both runs.

The saving was **54 upstream HTTP calls** during diagnosis and validation. The count excludes setup and the call that caught the original error. The experiment counts requests. It does not measure elapsed time.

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

## Replay a past incident

Did a cached answer disagree with your decision service? [Email me](mailto:kolejnaepoka@proton.me) a brief, non-confidential description of the steps you repeat today and where you can save the inputs. Leave out customer data, logs and credentials.

For a first test, we can recreate one incident offline with synthetic data and a read-only service that gives the same answer for the same inputs. We’ll run the same trials twice, once from the start and once from a compatible checkpoint. I’ll compare the inputs and results at the decision service for each trial, then count the calls to earlier services. If a trial differs, the first step is to find out why.

## Provenance

Piotr Wyszyński described P1 in Polish patent application P.457011, filed 16 September 2026. [Citation](CITATION.cff)

## License

**This checkout.** The covered software is free for noncommercial use under the [software license](LICENSE). Commercial use requires a separate paid agreement negotiated and signed with Piotr Wyszyński in advance. The software license grants no patent rights.

**Archived releases.** [v0.2.0](https://github.com/kljnepk/p1-reuse-controller/blob/v0.2.0/LICENSE) and [v0.1.0](https://github.com/kljnepk/p1-reuse-controller/blob/v0.1.0/LICENSE) ship under PolyForm Noncommercial 1.0.0, which includes a patent license provision. Earlier copies retain their original terms.

## Contact

For licensing or collaboration, email [kolejnaepoka@proton.me](mailto:kolejnaepoka@proton.me) with the version and a non-confidential description of the use case. [Open an issue](https://github.com/kljnepk/p1-reuse-controller/issues/new) for public technical questions.
