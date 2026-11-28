# P1 Reuse Controller

P1 diagnoses incorrect cache reuse in multi-stage services. When an audit finds a wrong answer, P1 suspends the affected rule and tests replacements by varying selected inputs. If a read-only decision can be replayed from a checkpoint, these trials can skip the earlier service calls.

In the checkout experiment, both replay strategies made 18 decision-service calls and produced identical inputs and results at that service. Resuming from the checkpoint avoided 54 upstream HTTP calls across those 18 trials. [Recorded measurements](examples/checkout.json)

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

Piotr Wyszyński described P1 in Polish patent application P.457011, filed 16 September 2026. The reference implementation was prepared with AI assistance. [Citation](CITATION.cff)

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Commercial use outside these terms requires a separate agreement.

## Contact

If you’d like to collaborate on P1, [open an issue](https://github.com/kljnepk/p1-reuse-controller/issues/new).
