# How the controller makes a decision

P1 observes typed input fields, previous responses and checkpoint metadata. It tests a finite family of candidate rules against responses from the target service, called the origin. The controller queries the origin over HTTP. [Controller](../p1/controller.py) · [Demo services](../p1/fixtures.py)

## The incident and its repair

The checkout starts with two cached responses obtained from the service. One branch returns a denial when the balance is below the requested amount. The other returns an approval when the balance covers the amount. When verification in the same context contradicts the denial, one SQLite transaction records the mismatch and suspends reuse for that branch. Diagnostic probes resume from a compatible checkpoint of the execution that supplied the cached response.

The README figure groups the four HTTP stage counters into calls to the decision service (`origin`) and calls to the three upstream services (`normalize`, `context`, `prepare`). Both strategies evaluate the same 18 trials. The counts exclude initialization and the reference call that detects the original mismatch. They measure calls during diagnosis and validation. To regenerate the figure from the checked-in report, run `python3 docs/figures/plot_checkout.py` with Matplotlib installed. [Counters](../examples/checkout.json) · [Plot source](figures/plot_checkout.py)

| Step in the checkout example | What the controller learns or does |
| --- | --- |
| Compare the source and the incident | Balance, credit, amount and VIP status changed. The two observed answers leave 70 of the configured 168 candidates. |
| Keep one source field at a time and change the other three | The four real replies narrow the candidates to 35, 14, 7, then 7. These seven differ only in their threshold offset. |
| Identify one rule | Two additional points where candidates disagree narrow the set to four, then one. Twelve new calls check the identified rule before activation. Within the original branch, VIP status and `balance + credit >= amount` predict approval. |
| Retain all seven rules | After four mixed-input trials, reuse an archived answer when every candidate predicts that answer. Forward disagreements to the origin. The twelve additional validation calls belong to the single-rule policy. |
| Use subsequent evidence | A real answer in the disagreement band can narrow the set. A sampled contradiction after activation retires the active revision and keeps the branch on the origin. |

For this particular family the most pessimistic offset is −3 and the most optimistic is +3. With VIP status enabled, the seven models all approve if `balance + credit - 3 >= amount`. They all deny if `balance + credit + 3 < amount`. With VIP status disabled all deny inside the original branch. The interval between the two thresholds goes to the origin. This shortcut gives exactly the same decisions in this example. The code and test retain the full family so the equivalence can be inspected. [Rule definitions](../p1/model.py) · [Tests](../tests/test_controller.py)

Each reused response links to the execution that produced it. The child conditions combine the original branch predicate, range and context checks, and unanimous agreement on a stored answer. A transaction retires the old revision before activating its replacement.

```mermaid
flowchart TD
    A["Audit detects a wrong cache hit"] --> B["Suspend the initial rule and attempt repair"]
    B -->|Repair succeeds| C["Activate the repaired rule"]
    B -->|Repair fails| D["Forward requests to the origin"]
    C --> E{"In scope and unanimous on a stored result?"}
    E -->|Yes| F["Return the stored response"]
    E -->|No| D
    F -->|Later audit finds a mismatch| G["Suspend the repaired branch"]
    G --> D
```

## Unattended checks

Call `Controller.handle(request_id, point, audit_percent=10)` for arriving requests. It returns the original delivery and an optional audit verdict. The sample uses SHA-256 of the request ID, so the demonstration repeats exactly. Each new logical request needs its own stable ID. A sampled mismatch on an active repaired branch disables it. The next new request in that branch goes to the origin. The delivery that revealed the mismatch is still counted as wrong.

In the drift experiment, one service answer changes under the same version label. At a 10% sampling rate the first two wrong replies escape verification and the third triggers suspension. Detection delay depends on request IDs and the sampling rate. An unavailable origin raises an error. A failed repair leaves the branch quarantined. The CLI option `watch --fail-on-drift` returns exit status 2 on detection. [Trace](../examples/watch.json)

## SQLite comparison

Each layout builds and executes an actual `UNION ALL` query. One emits a single term per right-hand unit, the other emits two. Both can reach SQLite's documented limit on the number of compound SELECT terms. The baseline also calls SQLite through its own fixture and starts from the same candidate coefficients and calibration grid. It chooses inputs that separate its remaining candidates, independently of P1. [SQLite limits](https://www.sqlite.org/limits.html#max_compound_select) · [Experiment source](../p1/demo.py)

| Measurement | One term | Two terms |
| --- | ---: | ---: |
| P1 origin calls from startup through activation | 10 | 11 |
| Independent learner calls through validation | 7 | 8 |
| Validation calls included above, per method | 4 | 4 |
| Wrong initial delivery by P1 | 1 | 1 |
| P1 frozen rule correct on unseen inputs | 198 / 198 | 198 / 198 |
| Independent rule correct on the same inputs | 198 / 198 | 198 / 198 |
| Requests P1 answered from cache / forwarded to SQLite | 18 / 180 | 18 / 180 |
| Correct answers served by P1, including service fallbacks | 198 / 198 | 198 / 198 |

The two generators use the same 225 input coordinates. Removing the entire 27-point calibration grid leaves 198 held-out points per layout, disjoint from all probe and validation inputs. Both methods freeze their rules before evaluation. The independent learner starts with two labeled endpoints and queries points that distinguish candidate rules. P1 also seeds a sibling branch, handles a wrong cache hit, and tests mixed inputs. The cost metric counts calls to the origin through validation. [Machine-readable results](../examples/sql.json)

### Related work

| Reference | Relevant comparison |
| --- | --- |
| [Gradle build cache](https://docs.gradle.org/current/userguide/build_cache.html) | Uses declared task inputs to derive a cache key. |
| [Rust compiler's red–green algorithm](https://github.com/rust-lang/rust/blob/main/src/doc/rustc-dev-guide/src/queries/incremental-compilation-in-detail.md) | Tracks query dependencies and compares recomputed results when deciding whether cached work is still valid. |
| [Andreas Zeller, FSE 2002](https://www.st.cs.uni-saarland.de/publications/files/zeller-fse-2002.pdf) | Uses altered executions to isolate differences between passing and failing states. P1 uses mixed-state trials to change a future reuse decision. |
| [vCache, ICLR 2026](https://proceedings.iclr.cc/paper_files/paper/2026/hash/9559cd2116de7a8f5672eac3fcd232cc-Abstract-Conference.html) | Verifies approximate reuse in semantic prompt caching. |
| [Laravel issue #25262](https://github.com/laravel/framework/issues/25262) | Reports the compound SELECT limit in Laravel. The P1 experiment uses an independent query generator. |

## Implementation scope

The table maps the as-filed Polish application P.457011 to the implementation and its tests.

| Item in the application | Implementation in this release | How to verify |
| --- | --- | --- |
| 1(a–c), source, reuse and independent reference | SQLite stores the actual source execution, editable checkpoints and observed answer. E2 receives the cached answer before a real verification call. | `test_identification_and_partial_full_replay` |
| 1(d–g), diagnosis | Compare named fields, select a source checkpoint, substitute different subsets and eliminate finite multivariate candidate rules with actual replies. | `test_subsets_update_request_and_prepared_payload_only`, `test_identification_and_partial_full_replay` |
| 1(h–i), local change and later routing | Activate child conditions for the affected branch only. Reuse an observed answer or call the origin. | `test_consensus_endpoints_and_observed_sources`, `test_bounds_context_and_new_version_use_origin` |
| 2–3, compatible checkpoint | Latest eligible stage is preferred. Incompatible version, context, source or fields lead to an earlier eligible stage or stop the trials. | `test_latest_compatible_checkpoint`, `test_no_eligible_checkpoint_stops_trials` |
| 4–5, adaptive trial and validation | Select a disagreement point. In single-rule mode hold quarantine through the configured validation calls. | `test_identification_and_partial_full_replay`, `test_quarantine_spans_validation_and_failure` |
| 6–7, child branches and sampled checks | Both child decisions inherit the parent condition. The sibling keeps its revision. Sampled contradictions retire the affected condition. | `test_consensus_endpoints_and_observed_sources`, `test_sampled_drift_quarantines_empty_family` |
| 8–9, relation and prepared input | Learn a multivariate inequality. A substitution updates both request and prepared payload. Each trial can be compared with a full replay. | `test_identification_and_partial_full_replay`, `test_subsets_update_request_and_prepared_payload_only` |
| 10–11, bounds and unanimity | Range or context mismatch routes to the origin. Competing candidates must unanimously predict an available, observed answer. | `test_bounds_context_and_new_version_use_origin`, `test_consensus_endpoints_and_observed_sources` |
| 12, revision or empty family | A new reference can narrow the family. A contradiction of every active candidate leaves the branch quarantined. | `test_revision_replaces_previous_children`, `test_sampled_drift_quarantines_empty_family` |
| 13–15, system, program and storage-medium forms | The Python controller and four HTTP services run on one host. | `python3 -m p1 checkout` exercises the software implementation. |

The checkout reproduction starts with two configured branches and two service calls. It covers the incident, mixed-input and adaptive trials, twelve single-rule validation calls and the seven-rule alternative. The longer historical calibration and workload runs are outside this release. The application describes choosing a simplest candidate if the trial budget runs out. The reference keeps the affected branch suspended in that case. The checkout run reaches a single candidate before the limit. The SQL and drift experiments are additional fixtures.

The experiments assume deterministic, read-only targets, four typed fields and a finite rule family. A dependency outside that family can invalidate a learned rule. The caller supplies the version and context metadata. The controller runs serially, with one workflow per database. After an interrupted repair the affected branch remains suspended across restarts.
