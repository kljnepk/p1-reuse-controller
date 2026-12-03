# R016 architecture and limits

P1 attempts to reuse a previous result for a new request to a staged service. The observable outcomes are the value received by the client, the effects already delivered and the physical calls to the services. These outcomes can differ. The measurements retain all three.

1. The native [C81 entry point](../../r016/KOD/CONTROLLER_C81.py) selects the controller from a public contract. In the local-class profile the [router](../../r016/KOD/LOCAL_ROUTER_R014.py) assigns a request ID and its coordinate to a class. A router database and per-class SQLite databases retain responses, in-flight work, certificates and repair state. A completed ID may be read again.
2. A and B prepare different representations of the input. TARGET handles the decision or application value. Source observations identify the coordinates, version, context and checkpoint. The [worker factory](../../r016/CI_GIT/run_ci.py) and [launcher](../../r016/CI_GIT/worker_start.py) start actual processes. Which source implementation runs is selected by the [local service dispatcher](../../r016/CI_GIT/local_service.py).
3. After a contradictory observation, P1 can suspend the local rule. It varies subsets of differing fields and executes further queries, sometimes from a saved stage. The [finite relation learner](../../r016/KOD/RELATIONS_C6Z.py) searches the configured features, integer coefficient vocabulary, thresholds and budgets. The schema and protocol fix the search space. An exhausted budget or missing contrast is an explicit failure.
4. The [scope implementation](../../r016/KOD/AUTHORITY_R010.py) and [sampling code](../../r016/KOD/VALIDATION_R011.py) bind a relation to checked representatives or intervals in a finite domain. The local class, source result, context and physical checks determine whether a later result may be served. A changed context, ambiguous prediction, revoked authority or an unverified region can require a physical fallback.
5. The [value controller](../../r016/KOD/VALUE_CONTROLLER_R013.py) and [local migration](../../r016/KOD/LOCAL_UPGRADE_R014.py) are the two R016 source changes under `KOD/` relative to R015. The R016 recovery experiment interrupts a real process, migrates saved histories and independently checks the resumed deliveries of both classes. [Recovery scenarios](../../r016/POMIAR_R016/recovery.py)

In the relational learner each candidate first evaluates a gate `g1(q)`, an equality on an integer linear expression. A failed gate returns `DENY`. With the gate satisfied, the selected fields, integer coefficients and an inclusive threshold define the candidate, for example `a·q ≤ t`. The implementation enumerates subsets up to `max_terms`, canonicalizes signs and common factors, and retains candidates consistent with the paid observations. Calibration and physical validation constrain where surviving models can authorize reuse. In the R018 SQL integration the recovered inequalities were `left + right ≤ budget` and `left + 2 × right ≤ budget`. Both relations were deliberately within the supplied hypothesis language. [Implementation of prediction and synthesis](../../r016/KOD/RELATIONS_C6Z.py) · [SQLite experiment](../../reproduction/r018/sql_trial.py)

## Experimental interval validation

The optional `bracketed_axis_v1` profile can authorize reuse at an unread point between two physically checked neighbours on one configured axis. All other coordinates must match, and the surviving models must agree throughout the discrete interval. Leaving `validation_sampling` unset selects the full validation grid. [Sampling and witness checks](../../r016/KOD/VALIDATION_R011.py)

In the controlled exception test, the service allowed a length-two window at offsets 4 and 6. The controller delivered `ALLOW` at offset 5 (event 45). The first physical read at that offset returned `DENY` (event 46). The branch exhausted its hypotheses, switched to physical reads for the next 19 test windows and retained the incorrect delivery in its history. A hidden exception can therefore cause a wrong answer before an audit detects it. [Recorded counterexample](../../r016/POMIARY/RDZEN_R011/LINUX/wyjatek_kontrolny.json)

## Layout and extension points

| Location | Responsibility |
| --- | --- |
| `p1/` | Original standalone demonstrator. Its counts and cost model have their own examples. |
| `r016/KOD/` | Byte-identical R016 executable sources, supporting assets and earlier components used by the controller. |
| `r016/CI_GIT/`, `r016/KLASY_R014/`, `r016/WARTOSC_R013/` | Launcher, application contracts, test clients and independent physical evidence. |
| `r016/POMIARY/` | Source protocols, fixtures, known answers and measured references. A recorded reference is an input to a fresh check. |
| `reproduction/` | Public entry points, fixture construction, composition of existing research functions and separation between modules that have the same historical import name. |
| `provenance/`, `evidence/` | Origin digests and per-path decisions, public file hashes, historical expected values and receipts from the candidate. |

For a new diagnostic integration, declare the source and schema in a separate experiment, implement an independent truth function and identify the lifetime of the source version. Adapter changes are applied in a temporary copy. R018 records the SQLite adapter and updated service binding, then uses the original hypothesis and repair code. Test input preparation, physical evaluation, client delivery and resume separately. [SQLite experiment](../../reproduction/r018/sql_trial.py)

## Limits of the measurements

On the changed-parser stream a fresh check before delivery improved final accuracy but increased the number of source calls. The initial result had already been delivered in two cases under both P1 policies. The direct parser was cheaper in this stream. On held-out SQL inputs the P1 and classical rules both fitted the designed family. Unknown causes may lie outside its language. A temporary outage can prevent P1 from serving a value when the comparison cache would answer. These experiments establish the observed behaviour for these contracts. They do not measure unrestricted correctness, multi-host failover or general economic advantage. [Expected R018 measurements](../../evidence/reference/r018.json)
