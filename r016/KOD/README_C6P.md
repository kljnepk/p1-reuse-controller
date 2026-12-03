# P1 C6P — one source-faithful claim 1(a–i) cycle

This is an **actual code extension of the same C6M/C6L controller**, not a claim that all patent assertions 1–15 are complete. The controller itself acquires E1/Y1, stores K1/G1 and checkpoint trace, consumes the earlier Y1 via a durable isolated downstream SQLite application for E2 *before* asking the JOIN origin for Y2, observes the non-equivalence, derives Delta, selects source E1 checkpoints, performs seven different physical Delta subset probes, eliminates an inconsistent old finite H, constructs a new relation, locally repairs K1, and routes later source-bound nonexact Ychild and an out-of-scope paid fallback.

The **first K1 is deliberately unverified and overbroad**, as in the original causal-failure premise. Giving it a modern safety certificate would hide the source mechanism. We therefore confine its intentionally wrong reuse to `C6P_DOWNSTREAM.sqlite`, an isolated reversible laboratory effect, not any real production business operation. After it is falsified, all later reuse passes through bounded physical source + independent scope certificates and durable ACK.

E1 and E2 are in **the same physical JOIN policy phase** and share the old G1 signature; the difference is not manufactured by an intervening administrative policy flip. GRAPH, SQL and JOIN are actual local HTTP services. The unchanged parent code is byte-pinned. No private heldout is used.

## Known limits
- Only one bounded K1 and one discrepancy cycle. This is evidence that claim 1(a–i) can run together, **not a completed qualification of every dependent-claim variant**.
- The source K1's knowingly incorrect use is in an isolated application receiver, not a third-party production operation.
- The separate certifier knows pinned local contract semantics; this is not proof for arbitrary opaque remote code.
- Single trusted machine. No arbitrary network partition, power loss, unbounded operator grammar, or superiority over state-of-the-art established.
- Existing C6M/C6O features are inherited unchanged and remain available but are not all rerun in this experiment.
