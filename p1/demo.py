"""Reproducible experiments. No network access beyond the four loopback HTTP stages."""

from collections import Counter
from contextlib import closing, contextmanager
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from .controller import Controller
from .fixtures import CheckoutService, SqlGenerator
from .model import Rule, agreed, checkout, split_point, sql, survivors
from .store import Store
from .transport import STAGES, local_workflow


@contextmanager
def experiment(profile, service):
    with TemporaryDirectory() as folder, local_workflow(service) as flow:
        with closing(Store(Path(folder) / "evidence.sqlite3")) as store:
            controller = Controller(profile, flow, store)
            controller.initialize()
            yield controller


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def checkout_example():
    profile = checkout()
    with experiment(profile, CheckoutService()) as c:
        neighbor_before = c.store.current("neighbor")
        before = c.flow.calls.copy()
        incident = c.deliver("E2", profile.incident)
        skipped = c.flow.calls["origin"] == before["origin"]
        before = c.flow.calls.copy()
        verified = c.audit("E2", mode="identify")
        # Exclude the reference call that detects the incorrect E2 delivery.
        checkpoint_calls = c.flow.calls - before
        checkpoint_calls["origin"] -= 1
        probes = [row for row in c.store.events() if row["kind"] == "probe"]
        phases = Counter(row["phase"] for row in probes)
        before = c.flow.calls.copy()
        matches = 0
        for row in probes:
            frame, _ = c.flow.prepare("independent-full-replay", row["request"], c.context)
            full_result = c.flow.evaluate(frame)
            matches += (frame["request"] == row["request"] and frame["payload"] == row["payload"]
                        and full_result == row["result"])
        full_calls = c.flow.calls - before
        branch = c.store.current("candidate")
        later = c.deliver("E3", profile.incident)
        actual = c.store.get("E2")["reference"]
        require(skipped and not verified and later["value"] == actual
                and later["route"] == "reuse" and matches == len(probes),
                "Checkout scenario did not reproduce")
        return {"scenario": "checkout", "seed": profile.mapping(profile.seed),
                "incident": {"input": profile.mapping(profile.incident), "delivered": incident["value"],
                             "origin_skipped_on_delivery": skipped, "verified_origin": actual},
                "candidate_rules": len(profile.rules), "identified_rules": branch["rules"],
                "probes": dict(phases), "checkpoint_http_calls": sum(checkpoint_calls.values()),
                "full_replay_http_calls": sum(full_calls.values()), "matching_full_replays": matches,
                "calls_by_stage": {
                    "full_replay": {stage: full_calls[stage] for stage in STAGES},
                    "checkpoint": {stage: checkpoint_calls[stage] for stage in STAGES}},
                "sibling_unchanged": c.store.current("neighbor") == neighbor_before,
                "next_matching_request": {"via": later["route"], "value": later["value"],
                                          "observed_source": later["source"]},
                "trials": [{k: e[k] for k in ("phase", "stage", "patch", "request", "result")}
                           for e in probes]}


def watch_example():
    profile, service = checkout(), CheckoutService()
    witness = (20, 10, 25, True)
    with experiment(profile, service) as c:
        neighbor_before = c.store.current("neighbor")
        c.deliver("E2", profile.incident)
        c.audit("E2", mode="consensus")
        rules = c.store.current("candidate")["rules"]
        ambiguous = c.deliver("ambiguous", (35, 25, 60, True))
        healthy = c.deliver("before-drift", witness)
        healthy_ok = c.audit("before-drift")
        service.drift = True
        timeline = []
        for seq in range(1, 1001):
            name = f"watch-{seq:03d}"
            run, ok = c.handle(name, witness, audit_percent=10)
            timeline.append({"id": name, "route": run["route"], "delivered": run["value"],
                             "audit": "not-sampled" if ok is None else ("match" if ok else "mismatch")})
            if ok is False:
                break
        after, _ = c.handle("after-detection", witness, audit_percent=10)
        state = c.store.current("candidate")
        require(healthy_ok and ambiguous["route"] == "origin" and state["status"] == "quarantined"
                and after["route"] == "origin" and after["value"] == "DENY",
                "Sampled drift scenario did not reproduce")
        return {"scenario": "watch", "audit_percent": 10, "remaining_thresholds": [r[2] for r in rules],
                "ambiguous_request_route": ambiguous["route"], "witness": profile.mapping(witness),
                "before_drift": {"delivered": healthy["value"], "verified": healthy_ok},
                "after_drift_until_detection": timeline,
                "wrong_deliveries_including_detecting_request": len(timeline),
                "status_after_detection": state["status"], "active_rules": len(state["rules"]),
                "sibling_unchanged": c.store.current("neighbor") == neighbor_before,
                "next_request": {"via": after["route"], "value": after["value"]}}


def independent_learner(profile, target):
    # A standalone active learner. It gets the same hypothesis family and grid but no
    # P1 receipts, trials, checkpoints, archived outcomes or learned coefficients.
    family = list(profile.rules)
    seen = set()
    for point in (profile.seed, profile.incident):
        family = survivors(family, point, target(profile.mapping(point)))
        seen.add(point)
    while len(family) > 1:
        point = split_point(family, profile.pool, seen, profile.incident)
        if point is None:
            break
        family = survivors(family, point, target(profile.mapping(point)))
        seen.add(point)
    calibration = len(seen)
    require(len(family) == 1, "Independent learner did not identify a single rule")
    for point in profile.validation:
        require(agreed(family, point) == target(profile.mapping(point)), "Baseline validation failed")
        seen.add(point)
    return family, calibration, seen


def sql_example():
    profile = sql()
    held_out = sorted(set(product(range(1, 6), range(1, 6), range(2, 11), (True,))) - set(profile.pool))
    layouts = []
    for k in (1, 2):
        with experiment(profile, SqlGenerator(k)) as c:
            incident = c.deliver("SQL-incident", profile.incident)
            c.audit("SQL-incident", mode="identify")
            wrong = incident["value"] != c.store.get("SQL-incident")["reference"]
            trials = [e for e in c.store.events() if e["kind"] == "probe"]
            consulted = {profile.point(e["request"]) for e in trials}
            consulted.update((profile.seed, profile.incident, profile.neighbor))
            rule = [Rule.load(r) for r in c.store.current("candidate")["rules"]]
            p1_calls = c.flow.calls["origin"]
            baseline, queries, baseline_seen = independent_learner(profile, SqlGenerator(k))
            require(not (set(held_out) & (baseline_seen | consulted)), "Test data overlap calibration")
            truth = SqlGenerator(k)
            p1_correct = baseline_correct = served_correct = 0
            routes = Counter()
            for index, point in enumerate(held_out):
                label = truth(profile.mapping(point))
                p1_correct += agreed(rule, point) == label
                baseline_correct += agreed(baseline, point) == label
                delivered = c.deliver(f"held-out-{index}", point)
                routes[delivered["route"]] += 1
                served_correct += delivered["value"] == label
            in_scope = sum(profile.covers(p) for p in held_out)
            out = c.deliver("outside-scope", (5, 5, 10, True))
            require(out["route"] == "origin", "Outside-scope request was not forwarded")
            layouts.append({"right_terms_per_unit": k, "p1_wrong_initial_delivery": int(wrong),
                            "p1_origin_calls_through_activation": p1_calls,
                            "p1_validation_calls_included": len(profile.validation),
                            "baseline_origin_calls_through_validation": queries + len(profile.validation),
                            "baseline_validation_calls_included": len(profile.validation),
                            "held_out": len(held_out), "held_out_in_controller_scope": in_scope,
                            "p1_frozen_rule_correct": p1_correct, "baseline_frozen_rule_correct": baseline_correct,
                            "p1_served_correct": served_correct, "p1_held_out_routes": dict(routes),
                            "outside_scope_example_route": out["route"]})
    return {"scenario": "sql", "calibration_grid_size": len(profile.pool), "layouts": layouts}
