import copy
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from p1.controller import Controller
from p1.demo import checkout_example, experiment, sql_example, watch_example
from p1.fixtures import CheckoutService, SqlGenerator
from p1.model import ALLOW, DENY, Rule, agreed, checkout, sql, survivors
from p1.store import Store
from p1.transport import checkpoint_for, local_workflow


@contextmanager
def altered_checkpoints(edit):
    profile = checkout()
    with local_workflow(CheckoutService()) as flow, closing(Store(":memory:")) as store:
        prepare = flow.prepare

        def prepare_edited(ident, request, context):
            frame, points = prepare(ident, request, context)
            if ident == "E1":
                edit(points)
            return frame, points

        with patch.object(flow, "prepare", prepare_edited):
            c = Controller(profile, flow, store)
            c.initialize()
            c.deliver("E2", profile.incident)
            c.audit("E2")
            yield c


class ControllerTests(unittest.TestCase):
    def test_identification_and_partial_full_replay(self):
        r = checkout_example()
        self.assertTrue(r["incident"]["origin_skipped_on_delivery"])
        self.assertEqual((r["incident"]["delivered"], r["incident"]["verified_origin"]), (DENY, ALLOW))
        self.assertEqual(r["identified_rules"], [[True, [1, 1, -1], 0]])
        self.assertEqual(r["probes"], {"subset": 4, "adaptive": 2, "validation": 12})
        self.assertEqual((r["checkpoint_http_calls"], r["full_replay_http_calls"],
                          r["matching_full_replays"]), (18, 72, 18))
        self.assertEqual(r["calls_by_stage"], {
            "full_replay": {"normalize": 18, "context": 18, "prepare": 18, "origin": 18},
            "checkpoint": {"normalize": 0, "context": 0, "prepare": 0, "origin": 18}})
        self.assertTrue(r["sibling_unchanged"])
        self.assertEqual(r["next_matching_request"], {"via": "reuse", "value": ALLOW,
                                                       "observed_source": "E2"})
        p = checkout()
        family = survivors(survivors(p.rules, p.seed, DENY), p.incident, ALLOW)
        self.assertEqual(len(p.rules), 168)
        counts = [len(family)]
        for row in r["trials"][:6]:
            point = p.point(row["request"])
            if row["phase"] == "adaptive":
                self.assertEqual({rule.predict(point) for rule in family}, {ALLOW, DENY})
            family = survivors(family, point, row["result"])
            counts.append(len(family))
        self.assertEqual(counts, [70, 35, 14, 7, 7, 4, 1])
        self.assertEqual([p.point(e["request"]) for e in r["trials"][4:6]],
                         [(35, 25, 60, True), (59, 0, 60, True)])

    def test_subsets_update_request_and_prepared_payload_only(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            e1 = c.store.get("E1")
            c.deliver("E2", p.incident)
            c.audit("E2")
            pair = next(e for e in c.store.events() if e["kind"] == "pair")
            self.assertEqual(pair["delta"], list(p.fields))
            probes = [e for e in c.store.events() if e["kind"] == "probe"]
            self.assertEqual(len(probes), 4)
            for event, omitted in zip(probes, ("vip", "credit", "balance", "amount")):
                expected = {k: v for k, v in p.mapping(p.incident).items() if k != omitted}
                self.assertEqual(event["patch"], expected)
                self.assertEqual(event["request"], {**p.mapping(p.seed), **expected})
                self.assertEqual(event["request"], event["payload"])
                self.assertEqual((event["stage"], event["result"]), (3, DENY))
            self.assertEqual(c.store.get("E1"), e1)

    def test_latest_compatible_checkpoint(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            cps = c.store.get("E1")["checkpoints"]
            fields = set(p.fields)
            self.assertEqual(checkpoint_for(cps, "E1", c.context, fields)["stage"], 3)
            copy_cps = copy.deepcopy(cps)
            copy_cps[-1]["source"] = "different-source"
            copy_cps[-2]["editable"] = ["balance"]
            self.assertEqual(checkpoint_for(copy_cps, "E1", c.context, fields)["stage"], 1)
            self.assertIsNone(checkpoint_for(copy_cps, "E1", {**c.context, "version": "next"}, fields))
            with self.assertRaises(ValueError):
                c.flow.resume(cps[-1], {"unknown": True})

        def incompatible_latest(points):
            points[-1]["context"] = {**points[-1]["context"], "version": "different"}

        with altered_checkpoints(incompatible_latest) as c:
            probes = [e for e in c.store.events() if e["kind"] == "probe"]
            self.assertEqual([(e["stage"], e["result"]) for e in probes], [(2, DENY)] * 4)
            self.assertEqual(c.flow.calls["prepare"], 7)  # Three deliveries plus four resumed trials.
            self.assertEqual(c.store.current("candidate")["status"], "repaired")

    def test_no_eligible_checkpoint_stops_trials(self):
        def remove_field(points):
            for cp in points:
                cp["editable"].remove("vip")

        with altered_checkpoints(remove_field) as c:
            self.assertFalse(any(e["kind"] == "probe" for e in c.store.events()))
            self.assertEqual(c.store.current("candidate")["status"], "quarantined")
            self.assertEqual(c.deliver("later", c.profile.incident)["route"], "origin")

    def test_quarantine_spans_validation_and_failure(self):
        p = checkout()
        normal = CheckoutService()

        def inconsistent(fields):
            return DENY if p.point(fields) == p.validation[0] else normal(fields)

        with experiment(p, inconsistent) as c:
            c.deliver("E2", p.incident)
            states = []
            original = c.flow.resume

            def record_state(cp, change):
                states.append(c.store.current("candidate")["status"])
                return original(cp, change)

            with patch.object(c.flow, "resume", record_state):
                self.assertFalse(c.audit("E2", "identify"))
            self.assertEqual(states, ["quarantined"] * 7)
            self.assertTrue(any(e["kind"] == "validation_failed" for e in c.store.events()))
            self.assertEqual(c.deliver("after", p.incident)["route"], "origin")
            self.assertEqual(c.deliver("sibling", p.neighbor)["route"], "reuse")

    def test_consensus_endpoints_and_observed_sources(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            c.deliver("E2", p.incident)
            c.audit("E2")
            branch = c.store.current("candidate")
            rules = [Rule.load(r) for r in branch["rules"]]
            self.assertEqual([r.offset for r in rules], list(range(-3, 4)))
            for margin in range(-8, 9):
                for vip in (False, True):
                    point = (35, 25, 60 - margin, vip)
                    endpoint = None
                    if not vip or margin + 3 < 0:
                        endpoint = DENY
                    elif margin - 3 >= 0:
                        endpoint = ALLOW
                    self.assertEqual(agreed(rules, point), endpoint)
                    run = c.deliver(f"{margin}/{vip}", point)
                    self.assertEqual(run["route"], "reuse" if endpoint else "origin")
                    if endpoint:
                        self.assertEqual(run["value"], endpoint)
                        self.assertEqual(c.store.get(run["source"])["reference"], endpoint)
            with self.assertRaises(ValueError):
                c.store.revise("candidate", branch["rev"], "repaired", rules, {ALLOW: "E1"},
                               c.context, p.ranges, "reject wrong source")
            self.assertEqual(c.store.current("candidate"), branch)

    def test_bounds_context_and_new_version_use_origin(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            c.deliver("E2", p.incident)
            c.audit("E2")
            for ident, point, ctx in (("bounds", (150, 101, 152, True), c.context),
                                      ("version", p.incident, {**c.context, "version": "v2"}),
                                      ("tenant", p.incident, {**c.context, "tenant": "other"})):
                before = c.flow.calls["origin"]
                self.assertEqual(c.deliver(ident, point, ctx)["route"], "origin")
                self.assertEqual(c.flow.calls["origin"], before + 1)
                self.assertFalse(c.refine_from_fallback(ident))

    def test_revision_replaces_previous_children(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            sibling = c.store.current("neighbor")
            c.deliver("E2", p.incident)
            c.audit("E2")
            old = c.store.current("candidate")
            point = (35, 25, 60, True)
            self.assertEqual(c.deliver("ambiguous", point)["route"], "origin")
            self.assertTrue(c.refine_from_fallback("ambiguous"))
            new = c.store.current("candidate")
            self.assertEqual((new["rev"], len(new["rules"])), (old["rev"] + 1, 4))
            self.assertFalse(c.refine_from_fallback("ambiguous"))
            old_live = c.store.db.execute("SELECT live FROM versions WHERE branch=? AND rev=?",
                                          ("candidate", old["rev"])).fetchone()[0]
            self.assertEqual(old_live, 0)
            self.assertEqual(c.deliver("new", point)["route"], "reuse")
            self.assertEqual(c.store.current("neighbor"), sibling)

    def test_sampled_drift_quarantines_empty_family(self):
        r = watch_example()
        self.assertEqual(r["wrong_deliveries_including_detecting_request"], 3)
        self.assertEqual([x["audit"] for x in r["after_drift_until_detection"]],
                         ["not-sampled", "not-sampled", "mismatch"])
        self.assertEqual((r["status_after_detection"], r["active_rules"]), ("quarantined", 0))
        self.assertEqual(r["next_request"], {"via": "origin", "value": DENY})
        self.assertTrue(r["sibling_unchanged"])

    def test_interrupted_probe_restart_and_idempotency(self):
        p = checkout()
        with tempfile.TemporaryDirectory() as temp, local_workflow(CheckoutService()) as flow:
            path = Path(temp) / "trace.sqlite3"
            with closing(Store(path)) as s:
                c = Controller(p, flow, s)
                c.initialize()
                c.deliver("E2", p.incident)
                with patch.object(flow, "resume", side_effect=RuntimeError("unavailable")):
                    with self.assertRaisesRegex(RuntimeError, "unavailable"):
                        c.audit("E2")
            with closing(Store(path)) as reopened:
                c = Controller(p, flow, reopened)
                c.initialize()
                self.assertEqual(c.store.current("candidate")["status"], "quarantined")
                before = flow.calls.copy()
                self.assertEqual(c.deliver("E2", p.incident)["reference"], ALLOW)
                self.assertFalse(c.audit("E2"))
                self.assertEqual(flow.calls, before)
                with self.assertRaises(ValueError):
                    c.deliver("E2", p.seed)
                self.assertEqual(c.deliver("fresh", p.incident)["route"], "origin")

    def test_stale_audit_keeps_new_revision(self):
        p = checkout()
        with experiment(p, CheckoutService()) as c:
            c.deliver("E2", p.incident)
            c.deliver("old", p.incident)
            c.audit("E2")
            branch = c.store.current("candidate")
            self.assertFalse(c.audit("old"))
            self.assertEqual(c.store.current("candidate"), branch)
            self.assertEqual(c.store.get("old")["reference"], ALLOW)

    def test_evidence_database_cannot_mix_workflows(self):
        with experiment(checkout(), CheckoutService()) as c:
            other = Controller(sql(), c.flow, c.store)
            with self.assertRaisesRegex(ValueError, "separate evidence database"):
                other.initialize()

    def test_legacy_sqlite_binding_respects_budget(self):
        real_connect = sqlite3.connect

        class LegacyConnection:
            # The Python 3.10 binding exposes execute and close but no setlimit/getlimit.
            def __init__(self, *args, **kwargs):
                db = real_connect(*args, **kwargs)
                self.execute = db.execute
                self.close = db.close

        with patch("p1.fixtures.sqlite3.connect", LegacyConnection):
            target = SqlGenerator(2)
            p = sql()
            self.assertEqual(target(p.mapping((2, 2, 6, True))), ALLOW)
            self.assertEqual(target(p.mapping((2, 2, 5, True))), DENY)

    def test_reports_reproduce_including_sql_baseline(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        for name, run in (("checkout", checkout_example), ("watch", watch_example), ("sql", sql_example)):
            with self.subTest(name=name):
                self.assertEqual(run(), json.loads((examples / f"{name}.json").read_text(encoding="utf-8")))
        for layout in json.loads((examples / "sql.json").read_text(encoding="utf-8"))["layouts"]:
            self.assertEqual(layout["p1_frozen_rule_correct"], 198)
            self.assertEqual(layout["baseline_frozen_rule_correct"], 198)
            self.assertEqual(layout["p1_served_correct"], 198)
            self.assertEqual(layout["p1_held_out_routes"], {"reuse": 18, "origin": 180})
            self.assertLess(layout["baseline_origin_calls_through_validation"],
                            layout["p1_origin_calls_through_activation"])


if __name__ == "__main__":
    unittest.main()
