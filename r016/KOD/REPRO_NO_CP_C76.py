"""Reproduce C76's unmatched NoCheckpoint exception with live services.

The supervisor only starts processes, queues a public request and uses the
preparation services' authenticated /advance endpoint. It does not edit any
checkpoint, hypothesis, repair, certificate or controller production source.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import sys
import time


def run(code, work):
    code = Path(code).resolve()
    work = Path(work).resolve()
    if work.exists():
        raise RuntimeError("REPRO_NEW_WORK_REQUIRED")
    sys.path.insert(0, str(code))
    from RUN_SCHEMA_C70 import world, queue
    from RUNTIME_C70 import call

    def js(body):
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def save(name, body):
        (work / name).write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")

    def db(path):
        connection = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        return connection

    work.mkdir(parents=True)
    (work / "PRIVATE").mkdir()
    schema, e1, e2, negative, policy, auxiliary = world(0)
    contract = {
        "profile": "SCHEMA_LIFECYCLE_C71",
        "hypothesis_mode": "CONSENSUS",
        "schema": schema,
        "source_id": "original/C76_NO_LEGAL_CP/seed-9",
        "e1": e1,
        "seed_negative": negative,
        "max_subset_budget": 15,
        "max_linear_terms": 4,
        "linear_coefficients": [-4, -3, -2, -1, 1, 2, 3, 4],
        "linear_search_budget": 20000000,
        "candidate_budget": 2048,
        "max_adaptive_queries": 64,
    }
    save("PUBLIC_CONTRACT.json", contract)
    save("SCENARIO.json", {
        "variant": "C76_NO_LEGAL_CP",
        "e2": e2,
        "auxiliary_field": auxiliary,
        "supervisor_interventions": ["A:/advance", "B:/advance"],
        "intervention_timing": "after original E1 before mismatching E2",
        "private_policy_passed_to_controller": False,
    })
    names = ["CONTROLLER_C76.py", "CONTROLLER_C74.py", "CONTROLLER_C73.py",
             "CONTROLLER_C71.py", "CONTROLLER_SCHEMA_C70.py", "RUNTIME_C70.py",
             "RUNTIME_C71.py", "RUNTIME_C74.py", "SERVICE_C71.py"]
    source_hashes = {n: digest((code / n).read_bytes()) for n in names}
    keys = {role: secrets.token_hex(32) for role in ("A", "B", "TARGET")}
    tokens = {role: secrets.token_hex(24) for role in keys}
    services = []
    open_logs = []
    controller_runs = []

    def controller(tag):
        path = work / (tag + ".log")
        with path.open("xb") as output:
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", "-S", str(code / "CONTROLLER_C76.py"),
                 "--code", str(code), "--work", str(work)],
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True,
            )
            try:
                returncode = process.wait(timeout=120)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        controller_runs.append({"tag": tag, "pid": process.pid, "returncode": returncode})
        return returncode, path.read_text()

    try:
        for role in ("A", "B", "TARGET"):
            directory = work / ("LIVE_" + role)
            directory.mkdir()
            config = {"role": role, "schema": schema, "key": keys[role],
                      "admin_token": tokens[role]}
            if role == "TARGET":
                config.update(policy=policy, upstream_keys={r: keys[r] for r in ("A", "B")},
                              peer_ready={r: str(work / ("LIVE_" + r) / "READY.json")
                                          for r in ("A", "B")})
            config_path = work / "PRIVATE" / (role + ".json")
            config_path.write_text(js(config) + "\n")
            output = (directory / "SERVICE.log").open("xb")
            open_logs.append(output)
            process = subprocess.Popen(
                [sys.executable, "-I", "-B", "-S", str(code / "SERVICE_C71.py"),
                 "--work", str(directory), "--config", str(config_path)],
                stdout=output, stderr=subprocess.STDOUT,
            )
            services.append(process)
            deadline = time.monotonic() + 20
            while not (directory / "READY.json").exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("REPRO_SERVICE_NOT_READY_" + role)
                time.sleep(0.03)
        save("SERVICES_STARTED.json", {"roles": ["A", "B", "TARGET"],
                                       "pids": [p.pid for p in services], "starts": 1})
        returncode, _ = controller("INITIALIZE")
        assert returncode == 0, "INITIALIZE_FAILED"
        with db(work / "MACHINE.sqlite") as connection:
            original = connection.execute("SELECT body FROM c70_original").fetchone()[0]
            original_hash = digest(original.encode())
            assert connection.execute("SELECT count(*) FROM l_subsets").fetchone()[0] == 0
        transitions = {}
        for role in ("A", "B"):
            ready = json.loads((work / ("LIVE_" + role) / "READY.json").read_text())
            before = call(ready, "/status", {})
            changed = call(ready, "/advance", {"token": tokens[role]})
            after = call(ready, "/status", {})
            assert before["version"] == 1 and changed == {"old": 1, "new": 2}
            assert after["version"] == 2 and before["epoch"] == after["epoch"]
            transitions[role] = {"before": before, "transition": changed, "after": after}
        save("TRANSITIONS.json", transitions)
        queue(work, "order/mismatching/no-cp", e2)
        returncode, error_log = controller("EXPECTED_C76_NO_CHECKPOINT_CRASH")
        expected_error = "RUNTIME_C71.NoCheckpoint: 70_NO_LEGAL_ORIGINAL_CHECKPOINT"
        assert returncode != 0 and expected_error in error_log, "EXPECTED_EXCEPTION_NOT_REPRODUCED"
        with db(work / "MACHINE.sqlite") as connection:
            assert connection.execute("SELECT body FROM c70_original").fetchone()[0] == original
            subsets = connection.execute("SELECT count(*) FROM l_subsets").fetchone()[0]
            results = connection.execute("SELECT count(*) FROM c76_results").fetchone()[0]
            replays = connection.execute("SELECT count(*) FROM c70_replays").fetchone()[0]
            state = {row["key"]: json.loads(row["value"])
                     for row in connection.execute("SELECT * FROM l_state")}
            repairs = [dict(row) for row in connection.execute("SELECT * FROM l_repairs")]
            events = [dict(row) for row in connection.execute("SELECT * FROM events ORDER BY seq")]
            initial = [dict(row) for row in connection.execute("SELECT * FROM c70_initial")]
            assert subsets == replays == results == 0
            assert state["mode"] == "REPAIR" and repairs[-1]["stage"] == "SUBSETS"
        with db(work / "LIVE_TARGET" / "PHYSICAL.sqlite") as connection:
            requests = [json.loads(row["request"]) for row in connection.execute("SELECT request FROM origins")]
            target_subset_origins = sum(row["mode"] == "DELTA_SUBSET" for row in requests)
            wire_subsets = sum(json.loads(row["body"]).get("mode") == "DELTA_SUBSET"
                               for row in connection.execute("SELECT body FROM wire WHERE path='/origin'"))
            assert target_subset_origins == wire_subsets == 0
        assert all(p.poll() is None for p in services), "SERVICES_DID_NOT_STAY_LIVE"
        assert source_hashes == {n: digest((code / n).read_bytes()) for n in names}
        save("MINIMAL_TRACE.json", {
            "original_source_sha256": original_hash,
            "state": state,
            "repairs": repairs,
            "initial_effect_records": initial,
            "events": events,
            "target_origin_modes": [row["mode"] for row in requests],
        })
        report = {
            "status": "REPRODUCED_C76_UNHANDLED_NO_CHECKPOINT",
            "controller_returncode": returncode,
            "exception": expected_error,
            "controller_runs": controller_runs,
            "source_sha256": source_hashes,
            "production_source_unchanged": True,
            "original_e1_unchanged": True,
            "supervisor_only_used_public_advance": True,
            "preparation_versions": {role: transitions[role]["after"]["version"] for role in ("A", "B")},
            "delta_subset_origins_at_target": target_subset_origins,
            "delta_subset_requests_at_target": wire_subsets,
            "durable_subsets": subsets,
            "durable_replay_plans": replays,
            "durable_c76_results": results,
            "repair_stage_after_crash": repairs[-1]["stage"],
            "machine_mode_after_crash": state["mode"],
            "services_continued_running": True,
            "limits": ["SYNTHETIC_DECLARED_SCHEMA", "ONE_HOST", "NO_PRODUCTION_REPAIR_PERFORMED"],
        }
        save("REPRO_RESULT.json", report)
        print(js(report), flush=True)
    finally:
        for process in services:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
        for output in open_logs:
            output.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--code", required=True)
    parser.add_argument("--work", required=True)
    args = parser.parse_args()
    run(args.code, args.work)
