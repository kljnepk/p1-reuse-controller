#!/usr/bin/env python3
"""Run the bounded, authenticated R014 research fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "runtime"
MAX_CAP = 2**63 - 1


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    path = Path(path)
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def verify():
    expected = read(ROOT / "MANIFEST-SHA256.json")["files"]
    actual = {}
    for path in ROOT.rglob("*"):
        require(not path.is_symlink(), "Unexpected symbolic link")
        if path.is_file() and path != ROOT / "MANIFEST-SHA256.json":
            actual[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    require(actual == expected, "Installation inventory or digest differs")
    return len(actual)


def cap_value(raw):
    value = int(raw)
    require(0 <= value <= MAX_CAP, "Invalid physical operation cap")
    return value


def configure():
    sys.path[:0] = [str(BASE / p) for p in ("r016/CI_GIT", "r016/KLASY_R014", "r016/KOD")]
    os.environ["P1_E1_RUNTIME_ROOT"] = str(BASE)
    os.environ["P1_TECH_001"] = "1"


def live_session(work, request_file, plan):
    from P1_RESTART_SESSION import requests
    from P1_BUDGET_SESSION import BudgetSession, StopBudget
    from P1_BUDGET_LEDGER import report
    import worker_start
    worker_start.HERE = BASE / "security/r016-authenticated-workers-r2/e1_http"
    from design import CODE, case, q, save, workers, encoded
    from scope_trial import invoke

    work = work.expanduser().resolve()
    require(not work.exists() and not work.is_relative_to(ROOT), "Use a new work directory outside the installation")
    cfg, job, _ = case("ordinary")
    reqs = read(request_file) if request_file else requests(q)
    require(isinstance(reqs, list) and reqs, "Request list required")
    require(all(isinstance(r, dict) and set(r) == {"id", "coord"} and isinstance(r["id"], str)
                and r["id"] and isinstance(r["coord"], dict) for r in reqs), "Invalid request item")
    require(len({r["id"] for r in reqs}) == len(reqs), "Duplicate request IDs")
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(work / "PUBLIC_CONTRACT.json", cfg)
    write(work / "requests.json", reqs)
    if plan is not None:
        write(work / "budget-plan.json", plan)
    results = []
    try:
        with workers(CODE, work, cfg["schema"], job):
            for role in ("A", "B", "TARGET"):
                live = work / ("LIVE_" + role)
                require(read(live / "READY.json").get("controller_auth"), "Authenticated worker required")
                require("R007B_PHASE=initializing_hardened_service" in (live / "worker.log").read_text(),
                        "E1 launcher required")
            if plan is not None:
                invoke = BudgetSession(work, invoke, plan).invoke
            invoke(work)
            for item in reqs:
                result = invoke(work, "--submit", item["id"], "--coord", encoded(item["coord"]))
                require(result == invoke(work, "--read-result", item["id"]), "Durable read differs")
                results.append(result)
                write(work / "results.json", results)
    except StopBudget:
        write(work / "budget-stop.json", dict(status="STOPPED_BUDGET", scope="LIVE_GROUP_CLOSED",
              **report(work / "PRIVATE/P1-BUDGET.sqlite", work)))
        print("P1_SESSION_STATUS=STOPPED_BUDGET", flush=True)
        return 75
    print(json.dumps({"status": "SESSION_COMPLETE", "results": len(results),
                      "meter": report(work / "PRIVATE/P1-BUDGET.sqlite", work)}, sort_keys=True))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sp = parser.add_subparsers(dest="command", required=True)
    sp.add_parser("verify", help="Verify installation inventory")
    live = sp.add_parser("run", help="Fresh authenticated research session")
    live.add_argument("--work", type=Path, required=True)
    live.add_argument("--requests", type=Path)
    source = live.add_mutually_exclusive_group()
    source.add_argument("--cap", type=cap_value)
    source.add_argument("--budget-plan", type=Path)
    reopen = sp.add_parser("restart-run", help="Start or reopen the sealed reference fixture")
    reopen.add_argument("--work", type=Path, required=True)
    reopen.add_argument("--cap", type=cap_value, required=True)
    reopen.add_argument("--resume", action="store_true")
    reopen.add_argument("--previous-cap", type=cap_value)
    reopen.add_argument("--grant-id")
    args = parser.parse_args()
    require(sys.version_info >= (3, 10) and sys.platform in ("darwin", "linux"), "Python >=3.10, Linux/macOS required")
    os.umask(0o077)
    count = verify()
    if args.command == "verify":
        print(f"MANIFEST={count}/{count} PASS")
        return 0
    configure()
    if args.command == "restart-run":
        from P1_RESTART_SESSION import run
        return run(BASE, args)
    from P1_BUDGET_SESSION import validate_plan
    plan = validate_plan(read(args.budget_plan)) if args.budget_plan else ([args.cap] if args.cap is not None else None)
    os.environ["P1_TECH_001_CAP"] = "unlimited" if plan is None else str(plan[0])
    return live_session(args.work, args.requests, plan)


if __name__ == "__main__":
    raise SystemExit(main())
