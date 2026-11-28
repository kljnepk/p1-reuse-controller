import argparse
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from .demo import checkout_example, sql_example, watch_example


def main():
    parser = argparse.ArgumentParser(description="Run the P1 reference experiments locally.")
    parser.add_argument("scenario", nargs="?", default="checkout", choices=("checkout", "watch", "sql"))
    parser.add_argument("--report", type=Path, help="save the complete, deterministic JSON result")
    parser.add_argument("--fail-on-drift", action="store_true",
                        help="watch only: return exit status 2 when a drift event is observed")
    args = parser.parse_args()
    if args.fail_on_drift and args.scenario != "watch":
        parser.error("--fail-on-drift requires the watch scenario")
    result = {"checkout": checkout_example, "watch": watch_example, "sql": sql_example}[args.scenario]()
    if args.report:
        data = json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        with NamedTemporaryFile(dir=args.report.parent, delete=False, mode="w", encoding="utf-8") as out:
            temporary = Path(out.name)
            try:
                out.write(data)
                out.flush()
                out.close()
                temporary.replace(args.report)
            finally:
                temporary.unlink(missing_ok=True)
    if args.scenario == "checkout":
        inc = result["incident"]
        print(f"Incident: reused {inc['delivered']}, origin returned {inc['verified_origin']}.")
        probes = result["probes"]
        print(f"Trials: {probes['subset']} mixed-input, {probes['adaptive']} adaptive, "
              f"{probes['validation']} validation. Rules remaining: {len(result['identified_rules'])}.")
        print(f"HTTP calls on the same trials: {result['checkpoint_http_calls']} from checkpoints, "
              f"{result['full_replay_http_calls']} from the start. Matching trials: {result['matching_full_replays']}.")
        later = result["next_matching_request"]
        print(f"Next matching request: {later['value']} via {later['via']} from {later['observed_source']}.")
    elif args.scenario == "watch":
        n = result["wrong_deliveries_including_detecting_request"]
        print(f"Sampled audit found drift. Wrong deliveries up to and including detection: {n}.")
        print(f"Branch: {result['status_after_detection']}. Next request: {result['next_request']['value']} via origin.")
        if args.fail_on_drift:
            return 2
    else:
        for case in result["layouts"]:
            print(f"Layout {case['right_terms_per_unit']}: P1 {case['p1_frozen_rule_correct']}/{case['held_out']}, "
                  f"baseline {case['baseline_frozen_rule_correct']}/{case['held_out']} on unseen inputs. "
                  f"Origin calls through validation: P1 {case['p1_origin_calls_through_activation']}, "
                  f"baseline {case['baseline_origin_calls_through_validation']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
