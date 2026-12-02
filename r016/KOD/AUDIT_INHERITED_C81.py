"""Frozen source and actual-process acceptance for both current P1 policies."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from AUDIT_POLICY_C81 import audit_binding, audit_events, db, read, sha, ck, js, CASES


def run(work, code):
    work, code = Path(work), Path(code)
    freeze = read(code / 'SOURCE_FREEZE_C78.json')
    ck(freeze['parent_zip_sha256'] == 'cefbb6b10dd048ce7ec8b40c7bd0208a992cf0edb6d7a1d81281a8bdae9b4f46', '78_NATIVE_PARENT')
    ck(len(freeze['parent_files_sha256']) == 593, '78_PARENT_SOURCE_COUNT')
    for name, expected in {**freeze['parent_files_sha256'], **freeze['new_files_sha256']}.items():
        ck(sha((code / name).read_bytes()) == expected, '78_FROZEN_SOURCE_' + name)
    expected_production = {n: sha((code / n).read_bytes()) for n in ('CONTROLLER_C78.py', 'INIT_C78.py')}
    ck(freeze['current_production_sha256'] == expected_production, '78_FROZEN_CURRENT_PRODUCTION')
    paths = []
    challenge = read(code / 'CHALLENGE_C75.json')
    for dataset in challenge['datasets']:
        for world in dataset['challenge']['worlds']:
            path = work / 'REGRESSION' / dataset['id'] / world['id'] / 'P1'
            paths.append((path, read(path / 'RUN_C72.json'), 'CONSENSUS'))
    for name in ('LATE_EMPTY', 'SAME_LABEL_CONTEXT'):
        path = work / 'LIFECYCLE' / name
        paths.append((path, read(path / 'RUN_REPORT_C71.json'), 'CONSENSUS'))
    path = work / 'CONTEXT/VALIDATION_CONTEXT'
    paths.append((path, read(path / 'RUN_CONTEXT_C74.json'), 'CONSENSUS'))
    for name in ('DEFAULT_CP2', 'EARLIER_CP1', 'NO_LEGAL_CP', 'RESTART_NO_CP'):
        path = work / 'CHECKPOINTS' / name
        paths.append((path, read(path / 'RUN_REPORT_CHECKPOINTS_C78.json'), 'CONSENSUS'))
    for name in CASES:
        path = work / 'POLICY' / name
        paths.append((path, read(path / 'RUN_REPORT_POLICY_C78.json'), 'ACTIVE'))
    rows = []
    for path, report, expected_mode in paths:
        c = db(path / 'MACHINE.sqlite')
        try:
            events, byop = audit_events(c)
            runs = audit_binding(c, code, report, byop)
            ck(read(path / 'PUBLIC_CONTRACT.json')['hypothesis_mode'] == expected_mode, '78_SUITE_POLICY')
            rows.append({'path': path.relative_to(work).as_posix(), 'mode': expected_mode,
                         'boots': len(runs), 'sigkills': sum(r['returncode'] == -9 for r in runs)})
        finally:
            c.close()
    reports = {name: read(work / path) for name, path in {
        'policy': 'POLICY/AUDIT_RESULT_POLICY_C78.json',
        'policy_negatives': 'POLICY/NEGATIVE_RESULT_POLICY_C78.json',
        'policy_gates': 'POLICY/SELFTEST_RESULT_C78.json',
        'checkpoints': 'CHECKPOINTS/AUDIT_RESULT_CHECKPOINTS_C78.json',
        'checkpoint_negatives': 'CHECKPOINTS/NEGATIVE_RESULT_CHECKPOINTS_C78.json',
        'checkpoint_gates': 'CHECKPOINTS/SELFTEST_RESULT_C77.json',
        'regression': 'REGRESSION/AUDIT_RESULT_REGRESSION_C78.json',
        'outcome_negatives': 'REGRESSION/NEGATIVE_RESULT_C76.json',
        'lifecycle': 'LIFECYCLE/AUDIT_RESULT_LIFECYCLE_C78.json',
        'outcome_gates': 'LIFECYCLE/SELFTEST_RESULT_C76.json',
        'context': 'CONTEXT/AUDIT_RESULT_CONTEXT_C78.json',
    }.items()}
    ck(all(r['status'].startswith('PASS_') for r in reports.values()), '78_ALL_REPORTS_PASS')
    active = reports['policy']
    ck(active['scenarios'] == 7 and active['active_plans'] == 12 and active['active_answers'] == 11
       and active['checkpoint_refusals'] == active['budget_stops'] == 1 and active['real_sigkills'] == 14
       and active['pending_cancelled'] == 4 and active['child_effects'] == 11, '78_ACTIVE_COMPLETE_SCOPE')
    reg = reports['regression']
    ck(reg['same_physical_and_causal_history_pairs'] == reg['complete_arms'] == 12
       and reg['counts']['verified_labels_correct'] == 288 and reg['counts']['EFFECT_CONTRADICTED'] == 14
       and reg['physical_cost_and_historical_errors'] == {'all_http_calls':4595, 'initial_wrong_effects':12,
          'later_wrong_effects':2, 'target_origins':1296, 'wrong_returned_labels':2}, '78_UNCHANGED_CONSENSUS_REGRESSION')
    ck(reports['checkpoints']['scenarios'] == 4 and reports['checkpoints']['delta_subsets'] == 30
       and reports['checkpoints']['real_sigkills'] == 2 and reports['checkpoints']['checkpoint_refusals'] == 2, '78_CONSENSUS_CHECKPOINTS')
    ck(reports['lifecycle']['real_sigkills'] == 22 and reports['context']['real_sigkills'] == 4, '78_CONTINUOUS_REGRESSION')
    expected_counts = {'policy_negatives':22, 'checkpoint_negatives':21, 'outcome_negatives':16,
                       'policy_gates':14, 'checkpoint_gates':8, 'outcome_gates':8}
    ck(all(reports[n]['count'] == count for n, count in expected_counts.items()), '78_NEGATIVE_AND_RUNTIME_SCOPE')
    ck(len(rows) == 26 and sum(r['sigkills'] for r in rows) == 42, '78_ACTUAL_PROCESS_SCOPE')
    result = {'status':'PASS_C81_INHERITED_26_SCENARIO_REGRESSION',
              'parent_files_preserved':593, 'current_scenarios':len(rows),
              'current_controller_boots':sum(r['boots'] for r in rows), 'real_sigkills':42,
              'policy_scenarios':{'ACTIVE':7, 'CONSENSUS':19},
              'falsifications':59, 'runtime_gates':30, 'active_answers':11,
              'active_checkpoint_refusals':1, 'active_budget_stops':1,
              'consensus_regression_counts':reg['counts'],
              'consensus_physical_history_unchanged':reg['physical_cost_and_historical_errors'],
              'both_modes_in_same_current_controller':True, 'historical_reference_acceptance_retained':True,
              'final_24_requirement_acceptance_complete':False, 'cost_or_capability_advantage_claimed':False,
              'automatic_compensation_added':False, 'rows':rows,
              'limits':['SYNTHETIC_FINITE_DECLARED_SCHEMAS', 'KNOWN_INPUTS_NOT_NEW_HELDOUT',
                        'ACTIVE_RESOLUTION_ON_REPRESENTATIVE_DOMAIN', 'SINGLE_HOST_TRUSTED_SERVICES_PYTHON_GUARD',
                        'HISTORICAL_ERRORS_RETAINED', 'FINAL_REQUIREMENTS_MATRIX_ACCEPTANCE_PENDING']}
    output = work / 'AUDIT_RESULT_C81_REGRESSION.json'
    output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(js({k:v for k,v in result.items() if k != 'rows'}))
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    p.add_argument('--code', required=True)
    args = p.parse_args()
    run(args.work, args.code)
