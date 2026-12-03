"""Release audit: exact source freeze and real C77 boot bindings for every case."""
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path


def js(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def dg(x):
    return hashlib.sha256(js(x).encode()).hexdigest()


def read(p):
    return json.loads(Path(p).read_text())


def ck(ok, message):
    if not ok:
        raise AssertionError('C77_AUDIT_' + message)


def run(work, code):
    work = Path(work)
    code = Path(code)
    freeze = read(code / 'SOURCE_FREEZE_C77.json')
    ck(len(freeze['parent_files_sha256']) == 572, 'PARENT_COUNT')
    for name, expected in {**freeze['parent_files_sha256'], **freeze['new_files_sha256']}.items():
        ck(hashlib.sha256((code / name).read_bytes()).hexdigest() == expected, 'SOURCE_' + name)
    binding = {n: hashlib.sha256((code / n).read_bytes()).hexdigest() for n in
               ('CONTROLLER_C77.py', 'CONTROLLER_C76.py', 'RUNTIME_C71.py',
                'RUNTIME_C74.py', 'CONTROLLER_SCHEMA_C70.py')}
    cases = []
    challenge = read(code / 'CHALLENGE_C75.json')
    for dataset in challenge['datasets']:
        for world in dataset['challenge']['worlds']:
            path = work / 'REGRESSION' / dataset['id'] / world['id'] / 'P1'
            cases.append((path, read(path / 'RUN_C72.json')['runs']))
    for name in ('LATE_EMPTY', 'SAME_LABEL_CONTEXT'):
        path = work / 'LIFECYCLE' / name
        cases.append((path, read(path / 'RUN_REPORT_C71.json')['controller_runs']))
    path = work / 'CONTEXT/VALIDATION_CONTEXT'
    cases.append((path, read(path / 'RUN_CONTEXT_C74.json')['controller_runs']))
    for name in ('DEFAULT_CP2', 'EARLIER_CP1', 'NO_LEGAL_CP', 'RESTART_NO_CP'):
        path = work / 'CHECKPOINTS' / name
        cases.append((path, read(path / 'RUN_REPORT_C77.json')['controller_runs']))
    boots = 0
    faults = 0
    audit_rows = []
    for path, runs in cases:
        c = sqlite3.connect('file:' + str(path / 'MACHINE.sqlite') + '?mode=ro', uri=True)
        c.row_factory = sqlite3.Row
        try:
            ck(c.execute('PRAGMA integrity_check').fetchall()[0][0] == 'ok', 'SQLITE_INTEGRITY')
            rows = c.execute('SELECT * FROM c77_binding').fetchall()
            ck(len(rows) == 1 and rows[0]['body'] == js(binding) and rows[0]['digest'] == dg(binding), 'CURRENT_BINDING')
            actual = {r['pid']: dict(r) for r in c.execute('SELECT * FROM c77_boots')}
            ck(set(actual) == {r['pid'] for r in runs}, 'ACTUAL_BOOT_SET')
            ck(set(actual) == {r[0] for r in c.execute('SELECT pid FROM c76_boots')}, 'INHERITED_BOOT_SET')
            for r in runs:
                ck(r['returncode'] in (0, -9), 'UNEXPECTED_PROCESS_FAILURE')
                b = actual[r['pid']]
                ck(b['source_sha'] == binding['CONTROLLER_C77.py'], 'CURRENT_SOURCE')
                ck(b['state'] == ('CLOSED' if r['returncode'] == 0 else 'OPEN'), 'BOOT_STATE')
                faults += r['returncode'] == -9
            boots += len(actual)
            count = c.execute('SELECT count(*) FROM c77_checkpoint_refusals').fetchone()[0]
            ck(count == (1 if path.name in ('NO_LEGAL_CP', 'RESTART_NO_CP') else 0), 'REFUSAL_SCOPE')
            audit_rows.append({'path': path.relative_to(work).as_posix(), 'boots': len(actual), 'refusals': count})
        finally:
            c.close()
    measurement = read(work / 'REGRESSION/AUDIT_RESULT_REGRESSION_C77.json')
    life = read(work / 'LIFECYCLE/AUDIT_RESULT_LIFECYCLE_C77.json')
    context = read(work / 'CONTEXT/AUDIT_RESULT_CONTEXT_C77.json')
    cp = read(work / 'CHECKPOINTS/AUDIT_RESULT_CHECKPOINTS_C77.json')
    neg = read(work / 'CHECKPOINTS/NEGATIVE_RESULT_CHECKPOINTS_C77.json')
    gates = read(work / 'CHECKPOINTS/SELFTEST_RESULT_C77.json')
    old_neg = read(work / 'REGRESSION/NEGATIVE_RESULT_C76.json')
    old_gates = read(work / 'LIFECYCLE/SELFTEST_RESULT_C76.json')
    repro = read(work / 'REPRO_C76/REPRO_RESULT.json')
    ck(all(r['status'].startswith('PASS_') for r in (measurement, life, context, cp, neg, gates, old_neg, old_gates)), 'ALL_AUDITS_PASS')
    ck(measurement['counts']['verified_labels_correct'] == 288 and measurement['counts']['EFFECT_CONTRADICTED'] == 14, 'REGRESSION_OUTCOMES')
    ck(measurement['same_physical_and_causal_history_pairs'] == 12 and measurement['physical_cost_and_historical_errors']['target_origins'] == 1296, 'REGRESSION_UNCHANGED')
    ck(repro['status'] == 'REPRODUCED_C76_UNHANDLED_NO_CHECKPOINT' and repro['delta_subset_origins_at_target'] == 0, 'PARENT_DEFECT_REPRODUCED')
    ck(len(cases) == 19 and faults == 28 and gates['count'] == old_gates['count'] == 8 and old_neg['count'] == 16, 'CURRENT_SCOPE_COUNTS')
    result = {
        'status': 'PASS_C77_CURRENT_CHECKPOINT_COMPLETION_AND_REGRESSION',
        'parent_files_preserved': 572,
        'current_scenarios': len(cases), 'current_controller_boots': boots,
        'real_sigkills': faults, 'new_refusal_boundary_sigkills': 2,
        'measurement_counts': measurement['counts'],
        'physical_cost_unchanged_on_regression': measurement['physical_cost_and_historical_errors'],
        'checkpoint_falsifications': neg['count'], 'outcome_falsifications': old_neg['count'],
        'refusal_runtime_gates': gates['count'], 'outcome_runtime_gates': old_gates['count'],
        'parent_defect_preserved': True,
        'rows': audit_rows,
        'historical_reference_acceptance_1_to_15_retained': True,
        'current_unified_active_and_consensus_acceptance_complete': False,
        'prevention_or_compensation_added': False,
        'cost_advantage_claimed': False,
        'limits': ['SYNTHETIC_DECLARED_SCHEMAS', 'SAME_KNOWN_REGRESSION_INPUTS',
                   'ACTIVE_MODE_REMAINS_IN_HISTORICAL_PROFILE', 'ONE_HOST_TRUSTED_PYTHON_GUARD',
                   'NO_EXTERNAL_WORKLOAD_OR_COST_ADVANTAGE', 'HISTORICAL_WRONG_EFFECTS_RETAINED']}
    (work / 'AUDIT_RESULT_C77.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(js({k: v for k, v in result.items() if k != 'rows'}))
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    p.add_argument('--code', required=True)
    a = p.parse_args()
    run(a.work, a.code)
