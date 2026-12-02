"""Live checkpoint qualification for the C77 controller.

Supervision supplies inputs, authenticated version changes and process faults.
No controller checkpoint, family, repair, certificate or result is edited.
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

CASES = ('DEFAULT_CP2', 'EARLIER_CP1', 'NO_LEGAL_CP', 'RESTART_NO_CP')


def run_case(code, work, variant):
    code = Path(code).resolve()
    work = Path(work).resolve()
    assert variant in CASES and not work.exists(), 'C77_NEW_WORK_AND_CASE'
    sys.path.insert(0, str(code))
    from RUN_SCHEMA_C70 import world, queue
    from RUNTIME_C70 import call
    from SCHEMA_C70 import Schema, clone, set_value

    def js(body):
        return json.dumps(body, sort_keys=True, separators=(',', ':'))

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def save(name, body):
        (work / name).write_text(json.dumps(body, indent=2, sort_keys=True) + '\n')

    def database(path=None):
        connection = sqlite3.connect('file:' + str(path or work / 'MACHINE.sqlite') + '?mode=ro', uri=True)
        connection.row_factory = sqlite3.Row
        return connection

    def state(connection):
        return {row['key']: json.loads(row['value']) for row in connection.execute('SELECT * FROM l_state')}

    work.mkdir(parents=True)
    (work / 'PRIVATE').mkdir()
    schema, e1, e2, negative, policy, auxiliary = world(0)
    sc = Schema(schema)
    contract = {
        'profile': 'SCHEMA_LIFECYCLE_C71', 'hypothesis_mode': 'CONSENSUS',
        'schema': schema, 'source_id': 'original/C77/' + variant + '/seed-9',
        'e1': e1, 'seed_negative': negative, 'max_subset_budget': 15,
        'max_linear_terms': 4, 'linear_coefficients': [-4, -3, -2, -1, 1, 2, 3, 4],
        'linear_search_budget': 20000000, 'candidate_budget': 2048,
        'max_adaptive_queries': 64,
    }
    save('PUBLIC_CONTRACT.json', contract)
    save('SCENARIO.json', {'variant': variant, 'e2': e2, 'auxiliary_field': auxiliary,
                          'private_policy_passed_to_controller': False,
                          'stationary_target_rule': True, 'synthetic_fixture': True})
    names = ['CONTROLLER_C81.py', 'CONTROLLER_C76.py', 'CONTROLLER_C74.py',
             'CONTROLLER_C73.py', 'CONTROLLER_C71.py', 'CONTROLLER_SCHEMA_C70.py',
             'RUNTIME_C70.py', 'RUNTIME_C71.py', 'RUNTIME_C74.py', 'SERVICE_C71.py']
    source_hashes = {name: sha((code / name).read_bytes()) for name in names}
    keys = {role: secrets.token_hex(32) for role in ('A', 'B', 'TARGET')}
    tokens = {role: secrets.token_hex(24) for role in keys}
    services = []
    open_logs = []
    runs = []
    faults = []

    def controller(tag, fault=None):
        path = work / (tag + '.log')
        with path.open('xb') as output:
            args = [sys.executable, '-I', '-B', '-S', str(code / 'CONTROLLER_C81.py'),
                    '--code', str(code), '--work', str(work)]
            if fault:
                args.extend(['--fault', fault])
            process = subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            try:
                if fault:
                    marker = work / ('FAULT_' + fault + '.json')
                    deadline = time.monotonic() + 300
                    while not marker.exists():
                        assert process.poll() is None and time.monotonic() < deadline, 'C77_EARLY_' + tag + '_' + path.read_text()[-3000:]
                        time.sleep(0.03)
                    evidence = json.loads(marker.read_text())
                    assert evidence['pid'] == process.pid, 'C77_FAULT_PID'
                    os.kill(process.pid, signal.SIGKILL)
                    returncode = process.wait(timeout=20)
                    assert returncode == -9, 'C77_REAL_SIGKILL'
                    faults.append({**evidence, 'tag': tag, 'returncode': returncode})
                    marker.rename(work / (tag + '_FAULT.json'))
                    source = sqlite3.connect(work / 'MACHINE.sqlite')
                    snapshot = sqlite3.connect(work / ('SNAPSHOT_' + tag + '.sqlite'))
                    source.backup(snapshot)
                    snapshot.close()
                    source.close()
                else:
                    returncode = process.wait(timeout=400)
                    assert returncode == 0, 'C77_CONTROLLER_' + tag + '_' + path.read_text()[-5000:]
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        runs.append({'tag': tag, 'pid': process.pid, 'returncode': returncode})

    try:
        for role in ('A', 'B', 'TARGET'):
            directory = work / ('LIVE_' + role)
            directory.mkdir()
            config = {'role': role, 'schema': schema, 'key': keys[role], 'admin_token': tokens[role]}
            if role == 'TARGET':
                config.update(policy=policy, upstream_keys={r: keys[r] for r in ('A', 'B')},
                              peer_ready={r: str(work / ('LIVE_' + r) / 'READY.json') for r in ('A', 'B')})
            config_path = work / 'PRIVATE' / (role + '.json')
            config_path.write_text(js(config) + '\n')
            output = (directory / 'SERVICE.log').open('xb')
            open_logs.append(output)
            process = subprocess.Popen([sys.executable, '-I', '-B', '-S', str(code / 'SERVICE_C71.py'),
                                        '--work', str(directory), '--config', str(config_path)],
                                       stdout=output, stderr=subprocess.STDOUT)
            services.append(process)
            deadline = time.monotonic() + 20
            while not (directory / 'READY.json').exists():
                assert process.poll() is None and time.monotonic() < deadline, 'C77_SERVICE_NOT_READY_' + role
                time.sleep(0.03)
        save('SERVICES_STARTED.json', {'roles': ['A', 'B', 'TARGET'], 'pids': [p.pid for p in services], 'starts': 1})
        controller('INITIALIZE')
        connection = database()
        original = connection.execute('SELECT body FROM c70_original').fetchone()[0]
        parents = [list(row) for row in connection.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")]
        connection.close()
        save('ORIGINAL_BEFORE.json', json.loads(original))
        save('PARENTS_BEFORE.json', parents)
        match = clone(e1)
        set_value(match, auxiliary, 0)
        queue(work, 'order/matching/71', match)
        controller('MATCHING_REUSE')
        transitions = {}
        changed_roles = () if variant == 'DEFAULT_CP2' else (('B',) if variant == 'EARLIER_CP1' else ('A', 'B'))
        for role in changed_roles:
            ready = json.loads((work / ('LIVE_' + role) / 'READY.json').read_text())
            before = call(ready, '/status', {})
            transition = call(ready, '/advance', {'token': tokens[role]})
            after = call(ready, '/status', {})
            assert transition == {'old': 1, 'new': 2}
            assert before['version'] == 1 and after['version'] == 2 and before['epoch'] == after['epoch']
            transitions[role] = {'before': before, 'transition': transition, 'after': after}
        save('CONTROL_TRANSITIONS.json', transitions)
        queue(work, 'order/mismatching/94', e2)
        if variant == 'RESTART_NO_CP':
            controller('REFUSAL_BEFORE_KILLED', 'CHECKPOINT_BEFORE_REFUSAL')
            connection = database(work / 'SNAPSHOT_REFUSAL_BEFORE_KILLED.sqlite')
            assert connection.execute('SELECT count(*) FROM c77_checkpoint_refusals').fetchone()[0] == 0
            assert state(connection)['mode'] == 'REPAIR'
            connection.close()
            controller('REFUSAL_AFTER_KILLED', 'CHECKPOINT_REFUSAL_DURABLE')
            connection = database(work / 'SNAPSHOT_REFUSAL_AFTER_KILLED.sqlite')
            assert connection.execute('SELECT count(*) FROM c77_checkpoint_refusals').fetchone()[0] == 1
            assert state(connection)['mode'] == 'SAFE_FALLBACK'
            connection.close()
        controller('REPAIR_RECOVERED')
        connection = database()
        current_state = state(connection)
        repair = connection.execute('SELECT * FROM l_repairs ORDER BY rowid DESC LIMIT 1').fetchone()
        repair_data = json.loads(repair['data'])
        subsets = connection.execute('SELECT count(*) FROM l_subsets').fetchone()[0]
        replay_stages = [json.loads(row[0])['stage'] for row in connection.execute('SELECT body FROM c70_replays')]
        refusal_count = connection.execute('SELECT count(*) FROM c77_checkpoint_refusals').fetchone()[0]
        if variant == 'DEFAULT_CP2':
            assert current_state['mode'] == 'READY' and current_state['revision'] == 2 and repair['stage'] == 'DONE'
            assert subsets == 15 and replay_stages == [2] * 15 and refusal_count == 0
            seen = {row[0] for row in connection.execute("SELECT coord FROM paid WHERE domain='JOINT'")}
            selected = []
            for label in ('ALLOW', 'DENY'):
                cert = connection.execute("SELECT * FROM certificates WHERE domain='JOINT' AND label=? AND status='ACTIVE'", (label,)).fetchone()
                assert cert is not None
                coord = next(q for q in sc.box_points(json.loads(cert['box'])) if js(q) not in seen)
                selected.append((label, coord))
                seen.add(js(coord))
            connection.close()
            for label, coord in selected:
                queue(work, 'later/' + label, coord)
            controller('NONEXACT_EFFECTS')
        else:
            assert current_state['mode'] == 'SAFE_FALLBACK' and current_state['revision'] == 1
            if variant == 'EARLIER_CP1':
                assert subsets == 15 and replay_stages == [1] * 15 and refusal_count == 0
                assert repair['stage'] == 'OFF_CONTEXT' and repair_data['models']
                assert repair_data['off_reason'] == 'VALIDATION_CONTEXT_CHANGED'
            else:
                assert subsets == 0 and replay_stages == [] and refusal_count == 1
                assert repair['stage'] == 'OFF_CHECKPOINT' and repair_data['hypotheses_exhausted'] is False
                assert repair_data['off_reason'] == 'NO_LEGAL_ORIGINAL_CHECKPOINT'
            assert connection.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0
            connection.close()
            queue(work, 'later/fallback', e2)
            controller('FALLBACK_AFTER_RESTART')
        queue(work, 'outside/G1', negative)
        controller('OUTSIDE_G1')
        if variant == 'RESTART_NO_CP':
            connection = database()
            before_restarts = {
                'events': [list(row) for row in connection.execute('SELECT * FROM events ORDER BY seq')],
                'results': [list(row) for row in connection.execute('SELECT * FROM c76_results ORDER BY request_id')],
                'refusals': [list(row) for row in connection.execute('SELECT * FROM c77_checkpoint_refusals ORDER BY job')],
            }
            connection.close()
            controller('IDEMPOTENT_RESTART_1')
            controller('IDEMPOTENT_RESTART_2')
            connection = database()
            after_restarts = {
                'events': [list(row) for row in connection.execute('SELECT * FROM events ORDER BY seq')],
                'results': [list(row) for row in connection.execute('SELECT * FROM c76_results ORDER BY request_id')],
                'refusals': [list(row) for row in connection.execute('SELECT * FROM c77_checkpoint_refusals ORDER BY job')],
            }
            connection.close()
            assert before_restarts == after_restarts, 'C77_DUPLICATE_EVENT_RESULT_OR_REFUSAL'
            save('RESTART_STABILITY.json', {'same_events_results_refusals': True,
                                          'before_sha256': sha(js(before_restarts).encode()),
                                          'after_sha256': sha(js(after_restarts).encode()),
                                          'counts': {k: len(v) for k, v in before_restarts.items()}})
        connection = database()
        assert connection.execute('SELECT body FROM c70_original').fetchone()[0] == original
        assert [list(row) for row in connection.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")] == parents
        effects = connection.execute('SELECT count(*) FROM receiver').fetchone()[0]
        assert effects == (2 if variant == 'DEFAULT_CP2' else 0)
        end_state = state(connection)
        result_statuses = {}
        for row in connection.execute('SELECT body FROM c76_results'):
            status = json.loads(row[0])['status']
            result_statuses[status] = result_statuses.get(status, 0) + 1
        connection.close()
        assert all(p.poll() is None for p in services), 'C77_SERVICES_RESTARTED_OR_EXITED'
        assert source_hashes == {name: sha((code / name).read_bytes()) for name in names}
        report = {
            'status': 'PASS_C77_CHECKPOINT_SCENARIO', 'variant': variant,
            'controller_runs': runs, 'current_controller_sha256': source_hashes['CONTROLLER_C81.py'],
            'source_sha256': source_hashes, 'real_sigkills': len(faults),
            'mode': end_state['mode'], 'revision': end_state['revision'],
            'subsets': subsets, 'effects': effects, 'checkpoint_stages': replay_stages,
            'checkpoint_refusals': refusal_count, 'result_statuses': result_statuses,
            'off_reason': repair_data.get('off_reason'),
            'models_retained': len(repair_data['models']), 'same_services_entire_case': True,
            'source_e1_unchanged': True, 'other_families_unchanged': True,
            'private_rule_sha256': sha(js(policy).encode()), 'same_target_rule_throughout': True,
        }
        save('FAULT_EVIDENCE.json', faults)
        save('RUN_REPORT_CHECKPOINTS_C78.json', report)
        print(js({k: v for k, v in report.items() if k not in ('controller_runs', 'source_sha256', 'checkpoint_stages')}), flush=True)
    finally:
        for process in services:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
        for output in open_logs:
            output.close()


def run(code, work):
    code = Path(code).resolve()
    work = Path(work).resolve()
    assert not work.exists(), 'C77_SUITE_EXISTS'
    work.mkdir(parents=True)
    for variant in CASES:
        log = work / (variant + '.log')
        with log.open('xb') as output:
            result = subprocess.run([sys.executable, '-I', '-B', '-S', str(Path(__file__).resolve()),
                                     '--code', str(code), '--work', str(work / variant), '--case', variant],
                                    stdout=output, stderr=subprocess.STDOUT, timeout=900)
        assert result.returncode == 0, 'C77_CASE_' + variant + '_' + log.read_text()[-5000:]
        print('C77_SCENARIO=' + variant + '_PASS', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--code', required=True)
    parser.add_argument('--work', required=True)
    parser.add_argument('--case', choices=CASES)
    args = parser.parse_args()
    if args.case:
        run_case(args.code, args.work, args.case)
    else:
        run(args.code, args.work)
