"""Live checkpoint qualification for the C78 controller.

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
import platform

CASES = ('ACTIVE_BASIC', 'ACTIVE_RENAMED', 'ACTIVE_RESTART', 'ACTIVE_NO_CP', 'ACTIVE_BUDGET', 'ACTIVE_LATE', 'ACTIVE_CONTEXT')


def run_case(code, work, variant):
    code = Path(code).resolve()
    work = Path(work).resolve()
    assert variant in CASES and not work.exists(), 'C78_NEW_WORK_AND_CASE'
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
    schema, e1, e2, negative, policy, auxiliary = world(1 if variant == 'ACTIVE_RENAMED' else 0)
    if variant == 'ACTIVE_LATE':
        policy['exclude'] = [{'field': auxiliary, 'value': 2}]
    sc = Schema(schema)
    contract = {
        'profile': 'SCHEMA_LIFECYCLE_C71', 'hypothesis_mode': 'ACTIVE',
        'schema': schema, 'source_id': 'original/C78/' + variant + '/seed-9',
        'e1': e1, 'seed_negative': negative, 'max_subset_budget': 15,
        'max_linear_terms': 4, 'linear_coefficients': [-4, -3, -2, -1, 1, 2, 3, 4],
        'linear_search_budget': 20000000, 'candidate_budget': 2048,
        'max_adaptive_queries': 0 if variant == 'ACTIVE_BUDGET' else 64,
    }
    save('PUBLIC_CONTRACT.json', contract)
    save('SCENARIO.json', {'variant': variant, 'e2': e2, 'auxiliary_field': auxiliary,
                          'private_policy_passed_to_controller': False,
                          'stationary_target_rule': True, 'synthetic_fixture': True})
    names = ['INIT_C78.py', 'CONTROLLER_C78.py', 'CONTROLLER_C77.py', 'CONTROLLER_C76.py', 'CONTROLLER_C74.py',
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
            args = [sys.executable, '-I', '-B', '-S', str(code / 'CONTROLLER_C78.py'),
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
                        assert process.poll() is None and time.monotonic() < deadline, 'C78_EARLY_' + tag + '_' + path.read_text()[-3000:]
                        time.sleep(0.03)
                    evidence = json.loads(marker.read_text())
                    assert evidence['pid'] == process.pid, 'C78_FAULT_PID'
                    os.kill(process.pid, signal.SIGKILL)
                    returncode = process.wait(timeout=20)
                    assert returncode == -9, 'C78_REAL_SIGKILL'
                    faults.append({**evidence, 'tag': tag, 'returncode': returncode})
                    marker.rename(work / (tag + '_FAULT.json'))
                    source = sqlite3.connect(work / 'MACHINE.sqlite')
                    snapshot = sqlite3.connect(work / ('SNAPSHOT_' + tag + '.sqlite'))
                    source.backup(snapshot)
                    snapshot.close()
                    source.close()
                else:
                    returncode = process.wait(timeout=400)
                    assert returncode == 0, 'C78_CONTROLLER_' + tag + '_' + path.read_text()[-5000:]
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
                assert process.poll() is None and time.monotonic() < deadline, 'C78_SERVICE_NOT_READY_' + role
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
        queue(work, 'order/mismatching/94', e2)
        if variant in ('ACTIVE_RESTART', 'ACTIVE_NO_CP'):
            controller('ACTIVE_PLAN_KILLED', 'ACTIVE_PLAN_DURABLE')
        if variant == 'ACTIVE_RESTART':
            controller('ACTIVE_OBSERVATION_KILLED', 'ACTIVE_OBSERVATION_DURABLE')
            controller('ACTIVE_FILTER_KILLED', 'ACTIVE_FILTER_DURABLE')
        if variant == 'ACTIVE_NO_CP':
            for role in ('A', 'B'):
                ready = json.loads((work / ('LIVE_' + role) / 'READY.json').read_text())
                before = call(ready, '/status', {})
                advance = call(ready, '/advance', {'token': tokens[role]})
                after = call(ready, '/status', {})
                assert advance == {'old': 1, 'new': 2}
                transitions[role] = {'before': before, 'transition': advance, 'after': after}
            controller('ACTIVE_REFUSAL_BEFORE_KILLED', 'CHECKPOINT_BEFORE_REFUSAL')
            controller('ACTIVE_REFUSAL_DURABLE_KILLED', 'CHECKPOINT_REFUSAL_DURABLE')
        if variant == 'ACTIVE_BUDGET':
            controller('ACTIVE_BUDGET_KILLED', 'ACTIVE_BUDGET_DURABLE')
        controller('REPAIR_RECOVERED')
        connection = database()
        repair = connection.execute('SELECT * FROM l_repairs ORDER BY rowid LIMIT 1').fetchone()
        first = json.loads(repair['data'])
        current_state = state(connection)
        success = variant not in ('ACTIVE_BUDGET', 'ACTIVE_NO_CP')
        assert connection.execute('SELECT count(*) FROM l_subsets').fetchone()[0] == 15
        if success:
            assert current_state['mode'] == 'READY' and current_state['revision'] == 2
            assert first['probes'] > 0 and first['models'] and repair['stage'] == 'DONE'
            assert all(sc.consensus(first['models'], q) is not None for q in sc.points(e1, True))
        else:
            assert current_state['mode'] == 'SAFE_FALLBACK' and current_state['revision'] == 1
            assert first['models'] and first['hypotheses_exhausted'] is False
            assert repair['stage'] == ('OFF_CHECKPOINT' if variant == 'ACTIVE_NO_CP' else 'OFF_ACTIVE_BUDGET')
            assert connection.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0
        connection.close()

        def candidates(aux_value, label=None):
            connection = database()
            seen = {row[0] for row in connection.execute("SELECT coord FROM paid WHERE domain='JOINT'")}
            seen |= {row[0] for row in connection.execute('SELECT coord FROM l_inbox')}
            result = []
            for certificate in connection.execute("SELECT * FROM certificates WHERE domain='JOINT' AND status='ACTIVE' ORDER BY label"):
                if label and certificate['label'] != label:
                    continue
                for coord in sc.box_points(json.loads(certificate['box'])):
                    from RELATIONS_C6Z import value
                    if js(coord) not in seen and value(coord, auxiliary) == aux_value:
                        result.append(coord)
            connection.close()
            return result

        if success:
            for label in ('ALLOW', 'DENY'):
                options = candidates(0, label)
                assert options, 'C78_NONEXACT_CHILD_' + label
                queue(work, 'later/' + label, options[0])
            if variant == 'ACTIVE_RESTART':
                controller('ACTIVE_REMOTE_KILLED', 'REMOTE_COMMIT')
            controller('NONEXACT_EFFECTS')
        else:
            queue(work, 'later/fallback', e2)
            controller('FALLBACK_AFTER_RESTART')

        if variant == 'ACTIVE_LATE':
            bad = candidates(2, 'ALLOW')
            assert bad, 'C78_LATE_COUNTEREXAMPLE'
            queue(work, 'late/consumed', bad[0])
            pending = candidates(0)
            assert len(pending) >= 2
            for i, coord in enumerate(pending[:2]):
                queue(work, 'pending/late/' + str(i), coord)
            controller('ACTIVE_LATE_ACK_KILLED', 'ACK_BEFORE_POST')
            controller('ACTIVE_QUARANTINE_KILLED', 'QUARANTINE_DURABLE')
            controller('ACTIVE_EMPTY_KILLED', 'EMPTY_DURABLE')
            controller('ACTIVE_LATE_RECOVERED')
        if variant == 'ACTIVE_CONTEXT':
            pending = candidates(0)
            assert len(pending) >= 3
            for i, coord in enumerate(pending[:2]):
                queue(work, 'pending/context/' + str(i), coord)
            controller('ACTIVE_UNSENT_KILLED', 'BATCH_READY')
            ready = json.loads((work / 'LIVE_TARGET/READY.json').read_text())
            before = call(ready, '/status', {})
            advance = call(ready, '/advance', {'token': tokens['TARGET']})
            after = call(ready, '/status', {})
            transitions['TARGET'] = {'before': before, 'transition': advance, 'after': after}
            queue(work, 'context/probe', pending[2])
            controller('ACTIVE_CONTEXT_BEFORE_KILLED', 'CONTEXT_BEFORE_FENCE')
            controller('ACTIVE_CONTEXT_DURABLE_KILLED', 'CONTEXT_FENCE_DURABLE')
            controller('ACTIVE_CONTEXT_RECOVERED')
        queue(work, 'outside/G1', negative)
        controller('OUTSIDE_G1')

        def durable_view():
            connection = database()
            tables = ('events', 'c76_results', 'c77_checkpoint_refusals', 'c78_active_plans',
                      'c78_active_answers', 'c78_budget_stops', 'l_repairs', 'family',
                      'certificates', 'receiver', 'l_inbox', 'l_outbox', 'paid')
            result = {table: [list(row) for row in connection.execute('SELECT * FROM ' + table + ' ORDER BY rowid')] for table in tables}
            connection.close()
            return result
        before_restarts = durable_view()
        controller('IDEMPOTENT_RESTART_1')
        controller('IDEMPOTENT_RESTART_2')
        after_restarts = durable_view()
        assert before_restarts == after_restarts, 'C78_DUPLICATE_DURABLE_STATE'
        save('RESTART_STABILITY.json', {'same_durable_state': True,
                                      'before_sha256': sha(js(before_restarts).encode()),
                                      'after_sha256': sha(js(after_restarts).encode()),
                                      'counts': {key: len(value) for key, value in before_restarts.items()}})
        connection = database()
        assert connection.execute('SELECT body FROM c70_original').fetchone()[0] == original
        assert [list(row) for row in connection.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")] == parents
        end = state(connection)
        counts = {table: connection.execute('SELECT count(*) FROM ' + table).fetchone()[0]
                  for table in ('c78_active_plans', 'c78_active_answers', 'c78_budget_stops',
                                'c77_checkpoint_refusals', 'u_cancelled', 'receiver', 'c76_results')}
        assert counts['receiver'] == (3 if variant == 'ACTIVE_LATE' else (2 if success else 0))
        assert counts['u_cancelled'] == (2 if variant in ('ACTIVE_LATE', 'ACTIVE_CONTEXT') else 0)
        assert end['mode'] == ('SAFE_FALLBACK' if variant in ('ACTIVE_LATE', 'ACTIVE_CONTEXT', 'ACTIVE_NO_CP', 'ACTIVE_BUDGET') else 'READY')
        connection.close()
        assert all(process.poll() is None for process in services)
        assert source_hashes == {name: sha((code / name).read_bytes()) for name in names}
        report = {'status': 'PASS_C78_ACTIVE_SCENARIO', 'host': platform.system(), 'variant': variant,
                  'controller_entrypoint': 'CONTROLLER_C78.py', 'controller_runs': runs,
                  'current_controller_sha256': source_hashes['CONTROLLER_C78.py'], 'source_sha256': source_hashes,
                  'real_sigkills': len(faults), 'mode': end['mode'], 'revision': end['revision'],
                  'first_active_queries': first['probes'], 'first_surviving_h': len(first['models']),
                  'counts': counts, 'same_services_entire_case': True, 'source_e1_unchanged': True,
                  'other_families_unchanged': True, 'private_rule_sha256': sha(js(policy).encode())}
        save('CONTROL_TRANSITIONS.json', transitions)
        save('FAULT_EVIDENCE.json', faults)
        save('RUN_REPORT_POLICY_C78.json', report)
        print(js({key: value for key, value in report.items() if key not in ('controller_runs', 'source_sha256')}), flush=True)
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
    assert not work.exists(), 'C78_SUITE_EXISTS'
    work.mkdir(parents=True)
    for variant in CASES:
        log = work / (variant + '.log')
        with log.open('xb') as output:
            result = subprocess.run([sys.executable, '-I', '-B', '-S', str(Path(__file__).resolve()),
                                     '--code', str(code), '--work', str(work / variant), '--case', variant],
                                    stdout=output, stderr=subprocess.STDOUT, timeout=1200)
        assert result.returncode == 0, 'C78_CASE_' + variant + '_' + log.read_text()[-5000:]
        print('C78_SCENARIO=' + variant + '_PASS', flush=True)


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
