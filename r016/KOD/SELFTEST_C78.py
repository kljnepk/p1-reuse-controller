"""Exercise current ACTIVE atomicity on actual paused databases, offline."""
import argparse
import json
import shutil
import socket
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from CONTROLLER_C78 import Controller
from KERNEL_C6D import conn, js, dg
from RUNTIME_C6L import get
from RUNTIME_C71 import NoCheckpoint
from SCHEMA_C70 import Schema


def run(work):
    work = Path(work)
    checks = []
    def forbidden(*args, **kwargs):
        raise AssertionError('C78_SELFTEST_NETWORK_FORBIDDEN')
    socket.socket = forbidden
    def state(c):
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {t: [tuple(r) for r in c.execute('SELECT * FROM "' + t + '" ORDER BY rowid')] for t in tables}
    def subject(c, case):
        obj = object.__new__(Controller)
        obj.c = c
        obj.spec = json.loads((case / 'PUBLIC_CONTRACT.json').read_text())
        obj.sc = Schema(obj.spec['schema'])
        obj.query_policy = 'ACTIVE'
        obj.pause = lambda *args: None
        def paid(ident, q, mode):
            row = c.execute('SELECT * FROM paid WHERE id=?', (ident,)).fetchone()
            assert row and row['coord'] == js(q) and row['mode'] == mode
            return row['label']
        obj.paid = paid
        return obj
    def rejected(call, allowed=(AssertionError, sqlite3.IntegrityError)):
        try:
            call()
        except allowed:
            return
        raise AssertionError('C78_SELFTEST_UNEXPECTED_ACCEPTANCE')
    with tempfile.TemporaryDirectory(prefix='C78_GATES_', dir=work.parent) as temp:
        temp = Path(temp)
        case = work / 'ACTIVE_RESTART'
        shutil.copyfile(case / 'SNAPSHOT_ACTIVE_OBSERVATION_KILLED.sqlite', temp / 'answer.sqlite')
        c = conn(temp / 'answer.sqlite')
        try:
            obj = subject(c, case)
            row = c.execute('SELECT * FROM l_repairs WHERE id=?', (get(c, 'job'),)).fetchone()
            original_data = json.loads(row['data'])
            original_options = obj.options(original_data)
            before = state(c)
            c.execute("CREATE TEMP TRIGGER fail_answer BEFORE INSERT ON c78_active_answers BEGIN SELECT RAISE(ABORT,'INJECTED_ANSWER_WRITE_FAILURE'); END")
            rejected(obj.repair_step, (sqlite3.IntegrityError,))
            assert state(c) == before
            checks.append('ACTIVE_H_EVENT_AND_ANSWER_ROLL_BACK_TOGETHER')
            c.execute('DROP TRIGGER fail_answer')
            physical = obj.paid
            def unrelated(*args):
                raise RuntimeError('UNRELATED_PHYSICAL_ERROR')
            obj.paid = unrelated
            rejected(obj.repair_step, (RuntimeError,))
            assert state(c) == before
            checks.append('UNRELATED_PHYSICAL_ERROR_PROPAGATES')
            def unbound(*args):
                raise NoCheckpoint('MISSING_LIVE_REFUSAL_EVIDENCE')
            obj.paid = unbound
            rejected(obj.repair_step, (AssertionError,))
            assert state(c) == before
            checks.append('UNBOUND_ACTIVE_REFUSAL_REJECTED')
            obj.paid = physical
            obj.query_policy = 'CONSENSUS'
            rejected(lambda: obj.active_step(row['id'], row, json.loads(row['data']), original_options))
            assert state(c) == before
            checks.append('CONSENSUS_CANNOT_ENTER_ACTIVE_STEP')
            obj.query_policy = 'ACTIVE'
            obj.repair_step()
            answer = c.execute('SELECT * FROM c78_active_answers ORDER BY rowid LIMIT 1').fetchone()
            final = conn(case / 'MACHINE.sqlite')
            try:
                expected = final.execute('SELECT * FROM c78_active_answers WHERE id=?', (answer['id'],)).fetchone()
                assert dict(answer) == dict(expected)
            finally:
                final.close()
            current_data = json.loads(c.execute('SELECT data FROM l_repairs WHERE id=?', (row['id'],)).fetchone()[0])
            assert current_data['models'] == json.loads(answer['body'])['after_h']
            assert current_data['probes'] == original_data['probes'] + 1
            assert current_data['evidence'].count(answer['id']) == 1
            checks.append('DURABLE_ACTIVE_FILTER_MATCHES_LIVE_RECOVERY')
            after = state(c)
            rejected(lambda: obj.active_step(row['id'], row, json.loads(row['data']), original_options))
            assert state(c) == after
            checks.append('DUPLICATE_ACTIVE_FILTER_REJECTED')
            for table in ('c78_active_plans', 'c78_active_answers'):
                for operation in ('UPDATE', 'DELETE'):
                    sql = 'UPDATE ' + table + " SET digest='corrupt'" if operation == 'UPDATE' else 'DELETE FROM ' + table
                    rejected(lambda sql=sql: c.execute(sql), (sqlite3.IntegrityError,))
                    assert state(c) == after
                    checks.append(table.upper() + '_IMMUTABLE_' + operation)
        finally:
            c.close()
        case = work / 'ACTIVE_NO_CP'
        shutil.copyfile(case / 'SNAPSHOT_ACTIVE_REFUSAL_BEFORE_KILLED.sqlite', temp / 'refusal.sqlite')
        c = conn(temp / 'refusal.sqlite')
        try:
            obj = subject(c, case)
            final = conn(case / 'MACHINE.sqlite')
            try:
                refusal = json.loads(final.execute('SELECT body FROM c77_checkpoint_refusals').fetchone()[0])
            finally:
                final.close()
            error = NoCheckpoint('70_NO_LEGAL_ORIGINAL_CHECKPOINT')
            error.refusal = {k: refusal[k] for k in ('planned_id', 'mode', 'coord', 'updates', 'statuses', 'source_binding_sha', 'checkpoints')}
            row = c.execute('SELECT * FROM l_repairs WHERE id=?', (refusal['job'],)).fetchone()
            before = state(c)
            c.execute("CREATE TEMP TRIGGER fail_refusal BEFORE INSERT ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'INJECTED_REFUSAL_WRITE_FAILURE'); END")
            rejected(lambda: obj.checkpoint_refusal(row['id'], row, json.loads(row['data']), error), (sqlite3.IntegrityError,))
            assert state(c) == before
            checks.append('ACTIVE_REFUSAL_EVENT_AND_STATE_ROLL_BACK_TOGETHER')
            c.execute('DROP TRIGGER fail_refusal')
            unaffected = {t: [tuple(r) for r in c.execute("SELECT * FROM " + t + " WHERE domain!='JOINT' ORDER BY rowid")] for t in ('family', 'certificates')}
            obj.checkpoint_refusal(row['id'], row, json.loads(row['data']), error)
            assert json.loads(c.execute('SELECT body FROM c77_checkpoint_refusals').fetchone()[0]) == refusal
            assert unaffected == {t: [tuple(r) for r in c.execute("SELECT * FROM " + t + " WHERE domain!='JOINT' ORDER BY rowid")] for t in ('family', 'certificates')}
            assert c.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0
            checks.append('ACTIVE_REFUSAL_PRESERVES_H_AND_OTHER_CLASSES')
        finally:
            c.close()
        case = work / 'ACTIVE_BUDGET'
        shutil.copyfile(case / 'MACHINE.sqlite', temp / 'budget.sqlite')
        c = conn(temp / 'budget.sqlite')
        try:
            before = state(c)
            for operation in ('UPDATE', 'DELETE'):
                sql = "UPDATE c78_budget_stops SET digest='corrupt'" if operation == 'UPDATE' else 'DELETE FROM c78_budget_stops'
                rejected(lambda sql=sql: c.execute(sql), (sqlite3.IntegrityError,))
                assert state(c) == before
                checks.append('ACTIVE_BUDGET_IMMUTABLE_' + operation)
        finally:
            c.close()
    report = {'status': 'PASS_C78_CURRENT_ACTIVE_RUNTIME_GATES', 'count': len(checks), 'checks': checks,
              'network_calls': 0, 'actual_paused_databases': True}
    (work / 'SELFTEST_RESULT_C78.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(js(report))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    run(p.parse_args().work)
