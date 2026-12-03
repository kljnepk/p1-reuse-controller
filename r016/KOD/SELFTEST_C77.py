"""Refusal atomicity on real paused C77 databases; networking forbidden."""
import argparse
import json
import shutil
import socket
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from CONTROLLER_C77 import Controller, Parent
from RUNTIME_C71 import NoCheckpoint
from KERNEL_C6D import conn, js, dg


def run(work):
    work = Path(work)
    case = work / 'RESTART_NO_CP'
    checks = []
    def forbidden(*args, **kwargs):
        raise AssertionError('C77_SELFTEST_NETWORK_FORBIDDEN')
    socket.socket = forbidden
    final = conn(case / 'MACHINE.sqlite')
    try:
        refusal = json.loads(final.execute('SELECT body FROM c77_checkpoint_refusals').fetchone()[0])
    finally:
        final.close()
    source = case / 'SNAPSHOT_REFUSAL_BEFORE_KILLED.sqlite'
    original_method = Parent.repair_step
    def state(c):
        tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {t: [tuple(r) for r in c.execute('SELECT * FROM "' + t + '" ORDER BY rowid')] for t in tables}
    def missing(subject):
        error = NoCheckpoint('70_NO_LEGAL_ORIGINAL_CHECKPOINT')
        error.refusal = {k: refusal[k] for k in ('planned_id', 'mode', 'coord', 'updates', 'statuses',
                                               'source_binding_sha', 'checkpoints')}
        raise error
    with tempfile.TemporaryDirectory(prefix='C77_GATES_', dir=work.parent) as tmp:
        path = Path(tmp) / 'copy.sqlite'
        shutil.copyfile(source, path)
        c = conn(path)
        subject = object.__new__(Controller)
        subject.c = c
        subject.pause = lambda *args: None
        try:
            before = state(c)
            unaffected = {t: [tuple(r) for r in c.execute("SELECT * FROM " + t + " WHERE domain!='JOINT' ORDER BY rowid")]
                          for t in ('family', 'certificates')}
            def unrelated(subject):
                raise RuntimeError('UNRELATED_ERROR_MUST_PROPAGATE')
            Parent.repair_step = unrelated
            try:
                subject.repair_step()
            except RuntimeError as e:
                assert str(e) == 'UNRELATED_ERROR_MUST_PROPAGATE'
            else:
                raise AssertionError('UNRELATED_ERROR_SWALLOWED')
            assert state(c) == before
            checks.append('UNRELATED_ERROR_PROPAGATES_WITHOUT_MUTATION')
            def unbound(subject):
                raise NoCheckpoint('70_NO_LEGAL_ORIGINAL_CHECKPOINT')
            Parent.repair_step = unbound
            try:
                subject.repair_step()
            except AssertionError:
                pass
            else:
                raise AssertionError('UNBOUND_REFUSAL_ACCEPTED')
            assert state(c) == before
            checks.append('UNBOUND_REFUSAL_REJECTED_WITHOUT_MUTATION')
            Parent.repair_step = missing
            c.execute("CREATE TEMP TRIGGER fail_refusal BEFORE INSERT ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'INJECTED_REFUSAL_WRITE_FAILURE'); END")
            try:
                subject.repair_step()
            except sqlite3.IntegrityError as e:
                assert 'INJECTED_REFUSAL_WRITE_FAILURE' in str(e)
            else:
                raise AssertionError('WRITE_FAILURE_NOT_TRIGGERED')
            assert state(c) == before
            checks.append('STATE_EVENT_AND_REFUSAL_ROLL_BACK_TOGETHER')
            c.execute('DROP TRIGGER fail_refusal')
            subject.repair_step()
            saved = c.execute('SELECT * FROM c77_checkpoint_refusals').fetchone()
            body = json.loads(saved['body'])
            event = c.execute('SELECT * FROM events WHERE seq=?', (saved['event_seq'],)).fetchone()
            repair = c.execute('SELECT * FROM l_repairs WHERE id=?', (body['job'],)).fetchone()
            data = json.loads(repair['data'])
            assert body == refusal and saved['digest'] == dg(body)
            assert event['op'] == '77_CHECKPOINT_REFUSED' and json.loads(event['payload'])['refusal_sha'] == dg(body)
            assert repair['stage'] == 'OFF_CHECKPOINT' and data['models'] == body['models_before']
            assert data['hypotheses_exhausted'] is False
            assert c.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0
            assert json.loads(c.execute("SELECT value FROM l_state WHERE key='mode'").fetchone()[0]) == 'SAFE_FALLBACK'
            checks.append('DURABLE_REFUSAL_PRESERVES_H_WITHOUT_FALSE_EMPTY')
            assert c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0] == 0
            assert c.execute("SELECT count(*) FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0] == 0
            assert unaffected == {t: [tuple(r) for r in c.execute("SELECT * FROM " + t + " WHERE domain!='JOINT' ORDER BY rowid")]
                                  for t in ('family', 'certificates')}
            checks.append('REFUSAL_REVOKES_ONLY_AFFECTED_BRANCH')
            after = state(c)
            for statement, name in [("UPDATE c77_checkpoint_refusals SET digest='bad'", 'IMMUTABLE_UPDATE'),
                                    ('DELETE FROM c77_checkpoint_refusals', 'IMMUTABLE_DELETE')]:
                try:
                    c.execute(statement)
                except sqlite3.IntegrityError:
                    pass
                else:
                    raise AssertionError('MUTABLE_REFUSAL')
                assert state(c) == after
                checks.append(name)
            try:
                subject.repair_step()
            except AssertionError:
                pass
            else:
                raise AssertionError('DUPLICATE_REFUSAL_ACCEPTED')
            assert state(c) == after
            checks.append('DUPLICATE_TERMINAL_TRANSITION_REJECTED')
        finally:
            Parent.repair_step = original_method
            c.close()
    result = {'status': 'PASS_C77_RUNTIME_REFUSAL_GATES', 'count': len(checks),
              'checks': checks, 'network_calls': 0, 'actual_paused_database': True}
    (work / 'SELFTEST_RESULT_C77.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(js(result))
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    a = p.parse_args()
    run(a.work)
