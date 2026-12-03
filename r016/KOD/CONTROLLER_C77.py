"""C76 plus durable, typed refusal when no original checkpoint is legal.

This closes the inherited C70/C71 exception mismatch. It does not change
hypothesis search, result semantics, validation, dispatch, or monitoring.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from CONTROLLER_C76 import Controller as Parent
from KERNEL_C6D import require, js, dg, sha, event, txn
from RUNTIME_C6L import get, put
from RUNTIME_C71 import NoCheckpoint, current, choose_checkpoint
from RELATIONS_C6Z import value


class Controller(Parent):
    def __init__(self, code, work, fault=None):
        super().__init__(code, work, fault)
        try:
            self.c.executescript('''
            CREATE TABLE IF NOT EXISTS c77_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c77_boots(pid INTEGER PRIMARY KEY,state TEXT NOT NULL,source_sha TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c77_checkpoint_refusals(job TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            CREATE TRIGGER IF NOT EXISTS c77_no_refusal_update BEFORE UPDATE ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'C77_IMMUTABLE_REFUSAL'); END;
            CREATE TRIGGER IF NOT EXISTS c77_no_refusal_delete BEFORE DELETE ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'C77_IMMUTABLE_REFUSAL'); END;
            ''')
            binding = {n: sha((self.code / n).read_bytes()) for n in
                       ('CONTROLLER_C77.py', 'CONTROLLER_C76.py', 'RUNTIME_C71.py',
                        'RUNTIME_C74.py', 'CONTROLLER_SCHEMA_C70.py')}
            old = self.c.execute('SELECT * FROM c77_binding WHERE id=1').fetchone()
            if old:
                require(old['body'] == js(binding) and old['digest'] == dg(binding), '77_RESTART_CODE')
            else:
                txn(self.c, lambda: (self.c.execute('INSERT INTO c77_binding VALUES(1,?,?)', (js(binding), dg(binding))),
                                    event(self.c, 'JOINT', '77_CHECKPOINT_REFUSAL_BOUND', binding)))
            self.c.execute('INSERT INTO c77_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', binding['CONTROLLER_C77.py']))
        except BaseException:
            self.guard_active = False
            sys.setprofile(None)
            self.k.close()
            self.owner.close()
            raise

    def close(self):
        self.c.execute("UPDATE c77_boots SET state='CLOSED' WHERE pid=?", (os.getpid(),))
        super().close()

    def paid(self, ident, coord, mode='FULL', bridge=None):
        try:
            return super().paid(ident, coord, mode, bridge)
        except NoCheckpoint as error:
            require(mode in ('DELTA_SUBSET', 'ACTIVE_CHECKPOINT'), '77_TYPED_REPLAY_REFUSAL_ONLY')
            source = self.j.original()
            updates = {p: value(coord, p) for p in self.sc.delta(source['coord'], coord)}
            statuses = current(self.work)
            # Bind the refusal to a fresh observation of the actual services.
            # A concurrent change is not represented as proof that no CP exists.
            try:
                choose_checkpoint(source['checkpoints'], self.sc, statuses, updates)
            except NoCheckpoint:
                pass
            else:
                raise RuntimeError('STOP_C77_CHECKPOINT_CHANGED_DURING_REFUSAL') from error
            require(not self.c.execute('SELECT 1 FROM c70_calls WHERE id=?', (ident,)).fetchone()
                    and not self.c.execute('SELECT 1 FROM paid WHERE id=?', (ident,)).fetchone(),
                    '77_REFUSED_TRIAL_NOT_EXECUTED')
            error.refusal = {'planned_id': ident, 'mode': mode, 'coord': coord,
                             'updates': updates, 'statuses': statuses,
                             'source_binding_sha': dg(source),
                             'checkpoints': source['checkpoints']}
            raise

    def repair_step(self):
        try:
            return super().repair_step()
        except NoCheckpoint as error:
            require(hasattr(error, 'refusal'), '77_REFUSAL_REQUIRES_LIVE_EVIDENCE')
            job = get(self.c, 'job')
            row = self.c.execute('SELECT * FROM l_repairs WHERE id=?', (job,)).fetchone()
            data = json.loads(row['data'])
            require(row['stage'] in ('SUBSETS', 'REFINE'), '77_REFUSAL_REPAIR_STAGE')
            body = {'job': job, 'reason': 'NO_LEGAL_ORIGINAL_CHECKPOINT',
                    'from_stage': row['stage'], 'request_id': data['request'],
                    'old_revision': data['old_revision'], 'models_before': data['models'],
                    'models_sha': dg(data['models']), 'hypotheses_exhausted': False,
                    **error.refusal}
            self.pause('CHECKPOINT_BEFORE_REFUSAL', {'job': job, 'refusal_sha': dg(body)})

            def commit():
                require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(),
                        '77_REFUSAL_REQUIRES_RECONCILIATION')
                require(not self.c.execute('SELECT 1 FROM c77_checkpoint_refusals WHERE job=?', (job,)).fetchone(),
                        '77_REFUSAL_ONCE')
                self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")
                self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'")
                data['off_reason'] = body['reason']
                data['hypotheses_exhausted'] = False
                self.c.execute("UPDATE l_repairs SET stage='OFF_CHECKPOINT',data=? WHERE id=?", (js(data), job))
                put(self.c, 'mode', 'SAFE_FALLBACK')
                self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',
                               ('DONE' if data['resume_state'] == 'DONE' else 'FALLBACK', data['request']))
                seq = event(self.c, 'JOINT', '77_CHECKPOINT_REFUSED',
                            {'job': job, 'refusal_sha': dg(body), 'reason': body['reason']})
                self.c.execute('INSERT INTO c77_checkpoint_refusals VALUES(?,?,?,?)', (job, js(body), dg(body), seq))
            txn(self.c, commit)
            self.pause('CHECKPOINT_REFUSAL_DURABLE', {'job': job, 'refusal_sha': dg(body)})


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--code', required=True)
    p.add_argument('--work', required=True)
    p.add_argument('--fault')
    p.add_argument('--result')
    a = p.parse_args()
    c = Controller(a.code, a.work, a.fault)
    try:
        c.drain()
        if a.result:
            print('C76_RESULT=' + js(c.result(a.result)), flush=True)
    finally:
        c.close()


if __name__ == '__main__':
    main()
