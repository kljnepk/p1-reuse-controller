"""One current lifecycle for ACTIVE and CONSENSUS, with durable active evidence."""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import REPAIR_SCOPE_R009 as scope
from CONTROLLER_C77 import Controller as Parent
from INIT_C78 import initialize
from KERNEL_C6D import require, js, dg, sha, event, txn
from RUNTIME_C6L import get, put
from RUNTIME_C71 import NoCheckpoint


class Controller(Parent):
    def __init__(self, code, work, fault=None):
        spec = json.loads((Path(work) / 'PUBLIC_CONTRACT.json').read_text())
        require(spec.get('hypothesis_mode') in ('ACTIVE', 'CONSENSUS'), '78_DECLARED_QUERY_MODE')
        initialize(self, code, work, fault)
        try:
            self.c.executescript('''
            CREATE TABLE IF NOT EXISTS c78_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c78_boots(pid INTEGER PRIMARY KEY,state TEXT NOT NULL,source_sha TEXT NOT NULL,mode TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c78_active_plans(id TEXT PRIMARY KEY,job TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS c78_active_answers(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            CREATE TABLE IF NOT EXISTS c78_budget_stops(job TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            ''')
            for table in ('c78_active_plans', 'c78_active_answers', 'c78_budget_stops'):
                for operation in ('UPDATE', 'DELETE'):
                    self.c.execute('CREATE TRIGGER IF NOT EXISTS ' + table + '_no_' + operation +
                                   ' BEFORE ' + operation + ' ON ' + table +
                                   " BEGIN SELECT RAISE(ABORT,'C78_IMMUTABLE_EVIDENCE'); END;")
            binding = {'mode': self.query_policy,
                       'source_sha256': {n: sha((self.code / n).read_bytes()) for n in
                                        ('CONTROLLER_C78.py', 'INIT_C78.py', 'CONTROLLER_C77.py')}}
            old = self.c.execute('SELECT * FROM c78_binding WHERE id=1').fetchone()
            if old:
                require(old['body'] == js(binding) and old['digest'] == dg(binding), '78_RESTART_MODE_OR_SOURCE')
            else:
                txn(self.c, lambda: (self.c.execute('INSERT INTO c78_binding VALUES(1,?,?)', (js(binding), dg(binding))),
                                    event(self.c, 'JOINT', '78_UNIFIED_LIFECYCLE_BOUND', binding)))
            self.c.execute('INSERT INTO c78_boots VALUES(?,?,?,?)',
                           (os.getpid(), 'OPEN', binding['source_sha256']['CONTROLLER_C78.py'], self.query_policy))
        except BaseException:
            self.guard_active = False
            sys.setprofile(None)
            self.k.close()
            self.owner.close()
            raise

    def close(self):
        self.c.execute("UPDATE c78_boots SET state='CLOSED' WHERE pid=?", (os.getpid(),))
        super().close()

    def options(self, data):
        seen = {js(q) for q, _ in self.obs(data['evidence'])}
        result = []
        both = scope.paired(self.c, get(self.c,'job'), self.sc, data)
        for q in scope.grid(self.sc, data, both):
            if js(q) in seen:
                continue
            yes = sum(self.sc.hypothesis(h, q) == 'ALLOW' for h in data['models'])
            no = len(data['models']) - yes
            if yes and no:
                result.append((-min(yes, no), js(q), q, yes, no))
        return result

    def checkpoint_refusal(self, job, row, data, error):
        # Same durable C77 refusal semantics, also reachable from ACTIVE.
        require(hasattr(error, 'refusal') and row['stage'] in ('REFINE', 'VALIDATE'), '78_LIVE_ACTIVE_REFUSAL')
        body = {'job': job, 'reason': 'NO_LEGAL_ORIGINAL_CHECKPOINT',
                'from_stage': row['stage'], 'request_id': data['request'],
                'old_revision': data['old_revision'], 'models_before': data['models'],
                'models_sha': dg(data['models']), 'hypotheses_exhausted': False, **error.refusal}
        self.pause('CHECKPOINT_BEFORE_REFUSAL', {'job': job, 'refusal_sha': dg(body)})
        def commit():
            require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(), '78_REFUSAL_RECONCILE_FIRST')
            require(not self.c.execute('SELECT 1 FROM c77_checkpoint_refusals WHERE job=?', (job,)).fetchone(), '78_REFUSAL_ONCE')
            self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")
            self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'")
            data.update(off_reason=body['reason'], hypotheses_exhausted=False)
            self.c.execute("UPDATE l_repairs SET stage='OFF_CHECKPOINT',data=? WHERE id=?", (js(data), job))
            put(self.c, 'mode', 'SAFE_FALLBACK')
            self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',
                           ('DONE' if data['resume_state'] == 'DONE' else 'FALLBACK', data['request']))
            seq = event(self.c, 'JOINT', '77_CHECKPOINT_REFUSED', {'job': job, 'refusal_sha': dg(body), 'reason': body['reason']})
            self.c.execute('INSERT INTO c77_checkpoint_refusals VALUES(?,?,?,?)', (job, js(body), dg(body), seq))
        txn(self.c, commit)
        self.pause('CHECKPOINT_REFUSAL_DURABLE', {'job': job, 'refusal_sha': dg(body)})

    def active_step(self, job, row, data, options):
        require(self.query_policy == 'ACTIVE' and data['models'] and options, '78_ACTIVE_NONEMPTY_DISAGREEMENT')
        if data['probes'] >= self.spec['max_adaptive_queries']:
            body = {'job': job, 'reason': 'ACTIVE_QUERY_BUDGET_EXHAUSTED',
                    'budget': self.spec['max_adaptive_queries'], 'probes': data['probes'],
                    'models': data['models'], 'models_sha': dg(data['models']), 'hypotheses_exhausted': False}
            def stop():
                require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(), '78_BUDGET_RECONCILE_FIRST')
                self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")
                self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'")
                data.update(off_reason=body['reason'], hypotheses_exhausted=False)
                self.c.execute("UPDATE l_repairs SET stage='OFF_ACTIVE_BUDGET',data=? WHERE id=?", (js(data), job))
                put(self.c, 'mode', 'SAFE_FALLBACK')
                self.c.execute('UPDATE l_inbox SET state=? WHERE id=?', ('DONE' if data['resume_state'] == 'DONE' else 'FALLBACK', data['request']))
                seq = event(self.c, 'JOINT', '78_ACTIVE_BUDGET_STOP', {'job': job, 'record_sha': dg(body)})
                self.c.execute('INSERT INTO c78_budget_stops VALUES(?,?,?,?)', (job, js(body), dg(body), seq))
            txn(self.c, stop)
            self.pause('ACTIVE_BUDGET_DURABLE', {'job': job})
            return
        score, _, q, yes, no = min(options)
        ident = job + '/ACTIVE/' + str(data['probes'])
        body = {'id': ident, 'job': job, 'probe': data['probes'], 'mode': 'ACTIVE',
                'coord': q, 'before_h': data['models'], 'before_h_sha': dg(data['models']),
                'evidence_before': data['evidence'], 'source_sha': dg(data['source']),
                'allow_votes': yes, 'deny_votes': no, 'score': score,
                'selection': 'MAXIMIN_THEN_CANONICAL_JSON_UNOBSERVED_REPRESENTATIVES'}
        existing = self.c.execute('SELECT * FROM c78_active_plans WHERE id=?', (ident,)).fetchone()
        if existing:
            require(existing['body'] == js(body) and existing['digest'] == dg(body), '78_ACTIVE_PLAN_REPLAY_BIND')
        else:
            def plan():
                seq = event(self.c, 'JOINT', '78_ACTIVE_PLANNED', {'id': ident, 'plan_sha': dg(body)})
                self.c.execute('INSERT INTO c78_active_plans VALUES(?,?,?,?,?)', (ident, job, js(body), dg(body), seq))
            txn(self.c, plan)
        self.pause('ACTIVE_PLAN_DURABLE', {'job': job, 'id': ident, 'plan_sha': dg(body)})
        try:
            answer = self.paid(ident, q, 'ACTIVE_CHECKPOINT')
        except NoCheckpoint as error:
            self.checkpoint_refusal(job, row, data, error)
            return
        self.pause('ACTIVE_OBSERVATION_DURABLE', {'job': job, 'id': ident})
        after = [h for h in data['models'] if self.sc.hypothesis(h, q) == answer]
        require(0 < len(after) < len(data['models']), '78_ACTIVE_STRICT_PHYSICAL_FILTER')
        paid = self.c.execute('SELECT receipt_sha FROM paid WHERE id=?', (ident,)).fetchone()
        result = {'id': ident, 'job': job, 'plan_sha': dg(body), 'label': answer,
                  'receipt_sha': paid['receipt_sha'], 'before_h_sha': dg(data['models']),
                  'after_h': after, 'after_h_sha': dg(after)}
        def commit():
            require(not self.c.execute('SELECT 1 FROM c78_active_answers WHERE id=?', (ident,)).fetchone(), '78_ACTIVE_ANSWER_ONCE')
            data['probes'] += 1
            data['evidence'].append(ident)
            data['models'] = after
            data['model_counts'].append(len(after))
            self.c.execute("UPDATE l_repairs SET stage='REFINE',data=? WHERE id=?", (js(data), job))
            seq = event(self.c, 'JOINT', '78_ACTIVE_FILTERED', {'id': ident, 'answer_sha': dg(result)})
            self.c.execute('INSERT INTO c78_active_answers VALUES(?,?,?,?)', (ident, js(result), dg(result), seq))
        txn(self.c, commit)
        self.pause('ACTIVE_FILTER_DURABLE', {'job': job, 'id': ident, 'after_h_sha': dg(after)})

    def repair_step(self):
        if self.query_policy == 'ACTIVE':
            job = get(self.c, 'job')
            row = self.c.execute('SELECT * FROM l_repairs WHERE id=?', (job,)).fetchone()
            if row['stage'] in ('REFINE', 'VALIDATE'):
                data = json.loads(row['data'])
                options = self.options(data)
                if options:
                    self.active_step(job, row, data, options)
                    return
                if row['stage'] == 'REFINE':
                    require(data['models'], '78_NO_VACUOUS_ACTIVE_COMPLETION')
                    def finish():
                        self.c.execute("UPDATE l_repairs SET stage='VALIDATE' WHERE id=?", (job,))
                        event(self.c, 'JOINT', '78_ACTIVE_RESOLVED', {'job': job, 'h_sha': dg(data['models']), 'probes': data['probes']})
                    txn(self.c, finish)
                    return
        super().repair_step()


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--code', required=True)
    p.add_argument('--work', required=True)
    p.add_argument('--fault')
    p.add_argument('--result')
    args = p.parse_args()
    controller = Controller(args.code, args.work, args.fault)
    try:
        controller.drain()
        if args.result:
            print('C76_RESULT=' + js(controller.result(args.result)), flush=True)
    finally:
        controller.close()
