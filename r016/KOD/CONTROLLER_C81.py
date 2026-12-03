"""C78 learning and monitoring policy, with three durable recovery repairs.

Old source files and historical outputs remain immutable. C81 starts in a new
work directory. Stable subset IDs also reconcile a valid legacy partial save.
"""
import argparse
import itertools
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from CONTROLLER_C78 import Controller as Parent
from KERNEL_C6D import require, js, dg, sha, event, txn
from RELATIONS_C6Z import value
from RUNTIME_C6L import get, put, record
from RUNTIME_C71 import NoCheckpoint, StaleReplayPlan
from RUNTIME_C81 import Adapter, DefiniteNoEffect, SERVICE_PIN
from OUTCOMES_C81 import build, stored
from RESULT_REVIEW_R007 import ResultReview


class Controller(Parent):
    build_outcome = staticmethod(build)
    stored_outcome = staticmethod(stored)

    def __new__(cls, code, work, fault=None):
        if cls is Controller:
            cfg=json.loads((Path(work)/'PUBLIC_CONTRACT.json').read_text())
            if cfg.get('profile')=='LOCAL_CLASSES_R014':
                from LOCAL_ROUTER_R014 import Router
                return Router(code,work,fault)
            require(not (Path(work)/'LOCAL_ROUTER.sqlite').exists(),'R014_KEEP_ROUTED_HISTORY')
            if 'r014_class' in cfg:
                from LOCAL_ENGINE_R014 import Controller as LocalController
                return object.__new__(LocalController)
            if 'result_contract' in cfg.get('schema',{}):
                from VALUE_R013 import validate_spec
                validate_spec(cfg['schema'])
                from VALUE_CONTROLLER_R013 import Controller as ValueController
                return object.__new__(ValueController)
        return object.__new__(cls)

    def __init__(self, code, work, fault=None):
        super().__init__(code, work, fault)
        try:
            self.c.executescript('''
            CREATE TABLE IF NOT EXISTS r005_retired_replays(
                id TEXT NOT NULL, attempt INTEGER NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL,
                event_seq INTEGER NOT NULL UNIQUE, PRIMARY KEY(id,attempt));
            CREATE TRIGGER IF NOT EXISTS r005_no_replay_update BEFORE UPDATE ON r005_retired_replays
                BEGIN SELECT RAISE(ABORT,'R005_IMMUTABLE_REPLAY_ATTEMPT'); END;
            CREATE TRIGGER IF NOT EXISTS r005_no_replay_delete BEFORE DELETE ON r005_retired_replays
                BEGIN SELECT RAISE(ABORT,'R005_IMMUTABLE_REPLAY_ATTEMPT'); END;
            CREATE TABLE IF NOT EXISTS c81_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c81_boots(pid INTEGER PRIMARY KEY,state TEXT NOT NULL,source_sha TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS c81_monitors(ticket TEXT PRIMARY KEY,request_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            CREATE UNIQUE INDEX IF NOT EXISTS c81_one_open_monitor ON c81_monitors(request_id) WHERE state='OPEN';
            CREATE TABLE IF NOT EXISTS c81_refusals(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
            CREATE TRIGGER IF NOT EXISTS c81_refusal_no_update BEFORE UPDATE ON c81_refusals BEGIN SELECT RAISE(ABORT,'C81_IMMUTABLE_REFUSAL'); END;
            CREATE TRIGGER IF NOT EXISTS c81_refusal_no_delete BEFORE DELETE ON c81_refusals BEGIN SELECT RAISE(ABORT,'C81_IMMUTABLE_REFUSAL'); END;
            CREATE TRIGGER IF NOT EXISTS c81_monitor_plan_no_update BEFORE UPDATE OF ticket,request_id,body,digest,event_seq ON c81_monitors BEGIN SELECT RAISE(ABORT,'C81_IMMUTABLE_MONITOR_PLAN'); END;
            CREATE TRIGGER IF NOT EXISTS c81_monitor_no_delete BEFORE DELETE ON c81_monitors BEGIN SELECT RAISE(ABORT,'C81_IMMUTABLE_MONITOR_PLAN'); END;
            ''')
            binding = {name: sha((self.code / name).read_bytes()) for name in
                       ('CONTROLLER_C81.py', 'RUNTIME_C81.py', 'OUTCOMES_C81.py',
                        'CONTROLLER_C78.py', 'INIT_C78.py', 'SERVICE_C71.py')}
            binding['RESULT_REVIEW_R007.py'] = sha((self.code / 'RESULT_REVIEW_R007.py').read_bytes())
            from VALUE_UPGRADE_R013 import upgrade
            self.review = ResultReview(self.c, self.stored_outcome)
            upgrade(self.c,binding,self.review,self.pause,self.code)
            self.review.open(binding, self.pause)
            self.c.execute('INSERT INTO c81_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', binding['CONTROLLER_C81.py']))
            self.j = Adapter(self.code, self.work, self.k, self.spec)
            self.sc = self.j.schema
        except BaseException:
            self.guard_active = False
            sys.setprofile(None)
            self.k.close()
            self.owner.close()
            raise

    def close(self):
        self.c.execute("UPDATE c81_boots SET state='CLOSED' WHERE pid=?", (os.getpid(),))
        super().close()

    def paid(self, ident, coord, mode='FULL', bridge=None):
        if mode not in ('DELTA_SUBSET','ACTIVE_CHECKPOINT'):
            return super().paid(ident,coord,mode,bridge)
        # Only a bound /origin refusal proves that this plan produced no observation.
        # Timeouts and unrelated failures leave the original id and plan available for replay.
        for _ in range(3):
            try:
                return super().paid(ident,coord,mode,bridge)
            except StaleReplayPlan as refusal:
                require(refusal.ident==ident and self.j.source_sha==getattr(self.j,'service_pin',SERVICE_PIN),'R005_REFUSAL_ENDPOINT')
                self.retire_refused_replay(ident,coord,mode,refusal)
        raise RuntimeError('R005_REPLAY_CONTEXT_KEEPS_CHANGING_RETRY_REQUEST')

    def retire_refused_replay(self, ident, coord, mode, refusal):
        def archive():
            require(not self.c.execute('SELECT 1 FROM paid WHERE id=?',(ident,)).fetchone(),
                    'R005_OBSERVATION_ALREADY_RECORDED')
            call=self.c.execute('SELECT body,digest FROM c70_calls WHERE id=?',(ident,)).fetchone()
            replay=self.c.execute('SELECT body,digest FROM c70_replays WHERE id=?',(ident,)).fetchone()
            require(call and replay,'R005_MISSING_REPLAY_RECORD')
            body,plan=json.loads(call['body']),json.loads(replay['body'])
            require(call['digest']==dg(body)==refusal.call_sha and replay['digest']==dg(plan) and
                    body['coord']==plan['coord']==coord and body['id']==plan['id']==ident and
                    body['mode']==mode and body['checkpoint']==plan['checkpoint'],'R005_REFUSED_PLAN_BIND')
            attempt=self.c.execute('SELECT count(*) FROM r005_retired_replays WHERE id=?',(ident,)).fetchone()[0]
            item={'id':ident,'attempt':attempt,'call':body,'replay':plan,'refusal':refusal.reply,
                  'source_sha':self.j.source_sha,'no_target_observation':True}
            seq=event(self.c,'JOINT','R005_REPLAY_PLAN_RETIRED',
                      {'id':ident,'attempt':attempt,'reason':refusal.reply,'digest':dg(item)})
            self.c.execute('INSERT INTO r005_retired_replays VALUES(?,?,?,?,?)',(ident,attempt,js(item),dg(item),seq))
            self.c.execute('DELETE FROM c70_calls WHERE id=?',(ident,))
            self.c.execute('DELETE FROM c70_replays WHERE id=?',(ident,))
        txn(self.c,archive)
        self.pause('R005_REPLAY_RETIRED',{'id':ident})

    def repair_step(self):
        job = get(self.c, 'job')
        row = self.c.execute('SELECT * FROM l_repairs WHERE id=?', (job,)).fetchone()
        if row['stage'] != 'SUBSETS':
            return super().repair_step()
        data = json.loads(row['data'])
        if not data['remaining']:
            return super().repair_step()
        mask = data['remaining'][0]
        fields = data['delta_fields']
        masks = [list(v) for n in range(1, len(fields) + 1) for v in itertools.combinations(fields, n)]
        require(mask in masks and data['total_nonempty'] == len(masks), '81_SUBSET_PLAN_SCOPE')
        # Position in the immutable enumeration, never a count of partial saves.
        ident = job + '/SUBSET/' + str(masks.index(mask))
        coord = self.sc.patch(data['source']['coord'], {p: value(data['e2'], p) for p in mask})
        try:
            self.paid(ident, coord, 'DELTA_SUBSET')
        except NoCheckpoint as error:
            require(hasattr(error, 'refusal'), '81_SUBSET_REFUSAL_EVIDENCE')
            body = {'job': job, 'reason': 'NO_LEGAL_ORIGINAL_CHECKPOINT',
                    'from_stage': 'SUBSETS', 'request_id': data['request'],
                    'old_revision': data['old_revision'], 'models_before': data['models'],
                    'models_sha': dg(data['models']), 'hypotheses_exhausted': False, **error.refusal}
            self.pause('CHECKPOINT_BEFORE_REFUSAL', {'job': job, 'refusal_sha': dg(body)})
            def refuse():
                require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(), '81_CHECKPOINT_RECONCILE_FIRST')
                self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")
                self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'")
                data.update(off_reason=body['reason'], hypotheses_exhausted=False)
                self.c.execute("UPDATE l_repairs SET stage='OFF_CHECKPOINT',data=? WHERE id=?", (js(data), job))
                put(self.c, 'mode', 'SAFE_FALLBACK')
                self.c.execute('UPDATE l_inbox SET state=? WHERE id=?', ('DONE' if data['resume_state']=='DONE' else 'FALLBACK', data['request']))
                seq = event(self.c, 'JOINT', '77_CHECKPOINT_REFUSED', {'job': job, 'refusal_sha': dg(body), 'reason': body['reason']})
                self.c.execute('INSERT INTO c77_checkpoint_refusals VALUES(?,?,?,?)', (job, js(body), dg(body), seq))
            txn(self.c, refuse)
            self.pause('CHECKPOINT_REFUSAL_DURABLE', {'job': job, 'refusal_sha': dg(body)})
            return
        replay_row = self.c.execute('SELECT * FROM c70_replays WHERE id=?', (ident,)).fetchone()
        require(replay_row and replay_row['digest'] == dg(json.loads(replay_row['body'])), '81_SUBSET_REPLAY_BIND')
        expected = (job, js(mask), ident, js(coord), js(json.loads(replay_row['body'])))
        self.pause('C81_SUBSET_BEFORE_ATOMIC', {'job': job, 'id': ident})

        def commit():
            saved = self.c.execute('SELECT * FROM l_subsets WHERE job=? AND mask=?', (job, js(mask))).fetchone()
            if saved:
                require(tuple(saved) == expected, '81_LEGACY_SUBSET_CONFLICT')
            else:
                self.c.execute('INSERT INTO l_subsets VALUES(?,?,?,?,?)', expected)
            self.pause('C81_SUBSET_INSERT_UNCOMMITTED', {'job': job, 'id': ident})
            require(data['evidence'].count(ident) <= 1, '81_SUBSET_DUPLICATE_EVIDENCE')
            if ident not in data['evidence']:
                data['evidence'].append(ident)
            data['remaining'].pop(0)
            self.c.execute("UPDATE l_repairs SET data=? WHERE id=? AND stage='SUBSETS'", (js(data), job))
            record(self.c, '70_REPAIR_STEP', {'job': job, 'from': 'SUBSETS', 'to': 'SUBSETS', 'evidence': len(data['evidence'])})
        txn(self.c, commit)
        self.pause('SUBSET_DURABLE', {'id': ident})

    def _fresh_monitor(self, row):
        rid = row['id']
        plan = self.c.execute("SELECT * FROM c81_monitors WHERE request_id=? AND state='OPEN'", (rid,)).fetchone()
        if plan is None:
            revision = get(self.c, 'revision')
            coord = get(self.c, 'canary')
            models = json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?", (revision,)).fetchone()[0])
            expected = self.sc.consensus(models, coord)
            require(expected in ('ALLOW', 'DENY'), '81_MONITOR_CONSENSUS')
            attempt = row['attempt'] + 1
            ticket = rid + ':MON:' + str(attempt)
            body = {'ticket': ticket, 'request_id': rid, 'attempt': attempt, 'revision': revision,
                    'coord': coord, 'expected': expected, 'paid_id': ticket + ':PAID', 'epoch': self.j.epoch}
            self.pause('C81_MONITOR_BEFORE_ARM', {'ticket': ticket})
            def arm():
                self.c.execute('UPDATE l_inbox SET attempt=? WHERE id=?', (attempt, rid))
                self.k.guard.arm(ticket, revision, expected, 'CONTROLLER_CHOSEN_MONITOR')
                seq = event(self.c, 'JOINT', '81_MONITOR_PLANNED', {'ticket': ticket, 'plan_sha': dg(body)})
                self.c.execute('INSERT INTO c81_monitors VALUES(?,?,?,?,?,?)', (ticket, rid, js(body), dg(body), 'OPEN', seq))
                self.pause('C81_MONITOR_ARM_UNCOMMITTED', {'ticket': ticket})
            txn(self.c, arm)
        else:
            body = json.loads(plan['body'])
            require(plan['digest'] == dg(body) and body['request_id'] == rid and
                    body['revision'] == get(self.c, 'revision') and body['epoch'] == self.j.epoch,
                    '81_MONITOR_RESUME_CONTEXT')
            ticket = body['ticket']
        monitor = self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?', (ticket,)).fetchone()
        require(monitor and monitor['state'] == 'AWAITING' and monitor['revision'] == body['revision'] and
                monitor['expected'] == body['expected'], '81_MONITOR_RESUME_BIND')
        self.k.guard.current = ticket
        self.pause('C81_MONITOR_ARMED', {'ticket': ticket})
        actual = self.paid(body['paid_id'], body['coord'], 'GUARD_CANARY')
        self.pause('C81_MONITOR_PAID', {'ticket': ticket, 'paid_id': body['paid_id']})

        def finish():
            status = self.k.guard.observe(body['paid_id'])
            self.pause('C81_MONITOR_OBSERVED_UNCOMMITTED', {'ticket': ticket, 'status': status})
            self.c.execute("UPDATE c81_monitors SET state='COMPLETE' WHERE ticket=?", (ticket,))
            if status == 'MISMATCH':
                # trigger_repair owns a transaction; invoke its underlying
                # implementation here so the complete monitor and repair are atomic.
                from CONTROLLER_C6T import Controller as Repair
                Repair.trigger_repair(self, rid, ticket, body['coord'], actual, body['expected'], body['paid_id'], 'NEW')
                return False
            require(status == 'PASS', '81_MONITOR_STATE')
            put(self.c, 'latest_lease', self.j.lease_from_paid(self.k, body['paid_id']))
            self.c.execute("UPDATE l_inbox SET state='READY' WHERE id=?", (rid,))
            return True
        result = txn(self.c, finish)
        if not result:
            self.pause('QUARANTINE_DURABLE', {'job': get(self.c, 'job'), 'cancelled': self.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]})
        self.pause('C81_MONITOR_FINISHED', {'ticket': ticket})
        return result

    def send_outbox(self, row):
        try:
            return super().send_outbox(row)
        except DefiniteNoEffect as error:
            evidence = error.evidence
            self.pause('C81_REFUSAL_BEFORE_DURABLE', {'id': row['id']})
            def commit():
                current = self.c.execute('SELECT * FROM l_outbox WHERE id=?', (row['id'],)).fetchone()
                require(current and current['state'] == 'SENDING' and evidence['id'] == row['id'] and
                        evidence['payload_sha'] == dg(json.loads(current['payload'])) and
                        not self.c.execute('SELECT 1 FROM receiver WHERE id=?', (row['id'],)).fetchone(), '81_REFUSAL_BIND_NO_ACK')
                require(self.c.execute('SELECT 1 FROM u_dispatch WHERE id=?', (row['id'],)).fetchone(), '81_REFUSAL_AFTER_DISPATCH')
                seq = event(self.c, 'JOINT', '81_DEFINITE_EFFECT_REFUSAL', evidence)
                self.c.execute('INSERT INTO c81_refusals VALUES(?,?,?,?)', (row['id'], js(evidence), dg(evidence), seq))
                self.c.execute("UPDATE l_outbox SET state='DENIED',response=? WHERE id=?", (js(evidence), row['id']))
                self.c.execute("UPDATE issues SET status='DENIED' WHERE id=?", (row['id'],))
                self.pause('C81_REFUSAL_UNCOMMITTED', {'id': row['id']})
                self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?", (current['request_id'],))
            txn(self.c, commit)
            self.pause('C81_REFUSAL_DURABLE', {'id': row['id']})

    def drain(self, max_steps=2000):
        self.review.ready()
        return super().drain(max_steps)

    def finalize_results(self):
        while True:
            pending = self.review.ready()
            if not pending:
                return
            for ident in pending:
                info = txn(self.c, lambda: self._commit_result(ident))
                if info is not None:
                    self.pause('RESULT_DURABLE', info)

    def _commit_result(self, ident):
        row = self.c.execute('SELECT * FROM l_inbox WHERE id=?', (ident,)).fetchone()
        if row is None or row['state'] != 'DONE':
            return None
        if self.c.execute('SELECT 1 FROM c76_results WHERE request_id=?', (ident,)).fetchone():
            return None
        body = self.build_outcome(self.c, row)
        info = {'request_id': ident, 'result_status': body['status']}
        self.pause('RESULT_BEFORE_DURABLE', info)
        digest = dg(body)
        seq = event(self.c, 'JOINT', '76_RESULT_COMMITTED',
                    {'request_id': ident, 'result_sha': digest, 'status': body['status']})
        self.pause('R007_EVENT_BEFORE_RESULT', info)
        self.c.execute('INSERT INTO c76_results VALUES(?,?,?,?)', (ident, js(body), digest, seq))
        self.review.clear('request', ident)
        self.review.clear('commit', str(seq))
        self.pause('R007_RESULT_BEFORE_COMMIT', info)
        return info

    def result(self, ident):
        def read():
            row = self.c.execute('SELECT * FROM l_inbox WHERE id=?', (ident,)).fetchone()
            require(row is not None, '81_UNKNOWN_REQUEST')
            return self.stored_outcome(self.c, row)
        if self.c.in_transaction:
            return read()
        self.c.execute('BEGIN')
        try:
            answer = read()
            self.c.commit()
            return answer
        except BaseException:
            self.c.rollback()
            raise


if __name__ == '__main__':
    sys.modules.setdefault('CONTROLLER_C81',sys.modules[__name__])
    parser = argparse.ArgumentParser()
    parser.add_argument('--code', required=True)
    parser.add_argument('--work', required=True)
    parser.add_argument('--fault')
    group=parser.add_mutually_exclusive_group()
    group.add_argument('--result')
    group.add_argument('--read-result',help='Read an already published result without draining the queue')
    group.add_argument('--submit',metavar='ID',help='Submit and complete one request in a local class')
    parser.add_argument('--coord',help='JSON input for --submit')
    args = parser.parse_args()
    if (args.submit is None)!=(args.coord is None):
        parser.error('--submit and --coord are required together')
    controller = Controller(args.code, args.work, args.fault)
    try:
        if args.submit is not None:
            require(hasattr(controller,'submit'),'R014_SUBMIT_REQUIRES_LOCAL_CLASSES')
            answer=controller.submit(args.submit,json.loads(args.coord))
            print('C76_RESULT='+js(answer),flush=True)
        elif args.read_result is None:
            controller.drain()
        requested=args.read_result if args.read_result is not None else args.result
        if requested is not None:
            print('C76_RESULT=' + js(controller.result(requested)), flush=True)
    finally:
        controller.close()
