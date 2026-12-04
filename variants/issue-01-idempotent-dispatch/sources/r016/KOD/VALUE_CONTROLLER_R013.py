"""A complete value is an application result. Binary diagnostics express equality with E1."""
from contextlib import closing
import json
import sqlite3
from CONTROLLER_C81 import Controller as Parent
from CONTROLLER_C6T import Controller as Repair
from CONTROLLER_C6L import generation_compatible
from KERNEL_C6D import dg,event,js,require,sha,txn
from RELATIONS_C6Z import g1_ok
from RUNTIME_C6L import get,put,record
from VALUE_R013 import KIND,audit_slot,observation,same_context,validate_spec
from VALUE_ADAPTER_R013 import Adapter
from AUTHORITY_R010 import legacy_certificates
from VALUE_OUTCOME_R013 import build,stored,postcheck_ids

def deliver_initial(path,item):
    with closing(sqlite3.connect(path)) as db,db:
        db.execute('CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)')
        db.execute('BEGIN IMMEDIATE')
        raw=js(item);stamp=dg(item)
        db.execute('INSERT OR IGNORE INTO deliveries VALUES(?,?,?)',(item['op_id'],raw,stamp))
        require(db.execute('SELECT body,digest FROM deliveries WHERE id=?',(item['op_id'],)).fetchone()==(raw,stamp),
                'R013_INITIAL_DELIVERY_CONFLICT')
    return dict(status='COMMITTED',effect=item,sha256=stamp)

class Controller(Parent):
    adapter_type=Adapter
    more_binding_files=()
    build_outcome=staticmethod(build)
    stored_outcome=staticmethod(stored)

    def __init__(self,code,work,fault=None):
        super().__init__(code,work,fault)
        try:
            self.rule=validate_spec(self.spec['schema'])
            require(self.rule['source_id']==self.spec['source_id'],'R013_SOURCE_CONTRACT')
            self.j=self.adapter_type(self.code,self.work,self.k,self.spec);self.sc=self.j.schema
            names=('VALUE_R013.py','VALUE_CONTROLLER_R013.py','VALUE_OUTCOME_R013.py','VALUE_ADAPTER_R013.py',
                   'SERVICE_R013.py','PARSER_VALUE_R013.py')
            binding={n:sha((self.code/n).read_bytes()) for n in names+self.more_binding_files}
            self.c.execute('CREATE TABLE IF NOT EXISTS r013_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL)')
            self.c.execute('INSERT OR IGNORE INTO r013_binding VALUES(1,?,?)',(js(binding),dg(binding)))
            row=self.c.execute('SELECT body,digest FROM r013_binding WHERE id=1').fetchone()
            if tuple(row)!=(js(binding),dg(binding)):
                from LOCAL_UPGRADE_R014 import upgrade_value
                upgrade_value(self.c,row,binding,self.review,self.pause)
        except BaseException:
            self.close()
            raise

    def first_use(self,row,q):
        rid=row['id'];original=self.j.original()
        source,_,value=observation(self.c,original['id'])
        require(source['label']=='ALLOW','R013_E1_EQUALS_ITSELF')
        self.c.execute("INSERT OR IGNORE INTO c70_initial VALUES(?,?,'INTENT',NULL,NULL)",(rid,js(q)))
        item=self.c.execute('SELECT * FROM c70_initial WHERE id=?',(rid,)).fetchone()
        require(item['coord']==js(q),'R013_ORIGINAL_REQUEST')
        if item['stage']=='INTENT':
            content=dict(op_id=rid,source=source['id'],source_receipt=source['receipt_sha'],request=q,client_value=value,contract=KIND)
            ack=deliver_initial(self.work/'INITIAL_VALUE.sqlite',content)
            self.pause('R013_INITIAL_REMOTE',{'id':rid})
            def persist():
                self.c.execute("UPDATE c70_initial SET stage='CONSUMED',receipt=? WHERE id=?",(js(ack),rid))
                event(self.c,'JOINT','R013_INITIAL_VALUE_DELIVERED',dict(id=rid,receipt_sha=ack['sha256'],contract=KIND))
            txn(self.c,persist)
        ticket=rid+'/REFERENCE';pid=ticket+'/PAID'
        if not self.c.execute('SELECT 1 FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone():
            self.k.guard.arm(ticket,1,'ALLOW','ORIGINAL_VALUE_CONSUMED')
        self.k.guard.current=ticket
        actual=self.paid(pid,q,'REFERENCE_E2_AFTER_Y1')
        _,rec,new_value=observation(self.c,pid)
        _,old,_=observation(self.c,source['id'])
        if not same_context(old,rec):
            def fence():
                self.c.execute("UPDATE c70_initial SET stage='CONTEXT_CHANGED',physical_id=? WHERE id=?",(pid,rid))
                self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")
                self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
                self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(rid,))
                put(self.c,'mode','SAFE_FALLBACK')
                observed=self.c.execute('SELECT state FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
                if observed and observed[0]=='AWAITING':
                    self.c.execute("UPDATE blind_monitor SET state='CONTEXT_CHANGED' WHERE ticket=?",(ticket,))
                event(self.c,'JOINT','R013_INCOMPARABLE_REFERENCE',{'id':rid,'original':source['id'],'actual':pid})
            txn(self.c,fence)
            return
        require(actual==('ALLOW' if new_value==value else 'DENY'),'R013_REFERENCE_VALUE')
        def decide():
            status=self.k.guard.observe(pid)
            if status=='PASS':
                self.c.execute("UPDATE c70_initial SET stage='MATCHED',physical_id=? WHERE id=?",(pid,rid))
                self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",
                               (js(dict(mode='ORIGINAL_Y1_MATCHED',label=actual)),rid))
            else:
                require(status=='MISMATCH','R013_REFERENCE_STATE')
                self.c.execute("UPDATE c70_initial SET stage='REPAIR_STARTED',physical_id=? WHERE id=?",(pid,rid))
                Repair.trigger_repair(self,rid,ticket,q,actual,'ALLOW',pid,'NEW')
        txn(self.c,decide)

    def retire_incomparable(self,rid,ticket,pid):
        c=self.c
        require(not c.execute("SELECT 1 FROM l_outbox WHERE state IN ('SENDING','REMOTE')").fetchone(),'R013_UNRESOLVED_DISPATCH')
        seq=event(c,'JOINT','R013_RETIRED_CONTEXT',dict(id=rid,ticket=ticket,physical_id=pid))
        for row in list(c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid")):
            require(not c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(row['id'],)).fetchone(),'R013_DISPATCH_ALREADY_STARTED')
            c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',(row['id'],row['request_id'],row['revision'],dg(json.loads(row['payload'])),pid,seq))
            c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(row['id'],))
            c.execute("UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(row['id'],))
            c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['request_id'],))
        c.execute("UPDATE blind_monitor SET state='CONTEXT_CHANGED' WHERE ticket=?",(ticket,))
        c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
        c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT' AND status='ACTIVE'")
        put(c,'mode','SAFE_FALLBACK')

    def checked_value(self,row,q,source,post,known_certificate=None):
        rid=row['id'];ticket=rid+':VALUE_PRECHECK';pid=rid+':FALLBACK'
        if post:
            hist=json.loads(row['result'] or '{}')
            effect_id=hist.get('effect_id') or rid
            # Keep the legacy first-dispatch IDs and bind later retry reads to
            # their effect ID through the same helper used by build()/stored().
            pid,ticket=postcheck_ids(rid,effect_id)
        armed=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
        if armed is None:
            reason='POST_ACK_REVALIDATION' if post else 'CHECK_FULL_VALUE_BEFORE_DELIVERY'
            if known_certificate is not None:
                reason='R016_VERIFY_KNOWN_PHYSICAL_RETURN'
            self.k.guard.arm(ticket,get(self.c,'revision'),'ALLOW',reason)
            armed_state='AWAITING'
        else:
            require(armed['revision']==get(self.c,'revision') and armed['expected']=='ALLOW',
                    'R013_MONITOR_RESUME_CONTEXT')
            armed_state=armed['state']
            require(armed_state in ('AWAITING','PASS','MISMATCH'),'R013_MONITOR_TERMINAL_STATE')
        self.k.guard.current=ticket
        self.pause('R013_CHECK_BEFORE_READ',{'id':rid})
        actual=self.paid(pid,q,'AFTER_DURABLE_EFFECT' if post else 'PAID_FALLBACK')
        self.pause('R013_CHECK_PAID',{'id':rid})
        comparable=same_context(observation(self.c,source)[1],observation(self.c,pid)[1])
        def finish():
            result=row['result'] if post else js(dict(mode='PHYSICAL_FALLBACK',label=actual,physical_id=pid))
            self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",(result,rid))
            if known_certificate is not None:
                event(self.c,'JOINT','R016_KNOWN_PHYSICAL_CHECK',dict(
                    request=rid, certificate=known_certificate['id'], revision=known_certificate['revision'],
                    source=source, observation=pid, comparable=comparable, label=actual))
            if not comparable:
                self.retire_incomparable(rid,ticket,pid)
                return
            if armed_state=='AWAITING':
                status=self.k.guard.observe(pid)
            else:
                paid=self.c.execute('SELECT * FROM paid WHERE id=? AND domain=?',(pid,'JOINT')).fetchone()
                require(armed['physical_id']==pid and paid and armed['receipt_sha']==paid['receipt_sha'] and
                        armed['actual']==paid['label'] and armed['observation_event']>armed['armed_event'],
                        'R013_MONITOR_TERMINAL_OBSERVATION_BIND')
                status=armed_state
                if status=='PASS':
                    self.k.guard.require_fresh(pid)
            require(status in ('PASS','MISMATCH'),'R013_CHECK_MONITOR')
            if post:
                record(self.c,'POST_RESULT',dict(id=rid,label=actual,expected='ALLOW',match=status=='PASS'))
            elif known_certificate is None:
                event(self.c,'JOINT','R013_CHECK_BEFORE_DELIVERY',{'id':rid,'paid_id':pid,'match':status=='PASS'})
            if status=='MISMATCH':
                Repair.trigger_repair(self,rid,ticket,q,actual,'ALLOW',pid,'DONE')
        txn(self.c,finish)

    def request_step(self,row):
        state=row['state'];q=json.loads(row['coord']);rev=get(self.c,'revision')
        if state=='NEW' and rev==1 and get(self.c,'mode')=='READY' and self.sc.valid(q) and g1_ok(q,self.sc.g1):
            return self.first_use(row,q)
        if state=='READY' and rev>1:
            match=next((cert for cert in self.c.execute(
                "SELECT * FROM certificates WHERE domain='JOINT' AND status='ACTIVE' AND revision=? AND label='ALLOW'",(rev,))
                        if self.j.contains(q,json.loads(cert['box']))),None)
            if not match:
                self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['id'],))
                return
            if self.rule.get('delivery','before')=='before':
                if not generation_compatible(get(self.c,'latest_lease'),json.loads(match['proof']),self.j.epoch):
                    return super().request_step(row)
                return self.checked_value(row,q,match['source'],False)
            # The ordinary router already sends this exact coordinate to the node.
            # Use that single physical receipt to test the current full-value rule.
            known=self.c.execute("SELECT 1 FROM paid WHERE domain='JOINT' AND coord=? LIMIT 1",(row['coord'],)).fetchone()
            if known and not legacy_certificates(self.c,rev):
                proof=json.loads(match['proof'])
                if (proof.get('full_result',{}).get('authorizes_cached_value') is True
                        and generation_compatible(get(self.c,'latest_lease'),proof,self.j.epoch)):
                    return self.checked_value(row,q,match['source'],False,known_certificate=match)
        if state=='POST':
            hist=json.loads(row['result'])
            _,selected=audit_slot(self.c,hist['effect_id'],self.rule['audit_every'])
            if not selected:
                self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",(js({**hist,'mode':'FULL_VALUE_CACHED'}),row['id']))
                self.pause('R013_CACHED_DONE',{'id':row['id']})
                return
            source=self.c.execute("SELECT source_id FROM l_outbox WHERE id=? AND state='ACKED'",(hist['effect_id'],)).fetchone()
            require(source,'R013_POST_WITHOUT_DELIVERY')
            return self.checked_value(row,q,source[0],True)
        return super().request_step(row)
