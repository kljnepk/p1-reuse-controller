"""Offline selftest of bounded grammar and mandatory evidence freshness gate.
The physical JOIN/SQL/GRAPH test is separate and uses real processes.
"""
from __future__ import annotations
import json,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import event,js,dg
from GUARD_C6J import BlindKernel,Guard
from GRAMMAR_C6G import old_models,fit,synth,agreement,predict,choose
from AUDIT_C6G import expected

G={'balance':68,'credit':28,'amount':28,'vip':True}
S={'stock':14,'reserved':1,'locked':0,'requested':5}
def pair(g,s):return {'graph':g,'sql':s}
def run():
    cases=[]
    def chk(name,truth):
        if not truth:raise AssertionError('C6J_SELFTEST_'+name)
        cases.append(name)
    def denied(name,fn):
        try:fn()
        except AssertionError:cases.append(name)
        else:raise AssertionError('C6J_SELFTEST_NO_REFUSAL_'+name)
    positive=pair(G,S);negative=pair(G,{**S,'requested':6})
    postneg=pair({**G,'credit':27},{**S,'locked':1})
    canary=pair(G,{**S,'locked':1})
    graph_only=pair({**G,'credit':27},S)
    chk('FOUR_FIELD_BOUNDED',len(G)==4 and len(S)==4)
    chk('OLD_POSITIVE_ALLOW',expected(positive,0)=='ALLOW')
    chk('OLD_NEGATIVE_DENY',expected(negative,0)=='DENY')
    chk('CANARY_ALLOW_BEFORE',expected(canary,0)=='ALLOW')
    chk('CANARY_DENY_AFTER',expected(canary,1)=='DENY')
    chk('GRAPH_SQL_BOTH_ALLOW',G['balance']>=65 and S['stock']-S['reserved']-S['locked']>=S['requested'])
    chk('NONEXACT_SEMANTICS',canary!=positive)
    old=fit(old_models(),[(negative,'DENY'),(positive,'ALLOW')]);chk('OLD_H_TWO',len(old)==2)
    chk('ALL_OLD_MATCH_CANARY',all(predict(h,canary)=='ALLOW' for h in old))
    chk('OLD_H_REFUTED_BY_CANARY',fit(old,[(canary,'DENY')])==[])
    obs=[(positive,'ALLOW'),(postneg,'DENY')]
    new,d=synth(obs);chk('CONSTRUCTIVE_FOUR',len(new)==4)
    chk('CONSTRUCTED_NOT_KNOWN_POLICY',d['status']=='COUNTEREXAMPLE_COMPOSITION')
    two=fit(new,[(graph_only,expected(graph_only,1))]);chk('FOUR_TO_TWO',len(two)==2)
    winner=fit(two,[(canary,'DENY')]);chk('TWO_TO_ONE',len(winner)==1)
    chk('CROSS_DOMAIN_OPERATOR',winner[0]['feature']=='g.credit-s.locked')
    chk('THRESHOLD_EXACT',winner[0]['threshold']==28)
    chk('PRED_CANARY_POST',agreement(winner,canary)=='DENY')
    chk('PRED_POSITIVE_POST',agreement(winner,positive)=='ALLOW')
    chk('PRED_E2_POST',agreement(winner,postneg)=='DENY')
    chk('NO_EMPTY_UNANIMITY',agreement([],positive) is None)
    # Exact same original monitor controller is used; physical paid stubs
    # are isolated and never mistaken for native service attestations.
    with tempfile.TemporaryDirectory(prefix='C6J_GUARD_SELFTEST_') as td:
        k=BlindKernel(Path(td)/'db.sqlite')
        try:
            k.epoch('JOINT','test_epoch','test_source_sha')
            k.c.execute('INSERT INTO family VALUES(?,?,?,?,?,?)',('JOINT',1,None,js(old),js([]),'ACTIVE'))
            k.guard=Guard(k);gr=k.guard
            chk('EMPTY_MONITOR_TABLE',k.c.execute('SELECT count(*) FROM blind_monitor').fetchone()[0]==0)
            denied('CANNOT_ISSUE_NO_TICKET',lambda:gr.require_fresh('REQ'))
            gr.arm('BATCH1',1,'ALLOW','PRE_CHANGE')
            denied('CANNOT_REARM_UNRESOLVED',lambda:gr.arm('BATCH1B',1,'ALLOW','PREMATURE_REARM'))
            denied('CANNOT_ISSUE_BEFORE_OBSERVATION',lambda:gr.require_fresh('REQ'))
            denied('CANNOT_REPORT_UNPAID_OBSERVATION',lambda:gr.observe('NONE'))
            def fake_physical(id,label):
                q=canary
                receipt={'id':id,'coord':q,'label':label,'epoch':'test_epoch'}
                k.c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?,?,?)',(id,'JOINT','test_epoch',js(q),label,'FAKE_SELFTEST',dg(receipt),js(receipt)))
                return event(k.c,'JOINT','PAID',{'id':id,'coord':q,'label':label,'mode':'FAKE_SELFTEST','receipt_sha':dg(receipt)})
            first=fake_physical('CANARY:1','ALLOW')
            chk('FIRST_CANARY_VALID',gr.observe('CANARY:1')=='PASS')
            gr.require_fresh('REQ1');cases.append('FRESH_GUARD_RELEASE_ALLOWED')
            # The previous batch was finished and a new batch must be opened.
            gr.arm('BATCH2',1,'ALLOW','NEW_BATCH')
            denied('OLD_CANARY_NOT_FRESH_FOR_NEW_BATCH',lambda:gr.observe('CANARY:1'))
            denied('NEW_BATCH_FAILS_CLOSED',lambda:gr.require_fresh('REQ2'))
            fake_physical('CANARY:2','DENY')
            chk('CONTRADICTION_DETECTED',gr.observe('CANARY:2')=='MISMATCH')
            denied('CONTRADICTION_REFUSES_ISSUE',lambda:gr.require_fresh('REQ2'))
            k.c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?,?,?,?)',('C1','JOINT',1,'test_epoch','ALLOW',js({}),js({}),'CANARY:1','ACTIVE'))
            k.c.execute('INSERT INTO issues VALUES(?,?,?,?,?,?,?,?)',('P1','JOINT',1,'test_epoch',js({}),'ALLOW','C1','PENDING'))
            chk('ONLY_ONE_CERT_PRE_QUARANTINE',k.c.execute("SELECT count(*) FROM certificates WHERE status='ACTIVE'").fetchone()[0]==1)
            n,m=gr.quarantine('SIGNED_CONTRADICTION')
            chk('SCOPED_ONE_CERT_REVOKED',n==1)
            chk('SCOPED_ONE_PENDING_CANCELLED',m==1)
            chk('QUARANTINE_STATE_PERSISTED',k.c.execute("SELECT state FROM blind_monitor WHERE ticket='BATCH2'").fetchone()[0]=='QUARANTINED')
            denied('QUARANTINE_DENIES_RELEASE',lambda:gr.require_fresh('P1'))
            chk('NO_RECEIVER_EFFECT',k.c.execute('SELECT count(*) FROM receiver').fetchone()[0]==0)
            chk('EPOCH_STILL_RECORDED',k.c.execute('SELECT epoch FROM epochs WHERE domain=?',('JOINT',)).fetchone()[0]=='test_epoch')
            chk('NO_ADMIN_PHASE_IN_GUARD_TABLE',all('phase' not in x[1] for x in k.c.execute('PRAGMA table_info(blind_monitor)')))
        finally:k.close()
    chk('TOTAL_MEANINGFUL_CASES',len(cases)>=34)
    report={'status':'PASS_SELFTEST_C6J','count':len(cases),'cases':cases,'physical_origin_calls':0}
    print(json.dumps(report,sort_keys=True),flush=True);return report
if __name__=='__main__':run()
