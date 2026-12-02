"""P1 C6I R001 — late invalidation of a delivered Ychild after JOIN policy drift.
Fresh physical graph, SQL and JOIN sources. Scope: one controlled policy transition
and one trusted policy-aware certifier. Not a claim of unknown-context robustness.
"""
from __future__ import annotations
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event
from JOINT_C6E import JointKernel,bounded_pair
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from JOINT_ADAPTER_C6G import StructuralJoin
from GRAMMAR_C6G import old_models,fit,synth
from RUN_C6G import quarantine,novel
from NET_GUARD_C6G import enable as enable_connection_guard

ID='P1_R070C6K_C6I_LATE_YCHILD_VERSION_REPAIR_R001_20261104'

def route_child(k,j,uid,coord,revision,cert,source):
    r=k.c.execute("SELECT * FROM paid WHERE domain='JOINT' AND id=?",(source,)).fetchone()
    cr=k.c.execute('SELECT * FROM certificates WHERE id=? AND domain=?',(cert,'JOINT')).fetchone()
    require(r and cr and cr['source']==source and cr['status']=='ACTIVE' and cr['revision']==revision,'YCHILD_SOURCE_AND_CERT')
    require(r['label']==cr['label'] and r['coord']!=js(coord),'YCHILD_NOT_NONEXACT')
    before=(len(j.graph.records),len(j.sql.records),len(j.records))
    k.cross_issue(j,uid,coord,revision,cert)
    require(k.cross_deliver(j,uid)=='CREATED' and k.cross_deliver(j,uid)=='RECONCILED','YCHILD_NOT_ACKED')
    require((len(j.graph.records),len(j.sql.records),len(j.records))==before,'YCHILD_SHOULD_NOT_PAY_AT_ISSUE')
    receipt=k.c.execute('SELECT receipt_sha,label FROM receiver WHERE id=?',(uid,)).fetchone()
    require(receipt and receipt['label']==r['label'],'YCHILD_WRONG_LABEL')
    k.c.execute('INSERT INTO i_routes VALUES(?,?,?,?,?,?,?,?)',(
        uid,source,revision,cert,js(coord),r['label'],r['receipt_sha'],receipt['receipt_sha']))
    event(k.c,'JOINT','C6I_YCHILD_REUSE',{'id':uid,'source':source,'revision':revision,'cert':cert,
      'coord_sha':dg(coord),'source_sha':r['receipt_sha'],'receiver_sha':receipt['receipt_sha'],'origin_paid_at_issue':False})
    return {'id':uid,'label':r['label'],'source':source,'coord':coord}

def run(work,code):
    work=Path(work);code=Path(code)
    require(not work.exists(),'WORK_ALREADY_EXISTS');work.mkdir(parents=True)
    enable_connection_guard(work)
    k=JointKernel(work/'UNIFIED_C6I.sqlite');actors=[];j=None
    try:
        g=Graph(code,work/'LIVE_GRAPH');actors.append(g)
        s=SQL(code,work/'LIVE_SQL');actors.append(s)
        pg=exercise(k,g,work);ps=exercise(k,s,work)
        require(pg['ack']==ps['ack']==2,'PARENT_CERTIFIED_WORKFLOWS_NOT_COMPLETED')
        j=StructuralJoin(code,work/'LIVE_JOIN',g,s,k)
        k.epoch('JOINT',j.epoch,j.source_sha)
        k.c.executescript('''CREATE TABLE i_incident(id TEXT PRIMARY KEY,old_issue TEXT NOT NULL,old_receiver_sha TEXT NOT NULL,
          old_label TEXT NOT NULL,post_paid_id TEXT NOT NULL,new_label TEXT NOT NULL,phase_before INT NOT NULL,
          phase_after INT NOT NULL,admin_receipt_sha TEXT NOT NULL,detected_before_quarantine INT NOT NULL,
          quarantine_revoked INT NOT NULL,quarantine_cancelled INT NOT NULL);
         CREATE TABLE i_routes(id TEXT PRIMARY KEY,source_id TEXT,revision INTEGER,cert TEXT,
          coord TEXT,label TEXT,source_receipt_sha TEXT,receiver_sha TEXT);
         CREATE TABLE i_checks(id TEXT PRIMARY KEY,kind TEXT,record TEXT);''')
        # Old certified JOIN class: E1 physical ALLOW, diff22 physical DENY.
        negative=bounded_pair(j.g0,{**j.s0,'requested':6})
        yn=k.paid(j,'C6I:OLDNEG',negative,'FULL')
        y1=k.paid(j,'C6I:E1',j.e1,'FULL')
        require((yn,y1)==('DENY','ALLOW'),'PRE_CHANGE_E1_CONTRAST')
        two=fit(old_models(),[(negative,yn),(j.e1,y1)])
        require(len(two)==2,'OLD_TWO_H')
        k.publish(j,1,two,['C6I:OLDNEG','C6I:E1'])
        old_cert=k.certify(j,1,j.allow0,'ALLOW','C6I:E1')
        # Different semantics than the paid source, but same phase-0 certified class.
        old_target=bounded_pair({**j.g0,'credit':28},{**j.s0,'locked':1})
        require(j.contains(old_target,j.allow0) and old_target!=j.e1,'OLD_TARGET_SCOPE')
        early=route_child(k,j,'C6I:OLD:ACKED',old_target,1,old_cert,'C6I:E1')
        old_receiver_sha=k.c.execute('SELECT receipt_sha FROM receiver WHERE id=?',(early['id'],)).fetchone()[0]
        old_pending=novel(j,k,j.allow0)
        require(old_pending!=old_target,'OLD_PENDING_DISTINCT')
        k.cross_issue(j,'C6I:OLD:PENDING',old_pending,1,old_cert)
        # Single controlled physical change, unannounced to the H learner. We do
        # not claim it is opaque to the administrator or trusted certifier.
        control=j.flip()
        event(k.c,'JOINT','C6I_ADMIN_POLICY_SHIFT',{'control_sha':dg(control),'phase':1,
          'old_ack_id':early['id'],'unannounced_to_h_learner':True})
        # Proactive proof-version fence must reject pending delivery even before
        # a physical late postcheck. No reply is created by this attempt.
        before=k.c.execute('SELECT count(*) FROM receiver').fetchone()[0]
        try:k.cross_deliver(j,'C6I:OLD:PENDING')
        except AssertionError as exc:
            require('KERNEL_C6D_' in str(exc) or str(exc).startswith('KERNEL_C6D_'),'STALE_WRONG_EXCEPTION')
        else:raise AssertionError('STOP_C6I_PREDETECTION_VERSION_FENCE_BYPASSED')
        require(k.c.execute('SELECT count(*) FROM receiver').fetchone()[0]==before,'STALE_DELIVERED')
        event(k.c,'JOINT','C6I_PREDETECTION_FENCE_DENIED',{'issue_id':'C6I:OLD:PENDING',
          'physical_paid':False,'receiver_unchanged':True})
        # A completed historical ACK remains a true *past* event, not a new bad
        # delivery. Paid late check shows that its old answer is NOW outdated.
        current=k.paid(j,'C6I:LATE:POST',old_target,'LATE_POST')
        require(current=='DENY' and early['label']=='ALLOW','POST_DRIFT_NOT_DETECTED')
        r=k.c.execute('SELECT * FROM paid WHERE id=?',('C6I:LATE:POST',)).fetchone()
        require(json.loads(r['receipt'])['join_receipt']['phase']==1,'PAID_PHASE_NOT_BOUND')
        event(k.c,'JOINT','C6I_LATE_POST_MISMATCH',{'old_issue':early['id'],'old_label':'ALLOW',
          'new_label':'DENY','physical_id':'C6I:LATE:POST','old_receiver_sha':old_receiver_sha,
          'physical_receipt_sha':r['receipt_sha'],'changed_after_ack':True})
        revoked,cancelled=quarantine(k,'LATE_POST_MISMATCH','C6I:LATE:POST')
        require(revoked>=1 and cancelled>=1,'SCOPED_QUARANTINE_UNSUCCESSFUL')
        require(all(k.c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(d,)).fetchone()[0]>0
           for d in ('GRAPH','SQL')),'UNRELATED_PARENT_QUARANTINED')
        require(k.c.execute("SELECT status FROM issues WHERE id=?",('C6I:OLD:PENDING',)).fetchone()[0]=='CANCELLED','PENDING_NOT_CANCELLED')
        require(k.c.execute("SELECT status FROM issues WHERE id=?",(early['id'],)).fetchone()[0]=='ACKED','PAST_ACK_ERASED')
        k.c.execute('INSERT INTO i_incident VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(
           'C6I:INCIDENT:1',early['id'],old_receiver_sha,'ALLOW','C6I:LATE:POST','DENY',0,1,
           dg(control),1,revoked,cancelled))
        # A valid phase-1 observation from each side of the new structural rule.
        yp=k.paid(j,'C6I:PH1:E1',j.e1,'FULL')
        yn=k.paid(j,'C6I:PH1:E2',j.e2,'FULL')
        require((yp,yn)==('ALLOW','DENY'),'PHASE1_NEW_CONTRAST')
        observations=[(j.e1,yp),(j.e2,yn)]
        require(fit(old_models(),observations)==[],'OLD_H_NOT_FALSIFIED')
        hypotheses,derivation=synth(observations)
        require(len(hypotheses)==4,'NEW_H_COUNT_FOUR')
        graph_only=bounded_pair({**j.g0,'credit':27},j.s0)
        yg=k.paid(j,'C6I:REPAIR:G',graph_only,'ADAPTIVE')
        observations.append((graph_only,yg));hs2=fit(hypotheses,observations)
        require(len(hs2)==2,'ADAPTIVE_FOUR_TO_TWO')
        k.publish(j,2,hs2,['C6I:PH1:E1','C6I:PH1:E2','C6I:REPAIR:G'],parent=1)
        sql_only=bounded_pair(j.g0,{**j.s0,'locked':1})
        ys=k.paid(j,'C6I:REPAIR:S',sql_only,'ADAPTIVE')
        observations.append((sql_only,ys));hs1=fit(hs2,observations)
        require(len(hs1)==1 and hs1[0]['feature']=='g.credit-s.locked' and hs1[0]['threshold']==28,
         'ONE_CROSS_DOMAIN_OPERATOR')
        paired=bounded_pair({**j.g0,'credit':29},{**j.s0,'locked':1})
        ya=k.paid(j,'C6I:REPAIR:VALIDATE',paired,'PAID_VALIDATION')
        require(ya=='ALLOW' and fit(hs1,[(paired,ya)])==hs1,'PROSPECTIVE_REPAIR_VALIDATION')
        k.publish(j,3,hs1,['C6I:PH1:E1','C6I:PH1:E2','C6I:REPAIR:G','C6I:REPAIR:S','C6I:REPAIR:VALIDATE'],parent=2)
        ca=k.certify(j,3,j.allow1,'ALLOW','C6I:REPAIR:VALIDATE')
        cd=k.certify(j,3,j.deny1,'DENY','C6I:REPAIR:S')
        # Source Ychild reused again only with the NEW revision and phase proof.
        qa=novel(j,k,j.allow1);qd=novel(j,k,j.deny1)
        ra=route_child(k,j,'C6I:NEW:ALLOW',qa,3,ca,'C6I:REPAIR:VALIDATE')
        rd=route_child(k,j,'C6I:NEW:DENY',qd,3,cd,'C6I:REPAIR:S')
        k.post(j,ra['id']);k.post(j,rd['id'])
        require(k.c.execute('SELECT count(*) FROM receiver WHERE domain=?',('JOINT',)).fetchone()[0]==3,'THREE_JOINT_ACKS')
        # Fallback is physical when outside both new child regions.
        outsider=bounded_pair({**j.g0,'credit':27},{**j.s0,'locked':2})
        require(not j.contains(outsider,j.allow1) and not j.contains(outsider,j.deny1),'FALLBACK_INSIDE_CHILD')
        yf=k.paid(j,'C6I:FALLBACK:PAID',outsider,'PAID_FALLBACK')
        require(yf=='DENY','FALLBACK_WRONG')
        event(k.c,'JOINT','C6I_FALLBACK_ORIGIN',{'id':'C6I:FALLBACK:PAID','label':yf,'coord_sha':dg(outsider)})
        # Versioned JOIN incident is deliberately scoped. Retire all proof
        # authorities at the end; never leave live local service credentials.
        stat_before={d:k.c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(d,)).fetchone()[0] for d in ('GRAPH','SQL')}
        require(all(v>0 for v in stat_before.values()),'UNRELATED_PARENT_OFF')
        k.c.execute('INSERT INTO i_checks VALUES(?,?,?)',('UNRELATED_PARENT','SCOPED',js(stat_before)))
        k.shutdown()
        summary={'status':'PASS_LOCAL_C6I_LATE_YCHILD_DRIFT_SCOPED_REPAIR',
          'historical_parent':'C6H_R001_READ_ONLY','drift_kind':'CONTROLLED_JOIN_POLICY_CHANGE_AFTER_ACK',
          'old_delivered_at_issue_correct':True,'post_ack_answer_later_stale':True,
          'pre_detection_proof_version_fence_denied_pending':True,
          'late_physical_mismatch':{'id':'C6I:LATE:POST','prior_label':'ALLOW','later_label':'DENY'},
          'local_quarantine':{'certs_revoked':revoked,'pending_cancelled':cancelled},
          'other_domains_active_before_shutdown':stat_before,
          'repaired_h':[16,4,2,1], 'new_operator':hs1[0],
          'fresh_ychild_reuses':[ra['id'],rd['id']],'new_postpaid':2,'paid_fallback':'C6I:FALLBACK:PAID',
          'graph_origins':len(g.records),'sql_origins':len(s.records),'join_origins':len(j.records),
          'limits':['KNOWN_CONTROLLED_ADMIN_FLIP_NOT_OPAQUE','KNOWN_TRUSTED_PROOF_POLICY',
           'HISTORICAL_PRE_FLIP_ACK_NOT_A_NEW_WRONG_DELIVERY','SINGLE_HOST',
           'NOT_ALL_VERSION_CONTEXT_STATES','NOT_FULL_ASFILED','NO_UNIQUE_SOTA_ADVANTAGE']}
        (work/'RUN_REPORT_C6I.json').write_text(js(summary)+'\n')
        print(js(summary),flush=True)
        return summary
    finally:
        if j is not None:
            try:j.stop()
            except Exception as exc:print('STOP_C6I_JOIN_CLEANUP '+repr(exc),file=sys.stderr)
        for a in reversed(actors):
            try:a.stop()
            except Exception as exc:print('STOP_C6I_COMPONENT_CLEANUP '+repr(exc),file=sys.stderr)
        k.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    a=p.parse_args();run(a.work,a.code)
