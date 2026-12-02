"""C6J: controlled but UNANNOUNCED-to-controller JOIN policy flip.

Distinguishes (a) an administrative flip known only to a separate harness process,
(b) a blind monitor that sees only physical labels + receipt lineage, and (c) a
trusted policy-aware certifier that is permitted to inspect signed admin proof
ONLY AFTER detection. All future deliveries pass mandatory freshness guard.

This is bounded *batch-level* monitoring, not guaranteed detection between
arbitrary events, nor a proof over a truly opaque unknown program.
"""
from __future__ import annotations
import argparse,json,sqlite3,subprocess,sys,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event
from ADAPTERS_C6D import Graph,SQL
from JOINT_ADAPTER_C6G import StructuralJoin
from JOINT_C6E import bounded_pair
from RUN_C6D import exercise
from GRAMMAR_C6G import old_models,fit,synth,agreement,predict
from RUN_C6G import novel
from NET_GUARD_C6G import enable as enable_connection_guard
from GUARD_C6J import Guard,BlindKernel

ID='P1_R070C6L_C6J_BLIND_JOIN_DRIFT_GUARD_R001_20261105'

def route(k,j,uid,point,cert,source,revision):
    r=k.c.execute("SELECT * FROM paid WHERE domain='JOINT' AND id=?",(source,)).fetchone()
    cr=k.c.execute('SELECT * FROM certificates WHERE id=?',(cert,)).fetchone()
    require(r and cr and cr['source']==source and cr['status']=='ACTIVE' and cr['revision']==revision,'ROUTE_ANCHOR_CERT')
    require(r['label']==cr['label'] and js(point)!=r['coord'],'ROUTE_MUST_REUSE_NONEXACT_YCHILD')
    prior=len(j.records)
    k.cross_issue(j,uid,point,revision,cert)
    require(k.cross_deliver(j,uid)=='CREATED' and k.cross_deliver(j,uid)=='RECONCILED','ROUTE_ACK_NOT_DURABLE')
    require(len(j.records)==prior,'ORIGIN_PAID_DURING_YCHILD_REUSE')
    rx=k.c.execute('SELECT receipt_sha FROM receiver WHERE id=?',(uid,)).fetchone()[0]
    k.c.execute('INSERT INTO blind_route VALUES(?,?,?,?,?,?,?)',(uid,revision,source,cert,js(point),r['receipt_sha'],rx))
    event(k.c,'JOINT','BLIND_YCHILD_REUSE',{'id':uid,'revision':revision,'source':source,'cert':cert,'coord_sha':dg(point),'source_receipt_sha':r['receipt_sha'],'receiver_sha':rx,'paid_at_issue':False})
    return {'id':uid,'label':r['label'],'source':source,'revision':revision,'coord':point}

def challenge_grid(j):
    # Precommitted before any phase-1 physical response. All parent marginals allow.
    pts=[]
    for balance in (68,69):
        for credit in (27,28,29,30):
            for locked in (0,1,2,3):
                q=bounded_pair({**j.g0,'balance':balance,'credit':credit},{**j.s0,'locked':locked})
                pts.append(q)
    require(len({js(p) for p in pts})==32,'CHALLENGE_NOT_32_UNIQUE')
    return pts

def run(work,code):
    work=Path(work);code=Path(code)
    require(not work.exists(),'C6J_WORK_ALREADY_EXISTS');work.mkdir(parents=True)
    enable_connection_guard(work) # Existing connect-only guard: no origin requests replayed.
    k=BlindKernel(work/'UNIFIED_C6J.sqlite');k.guard=Guard(k)
    actors=[];j=None
    try:
        g=Graph(code,work/'LIVE_GRAPH');actors.append(g)
        s=SQL(code,work/'LIVE_SQL');actors.append(s)
        graph_parent=exercise(k,g,work);sql_parent=exercise(k,s,work)
        require(graph_parent['ack']==sql_parent['ack']==2,'ORIGINAL_PARENTS_NOT_CERTIFIED')
        j=StructuralJoin(code,work/'LIVE_JOIN',g,s,k)
        k.epoch('JOINT',j.epoch,j.source_sha)
        k.c.executescript('''CREATE TABLE blind_route (
          id TEXT PRIMARY KEY,revision INTEGER,source TEXT,cert TEXT,coord TEXT,
          source_receipt_sha TEXT,receiver_sha TEXT);
         CREATE TABLE blind_case(id TEXT PRIMARY KEY,kind TEXT,payload TEXT);
        ''')
        negative=bounded_pair(j.g0,{**j.s0,'requested':6})
        yn=k.paid(j,'C6J:OLD:NEG',negative,'FULL')
        y1=k.paid(j,'C6J:OLD:E1',j.e1,'FULL')
        require((yn,y1)==('DENY','ALLOW'),'OLD_E1_CONTRAST')
        old=fit(old_models(),[(negative,yn),(j.e1,y1)])
        require(len(old)==2,'OLD_H_TWO')
        k.publish(j,1,old,['C6J:OLD:NEG','C6J:OLD:E1'])
        oldcert=k.certify(j,1,j.allow0,'ALLOW','C6J:OLD:E1')
        canary=bounded_pair(j.g0,{**j.s0,'locked':1}) # g.credit - s.locked = 27.
        target=bounded_pair({**j.g0,'balance':69},{**j.s0,'locked':1})
        require(canary!=target and j.contains(canary,j.allow0) and j.contains(target,j.allow0),'OLD_CANARY_SCOPE')
        # The guard is mandatory in the kernel; until fresh physical evidence exists,
        # even a mathematically valid old certificate may not be used.
        guard=k.guard
        guard.arm('C6J:PRE_BATCH',1,'ALLOW','PRODUCTION_BATCH_PRE_DRIFT')
        try:k.cross_issue(j,'C6J:UNMONITORED',target,1,oldcert)
        except AssertionError as ex:require('MONITOR_NOT_FRESH' in str(ex),'NO_MONITOR_ISSUANCE_WRONG_REASON')
        else:raise AssertionError('STOP_C6J_UNMONITORED_ISSUE_SUCCEEDED')
        pre=k.paid(j,'C6J:MONITOR:PRE',canary,'BLIND_CANARY')
        require(pre=='ALLOW' and guard.observe('C6J:MONITOR:PRE')=='PASS','PRE_MONITOR_FAILED')
        oldr=route(k,j,'C6J:OLD:ACKED',target,oldcert,'C6J:OLD:E1',1)
        validate=k.paid(j,'C6J:OLD:POST',target,'PHYSICAL_CHECK_AFTER_ACK')
        require(validate=='ALLOW','OLD_ACK_NOT_TRUE_AT_ISSUE')
        pending=novel(j,k,j.allow0)
        require(pending!=target,'PENDING_DUPLICATE')
        k.cross_issue(j,'C6J:OLD:PENDING',pending,1,oldcert)
        # New bounded release batch requires a fresh canary *before* any effect.
        guard.arm('C6J:POST_BATCH',1,'ALLOW','NEXT_BATCH_FRESHNESS_REQUIRED')
        require(guard.forbid('C6J:OLD:PENDING')=='DENIED','PRE_MONITOR_FENCE_FAIL')
        try:k.cross_deliver(j,'C6J:OLD:PENDING')
        except AssertionError as ex:require('MONITOR_NOT_FRESH' in str(ex),'PRE_MONITOR_DENIAL_WRONG_REASON')
        else:raise AssertionError('STOP_C6J_PRE_MONITOR_DELIVERY_SUCCEEDED')
        require(k.c.execute("SELECT count(*) FROM receiver WHERE id='C6J:OLD:PENDING'").fetchone()[0]==0,'PRE_MONITOR_EFFECT_CREATED')
        grid=challenge_grid(j)
        grid_digest=dg(grid)
        k.c.execute('INSERT INTO blind_case VALUES(?,?,?)',('C6J:GRID','PRECOMMITTED_BEFORE_HIDDEN_FLIP',js({'grid':grid,'sha':grid_digest,'points':32})))
        event(k.c,'JOINT','BLIND_CHALLENGE_PRECOMMIT',{'digest':grid_digest,'points':32,'admin_signal_to_controller':False})
        # Control is in a SEPARATE process. Neither policy-version nor receipt
        # is submitted to Guard, learner, kernel event log or family state.
        admin=work/'ADMIN_HIDDEN_C6J.json'
        cmd=[sys.executable,'-I','-B','-S',str(code/'HIDDEN_FLIP_C6J.py'),
              '--ready',str(work/'LIVE_JOIN/JOIN_READY_C6G.json'),'--record',str(admin)]
        flip=subprocess.run(cmd,capture_output=True,text=True,timeout=40,stdin=subprocess.DEVNULL)
        require(flip.returncode==0 and flip.stdout.strip()=='ADMIN_CONTROL_EXIT=0','HIDDEN_ADMIN_PROCESS_FAILED_'+flip.stderr[:150])
        # The guard sees only physical ALLOW / DENY. It deliberately does NOT
        # read the phase field, the admin receipt or the admin trace.
        post=k.paid(j,'C6J:MONITOR:POST',canary,'BLIND_CANARY')
        require(post=='DENY' and guard.observe('C6J:MONITOR:POST')=='MISMATCH','BLIND_DELTA_NOT_DETECTED')
        require(k.c.execute("SELECT count(*) FROM issues WHERE id='C6J:OLD:PENDING' AND status='PENDING'").fetchone()[0]==1,'OLD_PENDING_DISAPPEARED_EARLY')
        revoked,cancelled=guard.quarantine('SIGNED_SAME_COORD_OPPOSITE_LABEL_AFTER_ARM')
        require((revoked,cancelled)==(1,1),'NOT_EXACTLY_ONE_JOIN_CLASS_REVOKED')
        require(k.c.execute("SELECT status FROM issues WHERE id='C6J:OLD:ACKED'").fetchone()[0]=='ACKED','PAST_VALID_ACK_ERASED')
        require(k.c.execute("SELECT status FROM issues WHERE id='C6J:OLD:PENDING'").fetchone()[0]=='CANCELLED','OLD_PENDING_NOT_CANCELLED')
        parent_active={d:k.c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(d,)).fetchone()[0] for d in ('GRAPH','SQL')}
        require(all(v==2 for v in parent_active.values()),'UNRELATED_PARENTS_QUARANTINED')
        # Only after physical contradiction can the trusted proof verifier learn
        # the hidden administrator's signed receipt. Learner gets (coord,label).
        signed_admin=json.loads(admin.read_text())['reply']
        require(signed_admin['epoch']==j.epoch and signed_admin['phase']==1,'ADMIN_PROVENANCE')
        j.phase=1;j.admin_receipt=signed_admin
        ypa=k.paid(j,'C6J:PH1:E1',j.e1,'FULL')
        ypb=k.paid(j,'C6J:PH1:E2',j.e2,'FULL')
        require((ypa,ypb)==('ALLOW','DENY'),'POST_CHANGE_CONTRAST')
        obs=[(j.e1,ypa),(j.e2,ypb)]
        require(fit(old_models(),obs)==[],'OLD_GRAMMAR_NOT_FALSIFIED')
        models,derivation=synth(obs)
        require(len(models)==4,'SYNTH_FOUR_MODELS')
        graph_only=bounded_pair({**j.g0,'credit':27},j.s0)
        yg=k.paid(j,'C6J:REPAIR:GRAPH',graph_only,'ADAPTIVE')
        obs.append((graph_only,yg));models2=fit(models,obs)
        require(len(models2)==2,'REPAIR_FOUR_TO_TWO')
        k.publish(j,2,models2,['C6J:PH1:E1','C6J:PH1:E2','C6J:REPAIR:GRAPH'],parent=1)
        # Blind canary was already physically paid. Reuse it as the missing
        # counterexample instead of paying origin a second time.
        obs.append((canary,post));one=fit(models2,obs)
        require(len(one)==1 and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28,'REPAIR_TWO_TO_ONE_FROM_CANARY')
        positive=bounded_pair({**j.g0,'credit':29},{**j.s0,'locked':1})
        ya=k.paid(j,'C6J:REPAIR:VALIDATE',positive,'PROSPECTIVE_VALIDATION')
        require(ya=='ALLOW' and fit(one,[(positive,ya)])==one,'REPAIR_VALIDATION_FALSE')
        k.publish(j,3,one,['C6J:PH1:E1','C6J:PH1:E2','C6J:REPAIR:GRAPH','C6J:MONITOR:POST','C6J:REPAIR:VALIDATE'],parent=2)
        ca=k.certify(j,3,j.allow1,'ALLOW','C6J:REPAIR:VALIDATE')
        cd=k.certify(j,3,j.deny1,'DENY','C6J:MONITOR:POST')
        # New revision has to acquire its OWN fresh monitoring evidence.
        guard.arm('C6J:REV3_BATCH',3,'ALLOW','RECOVERED_REVISION_FRESH_CANARY')
        newcanary=k.paid(j,'C6J:MONITOR:REV3',positive,'BLIND_CANARY')
        require(newcanary=='ALLOW' and guard.observe('C6J:MONITOR:REV3')=='PASS','REV3_MONITOR_NOT_FRESH')
        qa=novel(j,k,j.allow1);qd=novel(j,k,j.deny1)
        a=route(k,j,'C6J:REV3:ALLOW',qa,ca,'C6J:REPAIR:VALIDATE',3)
        d=route(k,j,'C6J:REV3:DENY',qd,cd,'C6J:MONITOR:POST',3)
        k.post(j,a['id']);k.post(j,d['id'])
        # All 32 grid points are genuine physical executions, not certified
        # reuse; evaluate competitiveness without claiming 32 actual effects.
        static=0;found=0;always_oracle=0
        for i,q in enumerate(grid):
            label=k.paid(j,'C6J:CHALLENGE:'+str(i),q,'HELD_GRID_PHYSICAL')
            baseline_old='ALLOW' # identical marginal ALLOW; old JOIN diff23.
            pred_new=agreement(one,q)
            require(pred_new is not None,'REPAIR_GRID_ABSTENTION')
            static+=int(baseline_old!=label)
            found+=int(pred_new!=label)
        require(static==20 and found==0,'GRID_COMPARISON_UNEXPECTED')
        event(k.c,'JOINT','BLIND_COMPARISON_COMPLETE',{'grid_sha':grid_digest,'physical':32,'old_static_errors':static,'repaired_errors':found,'oracle_errors':0,'oracle_origin_cost':32,
           'equal_information_adaptive_baseline':'CAN_MATCH_P1_GIVEN_SAME_H_AND_EVIDENCE'})
        parent_final=parent_active.copy()
        k.shutdown()
        case={'status':'PASS_LOCAL_C6J_BLIND_CANARY_SCOPED_REPAIR',
          'transition':'ADMIN_CONTROLLED_IN_SEPARATE_PROCESS_NO_CONTROLLER_NOTIFICATION',
          'what_is_hidden':'No admin receipt or phase delivered to learner and blind monitor before discrepancy',
          'what_is_known':'Trusted certifier gets admin proof only after signed contradictory canary',
          'unknown_drift_limit':'Change could occur between passing canary and effect; not guaranteed safe for arbitrary time',
          'pre_flip_ack_was_valid':True,'pre_flip_postcheck_allow':True,'first_guard_pending_denied':True,
          'signed_same_coord_canary':['ALLOW','DENY'],'scoped_quarantine':{'JOIN':revoked,'pending':cancelled,'GRAPH_active_at_detection':parent_active['GRAPH'],'SQL_active_at_detection':parent_active['SQL']},
          'old_completed_ack_preserved':True,'family_h':[16,4,2,1],'new_structural_operator':one[0],
          'reuse_monitor_observation_as_paid_h_counterexample':True,
          'new_ychild_nonexact_reuse':[a['id'],d['id']],'new_paid_post_matches':2,
          'challenge':{'kind':'PUBLIC_PRECOMMITTED_GRID','states':len(grid),'static_errors':static,'p1_errors':found,'omniscient_oracle_errors':0,'omniscient_oracle_extra_paid':32},
          'physical':{'GRAPH':len(g.records),'SQL':len(s.records),'JOIN':len(j.records)},
          'unrelated_domains_preserved':parent_final,
          'limitations':['HIDDEN_TO_MONITOR_NOT_UNCONTROLLED_TO_HARNESS','PHASE_VISIBLE_IN_PHYSICAL_SIGNED_RECEIPT_BUT_NOT_USED_AS_DETECTOR','TRUSTED_LOCAL_CERTIFIER_KNOWS_BOUNDED_POLICY','CANARY_BEFORE_EACH_BOUNDED_BATCH_COSTS_AN_ORIGIN','NO_SAFETY_PROOF_FOR_MID_BATCH_FLIP','NO_SOTA_ADVANTAGE','NOT_FULL_AS_FILED_P1']}
        (work/'RUN_REPORT_C6J.json').write_text(js(case)+'\n')
        print(js({'status':case['status'],'physical':case['physical'],'grid':case['challenge'],'family_h':case['family_h']}),flush=True)
        return case
    finally:
        if j is not None:
            try:j.stop()
            except Exception as ex:print('STOP_C6J_JOIN_CLEANUP '+repr(ex),file=sys.stderr)
        for obj in reversed(actors):
            try:obj.stop()
            except Exception as ex:print('STOP_C6J_COMPONENT_CLEANUP '+repr(ex),file=sys.stderr)
        k.close()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    a=p.parse_args();run(a.work,a.code)
