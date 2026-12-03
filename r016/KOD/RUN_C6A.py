"""C6A R001: constructive H -> two-H family -> paid CP dispute -> atomic rotation
-> separate graph proof -> fenced issue -> real SIGKILL/ACK reconciliation.
Original C5Z parent data and modules are copied byte-identically, not patched.
Trusted single host and known graph/policy at certifier; NOT full P1.
"""
from __future__ import annotations
import argparse, hashlib, json, os, signal, sqlite3, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from RUN_C5Y import Physical,js,dg,sha,ck,atom
from RUN_C5Z import E1,E2,B_ALLOW,B_DENY,PARENT_SHA as C5Y_SHA
from SYNTH_C5Z import initial,synthesize,fit,choose,predict,consensus,key,normalize_for_legacy
from COMMON_C5P import G1,AX,inside
from RUN_M3B import digest
from PROVE_C5Y import policy,label,make,verify,points
from DELIVERY_C5S import connect,deliver,event

ID='P1_R070C6B_C6A_CONSTRUCTIVE_MULTIH_LIVE_R001_20261031'
PARENT='P1_R070C6A_C5Z_CONSTRUCTIVE_GRAMMAR_SYNTH_R001_20261031'
PARENT_PIN='d14dca918a07f60568626f9391a2b8196e22f8ac2ceeeca3144805fba04d4625'


def schema(c):
    c.executescript('''
    CREATE TABLE a_epoch(epoch TEXT PRIMARY KEY,service_sha TEXT NOT NULL,old_epoch TEXT NOT NULL,reason TEXT NOT NULL);
    CREATE TABLE a_paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,
        payload TEXT NOT NULL,receipt_sha TEXT NOT NULL,reason TEXT NOT NULL,seq_start INT NOT NULL,seq_end INT NOT NULL);
    CREATE TABLE a_cp(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,source_id TEXT NOT NULL,stage INT NOT NULL,
        state TEXT NOT NULL,state_sha TEXT NOT NULL,source_request TEXT NOT NULL);
    CREATE TABLE a_family(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,parent_id TEXT,
        h_sha TEXT NOT NULL,models TEXT NOT NULL,observations TEXT NOT NULL,derivation TEXT NOT NULL,status TEXT NOT NULL);
    CREATE TABLE a_child(id TEXT PRIMARY KEY,family_id TEXT NOT NULL,epoch TEXT NOT NULL,revision INT NOT NULL,
        label TEXT NOT NULL,condition TEXT NOT NULL,source_id TEXT NOT NULL,status TEXT NOT NULL);
    CREATE TABLE a_cert(id TEXT PRIMARY KEY,child_id TEXT NOT NULL,epoch TEXT NOT NULL,revision INT NOT NULL,
        label TEXT NOT NULL,box TEXT NOT NULL,proof TEXT NOT NULL,status TEXT NOT NULL);
    CREATE TABLE a_issue(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,coord TEXT NOT NULL,
        label TEXT NOT NULL,cert TEXT NOT NULL,prepared_sha TEXT NOT NULL);
    CREATE TABLE a_post(id TEXT PRIMARY KEY,issue_id TEXT NOT NULL,receipt_sha TEXT NOT NULL,label TEXT NOT NULL);
    CREATE TABLE a_denial(id TEXT PRIMARY KEY,reason TEXT NOT NULL,epoch TEXT NOT NULL);
    CREATE TABLE a_crash(id TEXT PRIMARY KEY,pid INT NOT NULL,returncode INT NOT NULL,stage TEXT NOT NULL,
        pre_ack INT NOT NULL,receiver_durable INT NOT NULL,after_ack INT NOT NULL);
    ''')


def paid(c,w,rid,p,why,checkpoint=None):
    begin=len(w.http.events)+1
    if checkpoint is None:
        req=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
        pre,stages=w.pipe.before_origin(req,save_cp=(why=='E1_SOURCE'))
        resp,wire=w.pipe.paid(req,pre)
    else:
        source,cp=checkpoint
        req,pre,resp,wire,seqs=w.pipe.resume(cp,source,p,rid)
        stages=None
        ck(seqs[0]==begin and seqs[-1]==len(w.http.events),'CP_PHYSICAL_SEQ')
        assert [e['service'] for e in w.http.events[begin-1:]] == (
            ['context','prepare','opaque_origin'] if cp['stage']==1 else ['prepare','opaque_origin'])
    receipts=[json.loads(s) for s in w.certs.read_text().splitlines()]
    r=receipts[resp['receipt_id']-1]
    ck(r['request']==req and r['graph_sha256']==pre['graph_sha256']
       and r['final_label']==resp['result'] and r['policy_sha256']==dg(w.policy),'ORIGIN_RECEIPT_BIND')
    payload={'request':req,'prepared':pre,'response':resp,'origin_receipt':r,'wire_event':wire}
    rec={'id':rid,'epoch':w.epoch,'coord':p,'label':resp['result'],
         'payload':payload,'receipt_sha':dg(payload),'policy_sha':dg(w.policy)}
    c.execute('INSERT INTO a_paid VALUES(?,?,?,?,?,?,?,?,?)',(
        rid,w.epoch,js(p),rec['label'],js(payload),rec['receipt_sha'],why,begin,len(w.http.events)))
    event(c,'A_ORIGIN',rid,{'reason':why,'label':rec['label'],'receipt_sha':rec['receipt_sha']})
    return rec,stages


def checkpoint_states(c,w,source,stages):
    ck(len(stages)==2,'CP_TWO_STAGES')
    src={'source_id':source['id'],'tenant':'MESH_2','epoch_id':w.epoch,
         'request':source['payload']['request']}
    result={}
    for stage,state in stages:
        cp={'source_id':src['source_id'],'tenant':'MESH_2','epoch_id':w.epoch,
            'legal':1,'stage':stage,'state_json':json.dumps(state),
            'state_sha':digest(state)}
        cid=f'A:CP{stage}:E1';result[stage]=cp
        c.execute('INSERT INTO a_cp VALUES(?,?,?,?,?,?,?)',(
            cid,w.epoch,source['id'],stage,js(state),cp['state_sha'],js(src['request'])))
        event(c,'A_SOURCE_CHECKPOINT',cid,{'stage':stage,'state_sha':cp['state_sha']})
    return src,result


def old_seen(c):
    found=set()
    for table in ('paid','w_paid','x_paid','y_paid','z_paid','a_paid',
                  'effects','w_issues','x_issue','y_issue','z_issue','a_issue'):
        try:rs=c.execute(f'SELECT coord FROM {table}')
        except sqlite3.OperationalError:continue
        for (s,) in rs:
            p=json.loads(s);found.add(tuple(p[k] for k in AX))
    return found


def legacy(hs):
    out=[normalize_for_legacy(h) for h in hs]
    ck(all(h is not None for h in out),'FAMILY_LEGACY_SUPPORT')
    return out


def create_family(c,w,rev,hs,observations,why,parent=None):
    ck(hs and all(fit(hs,[(p,y)])==hs for p,y in observations),'FAMILY_EVIDENCE')
    fam={'epoch':w.epoch,'revision':rev,'parent':parent,'models':hs,
         'evidence':[(p,y) for p,y in observations],'reason':why}
    fid=dg(fam)
    def commit():
        f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        if parent is None:
            ck(f[2]=='OFF' and f[1]==18,'ROOT_PARENT_OFF')
        else:
            ck(tuple(f)==(w.epoch,rev-1,'ACTIVE'),'FAMILY_PARENT_ACTIVE')
            old=c.execute('SELECT id FROM a_family WHERE id=? AND revision=? AND status=?',
                          (parent,rev-1,'ACTIVE')).fetchone()
            ck(old is not None,'FAMILY_PARENT_ID')
            c.execute("UPDATE a_family SET status='REVOKED' WHERE id=?",(parent,))
            c.execute("UPDATE a_child SET status='REVOKED' WHERE family_id=?",(parent,))
            c.execute("UPDATE a_cert SET status='REVOKED' WHERE child_id IN (SELECT id FROM a_child WHERE family_id=?)",(parent,))
            pending=c.execute("SELECT id FROM effects WHERE tenant='MESH_2' AND epoch=? AND revision=? AND status='PENDING'",(w.epoch,rev-1)).fetchall()
            for (rid,) in pending:
                ck(c.execute('SELECT id FROM receiver WHERE id=?',(rid,)).fetchone() is None,'CANNOT_CANCEL_DURABLE')
                c.execute("UPDATE effects SET status='CANCELLED' WHERE id=? AND status='PENDING'",(rid,))
                event(c,'A_PENDING_CANCELLED',rid,{'by_revision':rev})
        c.execute('INSERT INTO a_family VALUES(?,?,?,?,?,?,?,?,?)',(
            fid,w.epoch,rev,parent,dg(hs),js(hs),js(observations),why,'ACTIVE'))
        c.execute('UPDATE fences SET epoch=?,revision=?,status=?,worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant=?',
            (w.epoch,rev,'ACTIVE',w.code_sha,w.code_sha,dg(legacy(hs)),dg(fam),'MESH_2'))
        event(c,'A_FAMILY_PUBLISHED',fid,{'revision':rev,'count':len(hs),'parent':parent,'reason':why})
    atom(c,commit)
    return fid


def fresh_proof(c,w,rev,hs,fid,tag,box):
    L=legacy(hs)
    lab=label(w.policy,next(points(box)))
    ck(all(inside(p,G1) and label(w.policy,p)==lab and consensus(hs,p)==lab for p in points(box)),
       'FAMILY_AND_POLICY_UNIFORM_BOX')
    anchor={'balance':box['balance'][0],'credit':box['credit'][0],
            'amount':box['amount'][1],'vip':True} if lab=='ALLOW' else next(points(box))
    src,_=paid(c,w,f'A:SOURCE:{rev}:{tag}',anchor,'PROOF_ANCHOR')
    ck(src['label']==lab,'ANCHOR_LABEL')
    top=w.pipe.p['profile_definitions']['MESH_2']
    pf=make(box,lab,L,src,top,w.policy,w.code_sha,w.epoch,rev,PARENT_PIN)
    verify(pf,w.code/'SERVICE_C5Y.py',L,src,top,w.epoch,rev,PARENT_PIN)
    cid=dg(pf)
    child={'family':fid,'epoch':w.epoch,'revision':rev,'label':lab,
       'G1':G1,'all_h':hs,'source_id':src['id'],'concrete_result':lab}
    child_id=dg(child)
    c.execute('INSERT INTO a_child VALUES(?,?,?,?,?,?,?,?)',(
        child_id,fid,w.epoch,rev,lab,js(child),src['id'],'ACTIVE'))
    c.execute('INSERT INTO a_cert VALUES(?,?,?,?,?,?,?,?)',(
        cid,child_id,w.epoch,rev,lab,js(box),js(pf),'ACTIVE'))
    event(c,'A_CHILD_CERT',child_id,{'revision':rev,'label':lab,'source':src['id'],'cert':cid})
    return cid


def issue(c,w,rev,hs,cid,p,rid):
    rec=c.execute('SELECT * FROM a_cert WHERE id=?',(cid,)).fetchone()
    f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    if rec is None or rec['status']!='ACTIVE' or tuple(f)!=(w.epoch,rev,'ACTIVE'):
        event(c,'A_ISSUE_DENIED',rid,{'reason':'STALE_FAMILY_CERT_OR_FENCE'})
        c.execute('INSERT INTO a_denial VALUES(?,?,?)',(rid,'STALE_FAMILY_CERT_OR_FENCE',w.epoch))
        return False
    child=c.execute('SELECT * FROM a_child WHERE id=?',(rec['child_id'],)).fetchone()
    fam=c.execute('SELECT * FROM a_family WHERE id=?',(child['family_id'],)).fetchone() if child else None
    ck(child is not None and child['status']=='ACTIVE' and child['revision']==rev and
       fam is not None and fam['status']=='ACTIVE' and json.loads(fam['models'])==hs,'LIVE_FAMILY_BIND')
    pf=json.loads(rec['proof'])
    src_row=c.execute('SELECT * FROM a_paid WHERE id=?',(pf['source_id'],)).fetchone()
    ck(src_row is not None,'PROOF_SOURCE_MISSING')
    src={'id':src_row['id'],'coord':json.loads(src_row['coord']),'label':src_row['label'],
         'payload':json.loads(src_row['payload']),'receipt_sha':src_row['receipt_sha'],
         'policy_sha':dg(w.policy)}
    verify(pf,w.code/'SERVICE_C5Y.py',legacy(hs),src,
           w.pipe.p['profile_definitions']['MESH_2'],w.epoch,rev,PARENT_PIN)
    ck(dg(pf)==cid and inside(p,pf['box']) and consensus(hs,p)==pf['label'],'ISSUE_PROOF_AND_H')
    if tuple(p[k] for k in AX) in old_seen(c):
        event(c,'A_ISSUE_DENIED',rid,{'reason':'PAST_SEMANTIC'})
        c.execute('INSERT INTO a_denial VALUES(?,?,?)',(rid,'PAST_SEMANTIC',w.epoch))
        return False
    req=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prep,_=w.pipe.before_origin(req)
    ck(prep['request']==req and prep['opaque_payload']==p,'PREPARED_DUAL_BIND')
    def txn():
        ck(tuple(c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone())==
           (w.epoch,rev,'ACTIVE'),'COMMIT_FENCE')
        ck(c.execute('SELECT status FROM a_cert WHERE id=?',(cid,)).fetchone()['status']=='ACTIVE','COMMIT_CERT')
        c.execute('INSERT INTO a_issue VALUES(?,?,?,?,?,?,?)',(
            rid,w.epoch,rev,js(p),pf['label'],cid,dg(prep)))
        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',(
            rid,'MESH_2',w.epoch,rev,cid,js(p),pf['label'],'PENDING',0,dg(legacy(hs))))
        c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'C6A_CONSTRUCTIVE_MULTIH',child['id']))
        event(c,'A_ISSUED_PENDING',rid,{'revision':rev,'label':pf['label'],'cert':cid,'prepared_sha':dg(prep)})
    atom(c,txn)
    return True


def post(c,w,rid):
    row=c.execute('SELECT * FROM a_issue WHERE id=?',(rid,)).fetchone()
    ck(row is not None,'POST_NO_ISSUE')
    src,_=paid(c,w,'A:POST:'+rid,json.loads(row['coord']),'POST_ISSUE')
    ck(src['label']==row['label'],'POST_MISMATCH')
    c.execute('INSERT INTO a_post VALUES(?,?,?,?)',(src['id'],rid,src['receipt_sha'],src['label']))
    event(c,'A_POST_MATCH',rid,{'source':src['id']})


def first_novel(c,box):
    seen=old_seen(c)
    return next((p for p in points(box) if tuple(p[k] for k in AX) not in seen),None)


def kill_after_commit(code,db,work,rid):
    ready=work/'KILL_READY.json';go=work/'NO_GO_SIGNAL'
    cmd=[sys.executable,'-I','-B','-S',str(code/'DELIVERY_C5S.py'),
        '--db',str(db),'--role','deliver','--rid',rid,
        '--pause','AFTER_RECEIVER_COMMIT','--ready',str(ready),'--go',str(go)]
    with (work/'KILLED_CHILD.log').open('xb') as log:
        proc=subprocess.Popen(cmd,cwd=str(code),stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        until=time.monotonic()+20
        while not ready.exists():
            ck(proc.poll() is None and time.monotonic()<until,'KILL_CHILD_DID_NOT_REACH_COMMIT')
            time.sleep(.03)
        marker=json.loads(ready.read_text())
        ck(marker['pid']==proc.pid and marker['rid']==rid and marker['stage']=='AFTER_RECEIVER_COMMIT','KILL_MARKER')
        # Receiver commit is already durable. Audit must verify ACK absent here.
        p=connect(db)
        try:
            rr=p.execute('SELECT * FROM receiver WHERE id=?',(rid,)).fetchone()
            eff=p.execute('SELECT status,ack FROM effects WHERE id=?',(rid,)).fetchone()
            ck(rr is not None and tuple(eff)==('PENDING',0),'KILL_PRE_ACK_STATE')
        finally:p.close()
        os.kill(proc.pid,signal.SIGKILL)
        out=proc.wait(timeout=8)
        ck(out==-signal.SIGKILL,'KILL_NOT_REAL')
    return {'id':rid,'pid':proc.pid,'returncode':out,'stage':'AFTER_RECEIVER_COMMIT',
            'pre_ack':1,'receiver_durable':1}


def run(work,code):
    work=Path(work);code=Path(code);db=work/'LIVE.sqlite';c=connect(db)
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','PARENT_DB_INTEGRITY')
    ff=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(ff[1:]==(18,'OFF'),'PARENT_C5Z_NOT_OFF')
    initial_events=c.execute('SELECT count(*) FROM events').fetchone()[0]
    initial_receiver=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    event_digest=dg([list(r) for r in c.execute('SELECT * FROM events ORDER BY seq')])
    control_before=tuple(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone())
    schema(c);w=None
    try:
        w=Physical(code,work/'C6A_ORIGIN_SESSION')
        ck(w.policy['combined_floor']==67 and w.policy['credit_floor']==29,'PINNED_SOURCE_POLICY')
        c.execute('INSERT INTO a_epoch VALUES(?,?,?,?)',(w.epoch,w.code_sha,ff[0],'FRESH_REVALIDATED_ORIGIN'))
        a,stage=paid(c,w,'A:E1',E1,'E1_SOURCE')
        src,cp=checkpoint_states(c,w,a,stage)
        b,_=paid(c,w,'A:E2',E2,'E2_REFERENCE')
        obs=[(E1,a['label']),(E2,b['label'])]
        ck(a['label']=='ALLOW' and b['label']=='DENY','CAUSAL_SEED_CONTRAST')
        ck(fit(initial(G1),obs)==[],'OLD_GRAMMAR_NOT_FALSIFIED')
        hs,derivation=synthesize(obs,G1)
        ck(len(hs)==252 and derivation['axes']==['amount','credit'],'GENERATED_252')
        created=hs[:];counts=[len(hs)];ids=['A:E1','A:E2']
        # Legitimate negative: same real evidence, too little synthesis budget.
        before_states=(c.execute('SELECT count(*) FROM a_family').fetchone()[0],
                       c.execute('SELECT count(*) FROM a_issue').fetchone()[0])
        try:
            synthesize(obs,G1,cap=8)
        except ValueError as e:
            ck(str(e)=='SYNTH_CAP','NEGATIVE_BUDGET_REASON')
            event(c,'A_SYNTHESIS_BUDGET_DENIED','MESH_2',{'budget':8,'no_issue':True})
        else:ck(False,'NEGATIVE_BUDGET_NOT_REFUSED')
        ck((c.execute('SELECT count(*) FROM a_family').fetchone()[0],
            c.execute('SELECT count(*) FROM a_issue').fetchone()[0])==before_states,'NEGATIVE_NOT_ATOMIC')
        # 7 active physical probes leave 2 still-valid models. Real CP1 on probe 0.
        for i in range(7):
            p=choose(hs,obs,G1);ck(p is not None,'NO_ADAPTIVE_POINT')
            ck(inside(p,G1),'CHECKPOINT_PROBE_WITHIN_G1')
            if i==0:
                rr,_=paid(c,w,'A:PROBE:0',p,'ADAPTIVE_CP1',(src,cp[1]))
                c.execute('INSERT INTO a_denial VALUES(?,?,?)',('A:BAD_EPOCH_CP','CP_OLD_EPOCH_DENIED',w.epoch))
                try:
                    tampered=dict(cp[2]);tampered['epoch_id']='STALE_EPOCH'
                    w.pipe.resume(tampered,src,p,'A:INVALID_CP')
                except (AssertionError,ValueError) as e:
                    ck('CP_LINEAGE' in str(e),'CP_STALE_REASON')
                else:ck(False,'STALE_CP_EXECUTED')
            else:rr,_=paid(c,w,f'A:PROBE:{i}',p,'ADAPTIVE_ORIGIN')
            ids.append(rr['id']);obs.append((p,rr['label']))
            hs=fit(hs,obs);counts.append(len(hs));ck(hs,'FAMILY_LOST_BEFORE_PUBLICATION')
        ck(len(hs)==2 and all(h['axis']=='credit' for h in hs),'TWO_H_SURVIVORS')
        # Two prospective physical validations where BOTH remaining H agree.
        observed={key(p) for p,_ in obs}
        for desired in ('ALLOW','DENY'):
            p=next((p for p in points(G1) if key(p) not in observed
                    and consensus(hs,p)==desired and tuple(p[k] for k in AX) not in old_seen(c)),None)
            ck(p is not None,'TWO_H_PROSPECTIVE_VALIDATION_POINT')
            rr,_=paid(c,w,'A:VALIDATE_19:'+desired,p,'PROSPECTIVE_FAMILY_VALIDATION')
            ck(rr['label']==desired,'TWO_H_VALIDATION_MISMATCH')
            ids.append(rr['id']);obs.append((p,rr['label']));observed.add(key(p))
            hs=fit(hs,obs)
        ck(len(hs)==2,'VALIDATION_SHOULD_NOT_CHEAT_H')
        family19=create_family(c,w,19,hs,obs,'COUNTEREXAMPLE_CONSTRUCTIVE_TWO_H')
        ca=fresh_proof(c,w,19,hs,family19,'ALLOW',B_ALLOW)
        cd=fresh_proof(c,w,19,hs,family19,'DENY',B_DENY)
        # Rev19: deliver one child; leave a second authorized child undelivered.
        p19=first_novel(c,B_DENY);ck(p19 is not None,'NO_REV19_NOVEL_DENY')
        ck(issue(c,w,19,hs,cd,p19,'A:REV19:DENY'),'ISSUE_19_DENY')
        ck(deliver(db,'A:REV19:DENY')['status']=='DELIVERED','DELIVERY_19')
        ck(deliver(db,'A:REV19:DENY')['status']=='ALREADY_ACKED','REPEAT_19')
        post(c,w,'A:REV19:DENY')
        p_pending=first_novel(c,B_ALLOW);ck(p_pending is not None,'PENDING_NOVEL_ALLOW')
        ck(issue(c,w,19,hs,ca,p_pending,'A:REV19:PENDING'),'PENDING_19')
        ck(c.execute("SELECT status FROM effects WHERE id='A:REV19:PENDING'").fetchone()[0]=='PENDING','PENDING_19_STATE')
        # Actual CP2 differentiator. One H is eliminated; all evidence retained.
        p=choose(hs,obs,G1);ck(p is not None and consensus(hs,p) is None,'DISAGREEMENT_PHYSICAL_POINT')
        ck(inside(p,G1),'CP2_G1')
        r,_=paid(c,w,'A:CP2:DISCRIMINATE',p,'PHYSICAL_DISPUTE_CP2',(src,cp[2]))
        obs.append((p,r['label']));ids.append(r['id'])
        remaining=fit(hs,obs);ck(len(remaining)==1,'CP2_DID_NOT_RESOLVE')
        fam20=create_family(c,w,20,remaining,obs,'PAID_CP2_FAMILY_ROTATION',family19)
        ck(c.execute("SELECT status FROM effects WHERE id='A:REV19:PENDING'").fetchone()[0]=='CANCELLED','OLD_PENDING_NOT_CANCELLED')
        ck(deliver(db,'A:REV19:PENDING')['status']=='DENIED','STALE_PENDING_DELIVERED')
        ck(not issue(c,w,19,hs,ca,p_pending,'A:STALE_19'),'STALE_PROOF_19_ACCEPTED')
        # The two prospective validations from rev19 and the new paid CP2 observation
        # already bind rev20. Never rewrite published family evidence.
        ck(fit(remaining,obs)==remaining,'REV20_SOURCE_EVIDENCE')
        ca2=fresh_proof(c,w,20,remaining,fam20,'ALLOW',B_ALLOW)
        cd2=fresh_proof(c,w,20,remaining,fam20,'DENY',B_DENY)
        p20a=first_novel(c,B_ALLOW);ck(p20a is not None,'NO_REV20_ALLOW_NOVEL')
        ck(issue(c,w,20,remaining,ca2,p20a,'A:REV20:ALLOW'),'REV20_ALLOW')
        kill=kill_after_commit(code,db,work,'A:REV20:ALLOW')
        p2=connect(db)
        try:
            ck(tuple(p2.execute('SELECT status,ack FROM effects WHERE id=?',('A:REV20:ALLOW',)).fetchone())==('PENDING',0),
               'PRE_RECONCILE')
        finally:p2.close()
        rcv=deliver(db,'A:REV20:ALLOW');ck(rcv['status']=='RECONCILED' and not rcv['effect_created'],'ACK_RECOVERY')
        ck(deliver(db,'A:REV20:ALLOW')['status']=='ALREADY_ACKED','ACK_REPEAT')
        kill['after_ack']=1
        c.execute('INSERT INTO a_crash VALUES(?,?,?,?,?,?,?)',(
            kill['id'],kill['pid'],kill['returncode'],kill['stage'],kill['pre_ack'],kill['receiver_durable'],kill['after_ack']))
        event(c,'A_REAL_KILL_AND_RECONCILE',kill['id'],kill)
        post(c,w,'A:REV20:ALLOW')
        p20d=first_novel(c,B_DENY);ck(p20d is not None,'NO_REV20_DENY_NOVEL')
        ck(issue(c,w,20,remaining,cd2,p20d,'A:REV20:DENY'),'REV20_DENY')
        ck(deliver(db,'A:REV20:DENY')['status']=='DELIVERED','REV20_DENY_DELIVERY')
        post(c,w,'A:REV20:DENY')
        def close():
            c.execute("UPDATE a_family SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
            c.execute("UPDATE a_child SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
            c.execute("UPDATE a_cert SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
            c.execute("UPDATE fences SET status='OFF' WHERE tenant='MESH_2'")
            event(c,'A_FENCE_END','MESH_2',{'reason':'END_RESEARCH_NO_FUTURE_PERMISSION'})
        atom(c,close)
        ck(not issue(c,w,20,remaining,ca2,p20a,'A:END_DENIED'),'END_CERT_REOPENED')
        ck(tuple(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone())==control_before,'CONTROL_TENANT_CHANGED')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==initial_receiver+3,'RECEIVER_INCREASE')
        ck(c.execute("SELECT count(*) FROM a_post").fetchone()[0]==3,'POST_COUNT')
        ck(dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(initial_events,))])==event_digest,
           'HISTORICAL_EVENTS_REWRITTEN')
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','FINAL_DB_INTEGRITY')
        report={'status':'PASS_LOCAL_C6A_CONSTRUCTIVE_MULTIH_CP_ROTATE_CRASH',
            'parent_sha256':PARENT_PIN,'parent_events':initial_events,'parent_event_digest':event_digest,
            'parent_control_tenant':list(control_before),'physical_origin':c.execute('SELECT count(*) FROM a_paid').fetchone()[0],
            'generated_h':len(created),'adaptive_counts_before_publish':counts,
            'family_revisions':[19,20],'family_sizes':[2,1],
            'cp_stages':{'CP1':1,'CP2':1},'physical_disagreement_cp2':True,
            'bounded_synthesis_refusal':True,'certs':c.execute('SELECT count(*) FROM a_cert').fetchone()[0],
            'novel_delivered':3,'cancelled_pending_old':1,'old_family_revoked':True,
            'real_sigkill':kill['returncode'],'ack_reconciled':True,
            'post_issue_matches':3,'http_events':len(w.http.events),'original_g1_unchanged':True,
            'limits':['PARENT_C5Z_LEDGER_COPY_NOT_OLD_PROCESS_REEXECUTED',
                      'FRESH_EPOCH_INTENTIONALLY_REESTIMATES_H_USING_NEW_PAID_EVIDENCE',
                      'TWO_FAMILIES_REV19_REV20_AND_ONLY_ONE_ACTIVE_TENANT',
                      'CP1_CP2_LIVE_CP3_ONLY_IN_HISTORICAL_PARENT',
                      'FIXED_SYNTH_OPERATOR_VOCABULARY_NOT_OPEN_ENDED',
                      'TRUSTED_LOCAL_GRAPH_AND_PRIVATE_POLICY_CERTIFIER',
                      'ONE_HOST_SEQUENTIAL_FAMILY_ROTATION_ONE_KILLED_DELIVERY_PROCESS',
                      'NO_CONCURRENT_FAMILY_CAS_RACE_IN_THIS_RUN',
                      'NO_REMOTE_ATTESTATION','NO_UNIQUE_ADVANTAGE_COMPARISON','NOT_FULL_P1']}
        (work/'REPORT_C6A.json').write_text(js(report)+'\n')
        print(js(report),flush=True)
    finally:
        if w:w.stop()
        c.close()

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
    x=a.parse_args();run(x.work,x.code)
