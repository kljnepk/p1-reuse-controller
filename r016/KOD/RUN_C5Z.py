"""C5Z: counterexample-triggered syntax construction using actual graph HTTP origin.
All legacy files and all historical parent ledger events remain immutable.
Only the generator is newly authored; graph service and local certifier are byte-identical.
"""
from __future__ import annotations
import argparse,hashlib,itertools,json,os,sqlite3,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
from RUN_C5Y import Physical,paid as _parent_paid,js,dg,sha,ck,save,atom
from COMMON_C5P import G1,AX,inside
from DELIVERY_C5S import connect,deliver,event
from PROVE_C5Y import policy,label,make,verify,points
from LEARN_C5Y import consensus as legacy_consensus
from SYNTH_C5Z import initial,fit,choose,consensus,collision,synthesize,predict,normalize_for_legacy,propose_axes,key

PARENT='P1_R070C5Z_C5Y_CREDIT_INTERACTION_CAUSAL_REPAIR_R001_20261031'
PARENT_SHA='ac2f90bc408b5fd6dd753880fb79becee811de5c2f7cee0494800f27f4cbbd4e'
ID='P1_R070C6A_C5Z_CONSTRUCTIVE_GRAMMAR_SYNTH_R001_20261031'
B_ALLOW={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
B_DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
E1={'balance':68,'credit':30,'amount':30,'vip':True}
E2={'balance':68,'credit':27,'amount':27,'vip':True}

def setup(c):
    c.executescript('''
    CREATE TABLE z_epoch(epoch TEXT PRIMARY KEY,service_sha TEXT NOT NULL,revision INT NOT NULL,old_count INT NOT NULL,generated_count INT NOT NULL,final_count INT NOT NULL,creation_reason TEXT NOT NULL);
    CREATE TABLE z_paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,receipt_json TEXT NOT NULL,receipt_sha TEXT NOT NULL,reason TEXT NOT NULL);
    CREATE TABLE z_family(epoch TEXT PRIMARY KEY,initial_models TEXT NOT NULL,created_models TEXT NOT NULL,surviving_models TEXT NOT NULL,normal_models TEXT NOT NULL,observations TEXT NOT NULL,derivation TEXT NOT NULL,sha TEXT NOT NULL);
    CREATE TABLE z_cert(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,kind TEXT NOT NULL,label TEXT NOT NULL,box TEXT NOT NULL,proof_json TEXT NOT NULL,status TEXT NOT NULL);
    CREATE TABLE z_issue(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,cert_id TEXT NOT NULL);
    CREATE TABLE z_post(id TEXT PRIMARY KEY,issue_id TEXT NOT NULL,epoch TEXT NOT NULL,label TEXT NOT NULL,receipt_sha TEXT NOT NULL,match INT NOT NULL);
    ''')

def paid(c,w,rid,p,reason):
    req=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prep,_=w.pipe.before_origin(req)
    response,wire=w.pipe.paid(req,prep)
    certs=[json.loads(s) for s in w.certs.read_text().splitlines()]
    rec=certs[response['receipt_id']-1]
    ck(rec['request']==req and rec['graph_sha256']==prep['graph_sha256'] and
       rec['final_label']==response['result'] and rec['policy_sha256']==dg(w.policy),'SOURCE_RECEIPT')
    payload={'request':req,'prepared':prep,'response':response,'origin_receipt':rec,'wire_event':wire}
    result={'id':rid,'coord':p,'label':response['result'],'policy_sha':dg(w.policy),
            'payload':payload,'receipt_sha':dg(payload)}
    c.execute('INSERT INTO z_paid VALUES(?,?,?,?,?,?,?)',(
        rid,w.epoch,js(p),result['label'],js(payload),result['receipt_sha'],reason))
    event(c,'Z_PHYSICAL_ORIGIN',rid,{'reason':reason,'label':result['label'],'receipt_sha':result['receipt_sha']})
    return result

def get_paid(c,rid):
    r=c.execute('SELECT * FROM z_paid WHERE id=?',(rid,)).fetchone()
    ck(r is not None,'UNKNOWN_PAID')
    pf=json.loads(r['receipt_json'])
    return {'id':r['id'],'coord':json.loads(r['coord']),'label':r['label'],
        'payload':pf,'policy_sha':pf['origin_receipt']['policy_sha256'],'receipt_sha':r['receipt_sha']}

def known(c):
    out=set()
    for tab in ('paid','w_paid','x_paid','y_paid','z_paid','w_issues','x_issue','y_issue','z_issue'):
        try:rows=c.execute('SELECT coord FROM '+tab)
        except sqlite3.OperationalError:continue
        for (s,) in rows:
            p=json.loads(s);out.add(tuple(p[k] for k in AX))
    return out

def source_proof(c,w,rev,models,kind,box):
    lab=label(w.policy,next(points(box)))
    ck(all(label(w.policy,p)==lab and consensus(models,p)==lab for p in points(box)),'BOX_POLICY_AND_H')
    anchor={'balance':box['balance'][0],'credit':box['credit'][0],
            'amount':box['amount'][1],'vip':True} if lab=='ALLOW' else next(points(box))
    src=paid(c,w,'Z:ANCHOR:'+kind,anchor,'RANGE_ANCHOR')
    ck(src['label']==lab,'SOURCE_LABEL')
    spec=w.pipe.p['profile_definitions']['MESH_2']
    pf=make(box,lab,models,src,spec,w.policy,w.code_sha,w.epoch,rev,PARENT_SHA)
    cid=dg(pf)
    c.execute('INSERT INTO z_cert VALUES(?,?,?,?,?,?,?,?)',(
        cid,w.epoch,rev,kind,lab,js(box),js(pf),'ACTIVE'))
    event(c,'Z_CERT_ACTIVE',kind,{'cert':cid,'source_id':src['id']})
    return cid

def issue(c,db,w,rev,models,cid,p,rid):
    row=c.execute('SELECT * FROM z_cert WHERE id=?',(cid,)).fetchone()
    f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    if row is None or row['status']!='ACTIVE' or tuple(f)!=(w.epoch,rev,'ACTIVE'):
        event(c,'Z_ISSUE_DENIED',rid,{'reason':'STALE_OR_OFF'});return False
    pf=json.loads(row['proof_json']);src=get_paid(c,pf['source_id'])
    verify(pf,w.code/'SERVICE_C5Y.py',models,src,
        w.pipe.p['profile_definitions']['MESH_2'],w.epoch,rev,PARENT_SHA)
    ck(dg(pf)==cid and inside(p,pf['box']) and consensus(models,p)==pf['label'],'PROOF_AND_CONSENSUS')
    if tuple(p[k] for k in AX) in known(c):
        event(c,'Z_ISSUE_DENIED',rid,{'reason':'SEMANTICALLY_OLD'});return False
    req=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prep,_=w.pipe.before_origin(req)
    ck(prep['request']==req and prep['opaque_payload']==p,'PREPARED')
    def txn():
        f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(tuple(f)==(w.epoch,rev,'ACTIVE'),'STALE_CAS')
        ck(c.execute('SELECT status FROM z_cert WHERE id=?',(cid,)).fetchone()['status']=='ACTIVE','REVOKED_CERT')
        c.execute('INSERT INTO z_issue VALUES(?,?,?,?,?,?)',(rid,w.epoch,rev,js(p),pf['label'],cid))
        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',(
            rid,'MESH_2',w.epoch,rev,cid,js(p),pf['label'],'PENDING',0,dg(models)))
        c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'C5Z_CONSTRUCTIVE_PROOF',cid))
        event(c,'Z_CERTIFIED_ISSUE',rid,{'label':pf['label'],'cert':cid,'prepared_sha':dg(prep)})
    atom(c,txn)
    ck(deliver(db,rid)['status']=='DELIVERED','DELIVER_FAILURE')
    ck(deliver(db,rid)['status']=='ALREADY_ACKED','DEDUP_FAILURE')
    return True

def post(c,w,rid):
    row=c.execute('SELECT * FROM z_issue WHERE id=?',(rid,)).fetchone()
    ck(row is not None,'POST_NOT_ISSUED')
    src=paid(c,w,'Z:POST:'+rid,json.loads(row['coord']),'POST_ISSUE')
    ck(src['label']==row['label'],'POST_LABEL_MISMATCH')
    c.execute('INSERT INTO z_post VALUES(?,?,?,?,?,?)',(
        src['id'],rid,w.epoch,src['label'],src['receipt_sha'],1))
    event(c,'Z_POST_MATCH',rid,{'paid_id':src['id']})

def run(work,code):
    work=Path(work);code=Path(code);db=work/'LIVE.sqlite';c=connect(db)
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','PARENT_SQLITE')
    f=c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(tuple(f)==(17,'OFF'),'PARENT_FENCE_NOT_OFF')
    initial_events=c.execute('SELECT count(*) FROM events').fetchone()[0]
    initial_receivers=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    initial_sha=dg([list(r) for r in c.execute('SELECT * FROM events ORDER BY seq')])
    setup(c);w=None
    try:
        w=Physical(code,work/'SYNTH_SESSION')
        first=paid(c,w,'Z:E1',E1,'E1_PHYSICAL_SOURCE')
        diag=sqlite3.connect(work/'SYNTH_WRONG_RECEIVER.sqlite')
        try:
            diag.execute('CREATE TABLE wrong(id TEXT PRIMARY KEY,coord TEXT NOT NULL,consumed TEXT NOT NULL,reference TEXT)')
            diag.execute('INSERT INTO wrong VALUES(?,?,?,NULL)',('Z:E2_WRONG',js(E2),first['label']))
            diag.commit()
        finally:diag.close()
        event(c,'Z_WRONG_DIAGNOSTIC_CONSUMED','Z:E2_WRONG',{'isolated':True,'label':first['label']})
        second=paid(c,w,'Z:E2',E2,'E2_REFERENCE')
        diag=sqlite3.connect(work/'SYNTH_WRONG_RECEIVER.sqlite')
        try:diag.execute('UPDATE wrong SET reference=? WHERE id=?',(second['label'],'Z:E2_WRONG'));diag.commit()
        finally:diag.close()
        observations=[(E1,first['label']),(E2,second['label'])]
        ck(first['label']=='ALLOW' and second['label']=='DENY','CONTRAST_NOT_CONFIRMED')
        old_models=initial(G1)
        ck(not fit(old_models,observations) and collision(observations) is not None,'OLD_GRAMMAR_NOT_FALSIFIED')
        models,derivation=synthesize(observations,G1)
        ck(models and set(derivation['axes'])=={'credit','amount'},'NO_NEW_OPERATORS')
        created=models[:];ids=['Z:E1','Z:E2'];counts=[len(models)]
        event(c,'Z_GRAMMAR_CREATED','MESH_2',{'from':'PAID_CONTRAST','axes':derivation['axes'],'created':len(models)})
        for i in range(24):
            point=choose(models,observations,G1)
            if point is None:break
            src=paid(c,w,f'Z:PROBE:{i}',point,'ADAPTIVE_DISCRIMINATOR')
            ids.append(src['id']);observations.append((point,src['label']))
            models=fit(models,observations)
            ck(models,'SYNTH_FAMILY_EMPTY')
            counts.append(len(models))
        ck(choose(models,observations,G1) is None,'BUDGET_EXHAUSTED')
        ck(len(models)==1,'NOT_UNIQUE')
        terminal=normalize_for_legacy(models[0])
        ck(terminal is not None,'UNSUPPORTED_TERMINAL_OPERATOR')
        legacy=[terminal]
        # Prospective paid validation: selected without inspecting policy or true thresholds.
        observed={key(p) for p,_ in observations}
        validations=[]
        for desired in ('ALLOW','DENY'):
            p=next((p for p in points(G1) if key(p) not in observed
                    and consensus(models,p)==desired and key(p) not in known(c)),None)
            ck(p is not None,'NO_VALIDATION_POINT')
            src=paid(c,w,'Z:VALIDATE:'+desired,p,'PROSPECTIVE_VALIDATION')
            ck(src['label']==desired,'PROSPECTIVE_VALIDATION_MISMATCH')
            observed.add(key(p));validations.append(src['id'])
        rev=18
        c.execute('INSERT INTO z_family VALUES(?,?,?,?,?,?,?,?)',(
            w.epoch,js(old_models),js(created),js(models),js(legacy),js(ids+validations),js(derivation),dg(models)))
        c.execute('INSERT INTO z_epoch VALUES(?,?,?,?,?,?,?)',(
            w.epoch,w.code_sha,rev,len(old_models),len(created),len(models),'PAID_CONTRAST_NOT_POLICY_CODE'))
        def activate():
            ck(tuple(c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone())==(17,'OFF'),'NOT_FROM_PARENT_OFF')
            c.execute('UPDATE fences SET epoch=?,revision=?,status=?,worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant=?',
                (w.epoch,rev,'ACTIVE',w.code_sha,w.code_sha,dg(legacy),dg(derivation),'MESH_2'))
            event(c,'Z_REPAIR_ACTIVATED','MESH_2',{'rev':rev,'source':'GENERATED_GRAMMAR','count':len(models),'validation':validations})
        atom(c,activate)
        ca=source_proof(c,w,rev,legacy,'ALLOW',B_ALLOW)
        cd=source_proof(c,w,rev,legacy,'DENY',B_DENY)
        for tag,cid,box in (('ALLOW',ca,B_ALLOW),('DENY',cd,B_DENY)):
            seen=known(c)
            p=next((p for p in points(box) if key(p) not in seen),None)
            ck(p is not None,'NO_NEW_SEMANTIC_'+tag)
            rid='Z:ISSUE:'+tag
            ck(issue(c,db,w,rev,legacy,cid,p,rid),'ISSUE_FAILED_'+tag)
            post(c,w,rid)
        def close():
            c.execute("UPDATE z_cert SET status='REVOKED' WHERE epoch=?",(w.epoch,))
            c.execute("UPDATE fences SET status='OFF' WHERE tenant='MESH_2'")
            event(c,'Z_REVOKED','MESH_2',{'reason':'END_CONTROLLED_EXPERIMENT'})
        atom(c,close)
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==initial_receivers+2,'RECEIVER_COUNT')
        ck(c.execute("SELECT status FROM fences WHERE tenant='MESH_2'").fetchone()[0]=='OFF','END_FENCE')
        report={'status':'PASS_LOCAL_C5Z_COUNTEREXAMPLE_CONSTRUCTIVE_GRAMMAR',
           'parent_sha256':PARENT_SHA,'original_events':initial_events,'original_event_sha256':initial_sha,
           'initial_family':len(old_models),'initial_family_survivors':0,
           'generated_axes':derivation['axes'],'generated_models':len(created),
           'adaptive_models':counts,'terminal_model':models[0],'paid_adaptive':len(counts)-1,
           'paid_validations':len(validations),'real_http_origins':c.execute('SELECT count(*) FROM z_paid').fetchone()[0],
           'novel_certified_issues':2,'post_checks':2,'new_receiver_effects':2,
           'new_grammar_determined_by_collision':True,
           'limits':['FIXED_OPERATOR_VOCABULARY_NOT_ARBITRARY_PROGRAM_SYNTHESIS',
             'TRUSTED_LOCAL_PINNED_PRIVATE_POLICY_CERTIFIER','ONE_SEQUENTIAL_HOST_SESSION',
             'NO_REMOTE_ATTESTATION','PARENT_NATIVE_HISTORY_COPIED_NOT_REEXECUTED',
             'PROOF_ONLY_FOR_BOUNDED_G1','NOT_FULL_P1','NO_UNIQUE_ADVANTAGE_BASELINE']}
        save(work/'REPORT_C5Z.json',report)
        print(js(report),flush=True)
    finally:
        if w:w.stop()
        c.close()

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
    args=a.parse_args();run(args.work,args.code)
