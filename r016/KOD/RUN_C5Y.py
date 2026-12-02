"""C5Y: real graph HTTP origin, same-sum falsification of restricted H,
controlled grammar expansion, new proof-certified semantically novel reuse.
Parent C5X ledger is copied, not replayed. Trusted proof source is distinct
from learner. Explicitly not full P1 or a general unknown-program guarantee.
"""
from __future__ import annotations
import argparse,hashlib,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
from RUN_M3B import HTTP,Pipeline
from COMMON_C5P import G1,AX,inside
from DELIVERY_C5S import connect,deliver,event
from LEARN_C5Y import old_h,new_h,fit,choose,pred,consensus
from PROVE_C5Y import policy,label,make,verify,points

PARENT='P1_R070C5Y_C5X_PERSISTENT_POLICY_IDENTIFIABILITY_R001_20261031'
PARENT_SHA='12e698316ad7b5577cc85eac10b3e0c22b661d01b2e2746c99506491a3bf5458'
ID='P1_R070C5Z_C5Y_CREDIT_INTERACTION_CAUSAL_REPAIR_R001_20261031'
B_ALLOW={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
B_DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
E1={'balance':68,'credit':30,'amount':30,'vip':True}
E2={'balance':68,'credit':27,'amount':27,'vip':True}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(v,w):
    if not v:raise RuntimeError('STOP_C5Y_'+w)
def save(path,obj):
    with Path(path).open('x',encoding='utf-8') as f:
        f.write(json.dumps(obj,indent=2,sort_keys=True)+'\n');f.flush();os.fsync(f.fileno())
def atom(c,fn):
    c.execute('BEGIN IMMEDIATE')
    try:v=fn();c.execute('COMMIT');return v
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise

def setup(c):
    c.executescript('''
    CREATE TABLE y_epoch(epoch TEXT PRIMARY KEY,code_sha TEXT NOT NULL,policy_sha TEXT NOT NULL,mode TEXT NOT NULL,revision INTEGER NOT NULL,initial_old INT,initial_new INT,final_h INT);
    CREATE TABLE y_paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,receipt_json TEXT NOT NULL,receipt_sha TEXT NOT NULL,reason TEXT NOT NULL);
    CREATE TABLE y_family(epoch TEXT PRIMARY KEY,old_models_json TEXT NOT NULL,expanded_models_json TEXT NOT NULL,paid_ids_json TEXT NOT NULL,old_empty INT NOT NULL,model_sha TEXT NOT NULL);
    CREATE TABLE y_cert(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,kind TEXT NOT NULL,label TEXT NOT NULL,box TEXT NOT NULL,proof_json TEXT NOT NULL,status TEXT NOT NULL);
    CREATE TABLE y_issue(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,cert_id TEXT NOT NULL);
    CREATE TABLE y_post(id TEXT PRIMARY KEY,issue_id TEXT NOT NULL,epoch TEXT NOT NULL,label TEXT NOT NULL,receipt_sha TEXT NOT NULL,match INT NOT NULL);
    ''')

def prior(c):
    found=set()
    for table in ('paid','effects','w_paid','w_issues','x_paid','x_issue','y_paid','y_issue'):
        for (s,) in c.execute('SELECT coord FROM '+table):
            q=json.loads(s);found.add(tuple(q[k] for k in AX))
    return found

class Physical:
    def __init__(self,code,root):
        root=Path(root);root.mkdir(exist_ok=False,parents=True)
        self.code=Path(code);self.root=root;self.mode='CREDIT_INTERACTION'
        self.log=(root/'SERVICE.log').open('xb');self.ready=root/'READY.json';self.certs=root/'ORIGIN_CERTIFICATES.jsonl'
        self.code_sha=sha((self.code/'SERVICE_C5Y.py').read_bytes())
        cmd=[sys.executable,'-I','-B','-S',str(self.code/'SERVICE_C5Y.py'),
             '--native-src',str(self.code/'native_src'),
             '--protocol',str(self.code/'INPUTS/PROTOCOL_M3B.json'),
             '--certificates',str(self.certs),'--ready',str(self.ready),'--mode',self.mode]
        self.proc=subprocess.Popen(cmd,cwd=str(code),stdout=self.log,stderr=subprocess.STDOUT)
        stop=time.monotonic()+35
        while not self.ready.exists():
            ck(self.proc.poll() is None and time.monotonic()<stop,'SERVICE_NOT_READY')
            time.sleep(.05)
        ready=json.loads(self.ready.read_text())
        ck(ready['service_pid']==self.proc.pid and ready['service_sha256']==self.code_sha
           and ready['trust']=='LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION','SERVICE_LAUNCH')
        self.epoch=dg({'nonce':ready['session_nonce'],'code':self.code_sha,'mode':self.mode})
        self.policy=policy(self.code/'SERVICE_C5Y.py',self.code_sha)
        self.http=HTTP(ready)
        self.pipe=Pipeline(self.http,json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text()),ready)
        self.pipe.info['certificates_path']=self.certs
        self.closed=False
    def stop(self):
        if self.closed:return
        self.closed=True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        self.log.close()
        with (self.root/'HTTP.jsonl').open('x') as f:
            for row in self.http.events:f.write(js(row)+'\n')
        save(self.root/'END.json',{'epoch':self.epoch,'mode':self.mode,'service_pid':self.proc.pid,
            'code_sha':self.code_sha,'exit':self.proc.returncode,'events':len(self.http.events)})

def paid(c,w,rid,p,reason):
    req=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prep,_=w.pipe.before_origin(req)
    response,wire=w.pipe.paid(req,prep)
    recs=[json.loads(x) for x in w.certs.read_text().splitlines()]
    rec=recs[response['receipt_id']-1]
    ck(rec['request']==req and rec['graph_sha256']==prep['graph_sha256'] and
       rec['final_label']==response['result'] and rec['policy_sha256']==dg(w.policy),'TRUSTED_SOURCE_RECEIPT')
    payload={'request':req,'prepared':prep,'response':response,'origin_receipt':rec,'wire_event':wire}
    src={'id':rid,'coord':p,'label':response['result'],'policy_sha':dg(w.policy),
         'payload':payload,'receipt_sha':dg(payload)}
    c.execute('INSERT INTO y_paid VALUES(?,?,?,?,?,?,?)',(
        rid,w.epoch,js(p),src['label'],js(payload),src['receipt_sha'],reason))
    event(c,'Y_PHYSICAL_ORIGIN',rid,{'reason':reason,'label':src['label'],'receipt_sha':src['receipt_sha']})
    return src

def get_paid(c,rid):
    r=c.execute('SELECT * FROM y_paid WHERE id=?',(rid,)).fetchone();ck(r is not None,'PAID_NOT_FOUND')
    return {'id':r['id'],'coord':json.loads(r['coord']),'label':r['label'],
        'payload':json.loads(r['receipt_json']),'policy_sha':json.loads(r['receipt_json'])['origin_receipt']['policy_sha256'],
        'receipt_sha':r['receipt_sha']}

def proof(c,w,rev,hs,kind,box):
    y=label(w.policy,next(points(box)))
    ck(all(label(w.policy,q)==y and consensus(hs,q)==y for q in points(box)),'BOX_NOT_H_AND_POLICY_UNIFORM')
    if y=='ALLOW':anchor={'balance':box['balance'][0],'credit':box['credit'][0],
                           'amount':box['amount'][1],'vip':True}
    else:anchor=next(points(box))
    src=paid(c,w,'Y:SOURCE:'+kind,anchor,'PROOF_SOURCE')
    ck(src['label']==y,'SOURCE_LABEL')
    spec=w.pipe.p['profile_definitions']['MESH_2']
    pf=make(box,y,hs,src,spec,w.policy,w.code_sha,w.epoch,rev,PARENT_SHA)
    certid=dg(pf)
    c.execute('INSERT INTO y_cert VALUES(?,?,?,?,?,?,?,?)',(
        certid,w.epoch,rev,kind,y,js(box),js(pf),'ACTIVE'))
    event(c,'Y_CERT_ACTIVE',kind,{'cert_id':certid,'source_id':src['id']})
    return certid

def issue(c,db,w,rev,hs,certid,point,rid):
    cert=c.execute('SELECT * FROM y_cert WHERE id=?',(certid,)).fetchone()
    f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    if not cert or cert['status']!='ACTIVE' or tuple(f)!=(w.epoch,rev,'ACTIVE'):
        event(c,'Y_DENY',rid,{'reason':'STALE_OR_OFF'});return 'DENIED'
    pf=json.loads(cert['proof_json']);src=get_paid(c,pf['source_id']);spec=w.pipe.p['profile_definitions']['MESH_2']
    verify(pf,w.code/'SERVICE_C5Y.py',hs,src,spec,w.epoch,rev,PARENT_SHA)
    ck(dg(pf)==certid and inside(point,pf['box']) and consensus(hs,point)==pf['label'],'ISSUE_BIND')
    if tuple(point[k] for k in AX) in prior(c):
        event(c,'Y_DENY',rid,{'reason':'NOT_SEMANTICALLY_NEW'});return 'DENIED'
    req=w.pipe.request('MESH_2',rid,tuple(point[k] for k in (*AX,'vip')))
    prep,_=w.pipe.before_origin(req)
    ck(prep['request']==req and prep['opaque_payload']==point,'PREPARED_BIND')
    def commit():
        f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(tuple(f)==(w.epoch,rev,'ACTIVE'),'CAS_FENCE')
        ck(c.execute('SELECT status FROM y_cert WHERE id=?',(certid,)).fetchone()['status']=='ACTIVE','CERT_NOT_ACTIVE')
        c.execute('INSERT INTO y_issue VALUES(?,?,?,?,?,?)',(rid,w.epoch,rev,js(point),pf['label'],certid))
        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
            (rid,'MESH_2',w.epoch,rev,certid,js(point),pf['label'],'PENDING',0,dg(hs)))
        c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'C5Y_TRUSTED_RANGE',certid))
        event(c,'Y_CERTIFIED_ISSUE',rid,{'epoch':w.epoch,'label':pf['label'],'cert':certid,'prepared_sha':dg(prep)})
    atom(c,commit)
    ck(deliver(db,rid)['status']=='DELIVERED','DELIVERED')
    ck(deliver(db,rid)['status']=='ALREADY_ACKED','DEDUP_ACK')
    return 'ISSUED'

def check(c,w,rev,rid):
    r=c.execute('SELECT * FROM y_issue WHERE id=?',(rid,)).fetchone();ck(r is not None,'POST_NO_ISSUE')
    src=paid(c,w,'Y:POST:'+rid,json.loads(r['coord']),'POST_ISSUE')
    ck(src['label']==r['label'],'POST_MISMATCH')
    c.execute('INSERT INTO y_post VALUES(?,?,?,?,?,?)',('Y:POST:'+rid,rid,w.epoch,src['label'],src['receipt_sha'],1))
    event(c,'Y_POST_MATCH',rid,{'post_source':src['id']})

def run(work,code):
    work=Path(work);code=Path(code);db=work/'LIVE.sqlite';c=connect(db)
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','PARENT_DB')
    f=c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(tuple(f)==(16,'OFF'),'PARENT_FENCE')
    before=c.execute('SELECT COUNT(*) FROM receiver').fetchone()[0]
    prefix=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    pre_digest=dg([list(r) for r in c.execute('SELECT * FROM events ORDER BY seq')]);setup(c)
    w=None
    try:
        w=Physical(code,work/'INTERACTION')
        seed1=paid(c,w,'Y:E1',E1,'SOURCE_E1')
        # Physical diagnostic wrong consumption: separate durable SQLite receiver,
        # committed BEFORE correct E2 origin is asked. Never production delivery.
        dc=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite')
        try:
            dc.execute('CREATE TABLE y_wrong(id TEXT PRIMARY KEY,e2coord TEXT NOT NULL,used_label TEXT NOT NULL,action TEXT NOT NULL,reference_label TEXT)')
            dc.execute('INSERT INTO y_wrong VALUES(?,?,?,?,?)',('Y:E2_WRONG',js(E2),seed1['label'],'PERMIT',None))
            dc.commit()
        finally:dc.close()
        event(c,'Y_DIAGNOSTIC_WRONG_CONSUMED','Y:E2_WRONG',{'consumed_label':seed1['label'],'coord':E2,'isolated':True})
        seed2=paid(c,w,'Y:E2',E2,'SOURCE_E2_MATCHED_SUM')
        dc=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite')
        try:
            dc.execute('UPDATE y_wrong SET reference_label=? WHERE id=?',(seed2['label'],'Y:E2_WRONG'))
            dc.commit()
        finally:dc.close()
        ck(seed1['label']=='ALLOW' and seed2['label']=='DENY' and
           E1['balance']+E1['credit']-E1['amount']==E2['balance']+E2['credit']-E2['amount'],
           'CAUSAL_MISSPECIFIED_SEED')
        observations=[(E1,seed1['label']),(E2,seed2['label'])]
        old_survivors=fit(old_h(),observations)
        ck(not old_survivors,'OLD_H_NOT_FALSIFIED')
        event(c,'Y_MODEL_MISSPECIFIED','Y:E2',{'old_family':len(old_h()),'surviving':0,
               'equal_balance_and_sum':True,'credit_delta':E1['credit']-E2['credit']})
        hs=fit(new_h(),observations)
        ck(hs,'NEW_H_EMPTY')
        counts=[len(hs)];paid_ids=['Y:E1','Y:E2']
        for i in range(25):
            q=choose(hs,observations)
            if q is None:break
            src=paid(c,w,'Y:PROBE:'+str(i),q,'ADAPTIVE_NEW_H')
            paid_ids.append(src['id']);observations.append((q,src['label']))
            hs=fit(hs,observations)
            ck(hs,'H_COLLAPSED')
            counts.append(len(hs))
        ck(choose(hs,observations) is None,'PROBE_BUDGET_INSUFFICIENT')
        # Validation for the recovered hypothesis family on real held-aside states.
        validation=[]
        used={tuple(q[k] for k in AX) for q,_ in observations}
        for desired in ('ALLOW','DENY'):
            q=next((q for q in points(G1) if tuple(q[k] for k in AX) not in used and
                    consensus(hs,q)==desired and label(w.policy,q)==desired),None)
            ck(q is not None,'VALIDATION_NOT_FOUND')
            src=paid(c,w,'Y:VALIDATE:'+desired,q,'PROSPECTIVE_VALIDATION')
            ck(src['label']==desired,'VALIDATION_LABEL')
            validation.append(src['id']);used.add(tuple(q[k] for k in AX))
        rev=17
        fam={'epoch':w.epoch,'revision':rev,'hs':hs,'obs_ids':paid_ids,'validation':validation}
        c.execute('INSERT INTO y_family VALUES(?,?,?,?,?,?)',(
             w.epoch,js(old_survivors),js(hs),js(paid_ids+validation),1,dg(hs)))
        c.execute('INSERT INTO y_epoch VALUES(?,?,?,?,?,?,?,?)',(
             w.epoch,w.code_sha,dg(w.policy),w.mode,rev,len(old_h()),len(new_h()),len(hs)))
        atom(c,lambda:(c.execute('UPDATE fences SET epoch=?,revision=?,status=?,worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant=?',
                        (w.epoch,rev,'ACTIVE',w.code_sha,w.code_sha,dg(hs),dg(fam),'MESH_2')),
                        event(c,'Y_REPAIR_ACTIVATED','MESH_2',{'rev':rev,'H_count':len(hs),'old_H_empty':True})))
        ca=proof(c,w,rev,hs,'ALLOW',B_ALLOW)
        cd=proof(c,w,rev,hs,'DENY',B_DENY)
        for tag,cert,box in [('ALLOW',ca,B_ALLOW),('DENY',cd,B_DENY)]:
            known=prior(c)
            p=next((p for p in points(box) if tuple(p[k] for k in AX) not in known),None)
            ck(p is not None,'NO_NOVEL_POINT_'+tag)
            rid='Y:ISSUE:'+tag
            ck(issue(c,db,w,rev,hs,cert,p,rid)=='ISSUED','ISSUE_'+tag)
            check(c,w,rev,rid)
        # No restored old-family authorization and no ability to reuse stale cert.
        def terminate():
            c.execute('UPDATE y_cert SET status=\'REVOKED\' WHERE epoch=?',(w.epoch,))
            c.execute("UPDATE fences SET status='OFF' WHERE tenant='MESH_2'")
            event(c,'Y_REVOKED','MESH_2',{'reason':'END_OF_CONTROLLED_EXPERIMENT'})
        atom(c,terminate)
        f=c.execute("SELECT status FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(f['status']=='OFF' and c.execute('SELECT count(*) FROM receiver').fetchone()[0]==before+2,'FINAL_FENCE_AND_DELIVERIES')
        report={'status':'PASS_LOCAL_C5Y_INTERACTION_MISSPECIFICATION_AND_REPAIR',
             'parent_sha256':PARENT_SHA,'parent_events_count':prefix,
             'parent_events_hash':pre_digest,'parent_history_mutated':False,
             'diagnostic_wrong_consumptions':1,'old_H_initial':len(old_h()),'old_H_after_equal_sum_E1E2':len(old_survivors),
             'new_H_initial':len(new_h()),'new_H_surviving':len(hs), 'probe_counts':counts,
             'new_real_http_origin_calls':c.execute('SELECT count(*) FROM y_paid').fetchone()[0],
             'adaptive_new_H_probes':len(counts)-1,'fresh_paid_validations':2,
             'certified_semantic_novel_issues':2,'post_issue_real_origin_matches':2,
             'receiver_effects_total':before+2,'original_G1_preserved':True,
             'limits':['NEW_EXTENDED_H_LANGUAGE_SPECIFIED_A_PRIORI_AFTER_C5X',
             'TRUSTED_LOCAL_GRAPH_AND_PRIVATE_POLICY_FOR_CERTIFICATION',
             'NEITHER_GENERAL_GRAMMAR_SYNTHESIS_NOR_REMOTE_ATTESTATION',
             'PARENT_C5X_LEDGER_COPIED_NOT_OLD_ORIGIN_REEXECUTED',
             'ONE_NEW_ORIGIN_SESSION_SINGLE_HOST_SEQUENTIAL','NOT_FULL_P1','NO_UNIQUE_ADVANTAGE_CLAIM']}
        save(work/'REPORT_C5Y.json',report)
        print(js(report),flush=True)
    finally:
        if w:w.stop()
        c.close()

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
    x=a.parse_args();run(x.work,x.code)
