"""C5X R001: persistent changed graph origin, paid H discovery, conditional new certificates.
Extends the VERIFIED C5W native ledger snapshot; DOES NOT reexecute C5W or
pretend inherited worker is still alive. In each NEW epoch, private policy
stays changed for the WHOLE session: two distinct independent cases.
Learner only consumes actual paid outcomes, no private policy imports.
"""
from __future__ import annotations
import argparse,hashlib,itertools,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from RUN_M3B import HTTP,Pipeline
from COMMON_C5P import G1,AX,inside,graph,flow_ok
from DELIVERY_C5S import connect,deliver,event
from LEARN_C5X import candidates,choose,fit,predict,classification,signatures
from PROVE_C5X import local_policy,policy_label,proof as build_proof,verify as verify_proof,region_points

PARENT='P1_R070C5X_C5W_LATE_ORIGIN_DRIFT_RECOVERY_R001_20261031'
PARENT_SHA='c34583a0ab05c315a156dd7099a8fd226271ceb68aa9b74109205ddde94be579'
ID='P1_R070C5Y_C5X_PERSISTENT_POLICY_IDENTIFIABILITY_R001_20261031'
ALLOW_BOX={'balance':[69,70],'credit':[28,30],'amount':[27,28],'vip':True}
DENY_BOX={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(cond,msg):
    if not cond:raise RuntimeError('STOP_C5X_'+msg)
def write_new(path,obj):
    with Path(path).open('x',encoding='utf-8') as f:
        json.dump(obj,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
def atom(c,fn):
    c.execute('BEGIN IMMEDIATE')
    try:
        value=fn();c.execute('COMMIT');return value
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise

def setup(c):
    c.executescript('''
      CREATE TABLE x_episode(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        trust_mode TEXT NOT NULL,service_sha TEXT NOT NULL,policy_sha TEXT NOT NULL,
        initial_h INT NOT NULL,remaining_h INT NOT NULL,identification TEXT NOT NULL,
        all_policy_unchanged INT NOT NULL);
      CREATE TABLE x_paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,
        receipt_json TEXT NOT NULL,receipt_sha TEXT NOT NULL,policy_sha TEXT NOT NULL,
        seq INT NOT NULL,service_sha TEXT NOT NULL,reason TEXT NOT NULL);
      CREATE TABLE x_family(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        models_json TEXT NOT NULL,observations_json TEXT NOT NULL,model_sha TEXT NOT NULL,
        status TEXT NOT NULL);
      CREATE TABLE x_cert(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        label TEXT NOT NULL,region TEXT NOT NULL,proof_json TEXT NOT NULL,status TEXT NOT NULL);
      CREATE TABLE x_issue(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        coord TEXT NOT NULL,cert_id TEXT NOT NULL,label TEXT NOT NULL,proof_sha TEXT NOT NULL);
      CREATE TABLE x_post(id TEXT PRIMARY KEY,issue_id TEXT NOT NULL,epoch TEXT NOT NULL,
        observed TEXT NOT NULL,expected TEXT NOT NULL,receipt_sha TEXT NOT NULL,match INT NOT NULL);
      CREATE TABLE x_guard(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        status TEXT NOT NULL,model_sha TEXT NOT NULL,certs_json TEXT NOT NULL,
        policy_sha TEXT NOT NULL);
    ''')

def prior(c):
    seen=set()
    for table in ('paid','effects','w_paid','w_issues','x_paid','x_issue'):
        for (raw,) in c.execute('SELECT coord FROM '+table):
            q=json.loads(raw);seen.add(tuple(q[k] for k in AX))
    return seen

def novel(c,region,count=1):
    known=prior(c);items=[]
    for p in region_points(region):
        key=tuple(p[k] for k in AX)
        if key not in known:items.append(p);known.add(key)
        if len(items)==count:break
    ck(len(items)==count,'NO_SEMANTICALLY_NOVEL_POINTS')
    return items

class PhysicalServiceX:
    def __init__(self,code,root,mode):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=False)
        self.code=Path(code);self.mode=mode
        self.log=(self.root/'SERVICE.log').open('xb')
        self.ready=self.root/'READY.json';self.certs=self.root/'ORIGIN_CERTIFICATES.jsonl'
        self.service_sha=sha((self.code/'SERVICE_C5X.py').read_bytes())
        cmd=[sys.executable,'-I','-B','-S',str(self.code/'SERVICE_C5X.py'),
             '--native-src',str(self.code/'native_src'),
             '--protocol',str(self.code/'INPUTS/PROTOCOL_M3B.json'),
             '--certificates',str(self.certs),'--ready',str(self.ready),'--mode',mode]
        self.proc=subprocess.Popen(cmd,cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
        until=time.monotonic()+35
        while not self.ready.exists():
            ck(self.proc.poll() is None and time.monotonic()<until,'SERVICE_BOOT');time.sleep(.05)
        info=json.loads(self.ready.read_text())
        ck(info['service_pid']==self.proc.pid and info['service_sha256']==self.service_sha and
           info['policy_identity']=='PRIVATE_NOT_EXPOSED_TO_LEARNER' and
           info['trust']=='LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION','TRUSTED_LAUNCH_PIN')
        self.epoch=dg({'nonce':info['session_nonce'],'pin':self.service_sha,'mode':mode})
        self.policy=local_policy(self.code/'SERVICE_C5X.py',mode,self.service_sha)
        self.http=HTTP(info)
        self.pipe=Pipeline(self.http,json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text()),info)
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
        with (self.root/'HTTP.jsonl').open('x',encoding='utf-8') as f:
            for row in self.http.events:f.write(js(row)+'\n')
        write_new(self.root/'END.json',{'epoch':self.epoch,'mode':self.mode,
             'service_pid':self.proc.pid,'service_sha':self.service_sha,
             'exit':self.proc.returncode,'wire_events':len(self.http.events),
             'local_trusted_launched_mode':self.mode})

def paid(c,w,rid,p,reason):
    request=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prepared,_=w.pipe.before_origin(request)
    response,wire=w.pipe.paid(request,prepared)
    receipts=[json.loads(s) for s in w.certs.read_text().splitlines()]
    rec=receipts[response['receipt_id']-1]
    ck(rec['request']==request and rec['graph_sha256']==prepared['graph_sha256'] and
       rec['final_label']==response['result'] and rec['policy_sha256']==dg(w.policy),
       'PAID_TRUSTED_NATIVE_RECEIPT')
    src={'id':rid,'coord':p,'label':response['result'],'epoch':w.epoch,
         'policy_sha':rec['policy_sha256'],'payload':{
         'request':request,'prepared':prepared,'response':response,'origin_receipt':rec,'wire_event':wire}}
    src['receipt_sha']=dg(src['payload'])
    c.execute('INSERT INTO x_paid VALUES(?,?,?,?,?,?,?,?,?,?)',(
       rid,w.epoch,js(p),src['label'],js(src['payload']),src['receipt_sha'],
       rec['policy_sha256'],wire['seq'],w.service_sha,reason))
    event(c,'X_PAID_ORIGIN',rid,{'mode':w.mode,'epoch':w.epoch,'label':src['label'],
                                 'reason':reason,'receipt_sha':src['receipt_sha']})
    return src

def arm(c,w,rev,hs,certs,source):
    modelsha=dg(hs)
    def commit():
        prior_f=c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(prior_f and prior_f['status']=='OFF' and prior_f['revision']==rev-1,'ARM_EXPECTED_PARENT')
        c.execute("UPDATE fences SET epoch=?,revision=?,status='ACTIVE',worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant='MESH_2'",
                  (w.epoch,rev,w.service_sha,w.service_sha,modelsha,dg(certs)))
        c.execute('INSERT INTO x_guard VALUES(?,?,?,?,?,?,?)',
                  (w.mode,w.epoch,rev,'ACTIVE',modelsha,js(certs),dg(w.policy)))
        event(c,'X_ACTIVE_RECERTIFIED',w.mode,{'epoch':w.epoch,'revision':rev,
            'H_count':len(hs),'certs':certs,'paid_source':source})
    atom(c,commit)

def issue(c,db,w,rev,hs,cert_id,p,rid):
    row=c.execute('SELECT * FROM x_cert WHERE id=?',(cert_id,)).fetchone()
    fence=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    guard=c.execute('SELECT * FROM x_guard WHERE id=?',(w.mode,)).fetchone()
    if not row or row['status']!='ACTIVE' or not fence or tuple(fence)!=(w.epoch,rev,'ACTIVE') or not guard or guard['status']!='ACTIVE':
        event(c,'X_ISSUE_DENIED',rid,{'reason':'OFF_OR_STALE'});return 'DENIED'
    pf=json.loads(row['proof_json']);from PROVE_C5X import verify
    srcrow=c.execute('SELECT * FROM x_paid WHERE id=?',(pf['paid_source_id'],)).fetchone()
    ck(srcrow is not None,'SOURCE_MISSING')
    src={'id':srcrow['id'],'coord':json.loads(srcrow['coord']),'label':srcrow['label'],
         'policy_sha':srcrow['policy_sha'],'payload':json.loads(srcrow['receipt_json']),
         'receipt_sha':srcrow['receipt_sha']}
    spec=w.pipe.p['profile_definitions']['MESH_2']
    verify(pf,w.code/'SERVICE_C5X.py',hs,src,spec,PARENT_SHA)
    ck(dg(pf)==cert_id and pf['epoch']==w.epoch and pf['revision']==rev and
       pf['policy_sha256']==dg(w.policy) and
       guard['policy_sha']==dg(w.policy) and guard['model_sha']==dg(hs) and
       cert_id in json.loads(guard['certs_json']),'PROOF_GATE_BIND')
    if not inside(p,pf['region']) or not inside(p,G1) or any(predict(h,p)!=pf['label'] for h in hs):
        event(c,'X_ISSUE_DENIED',rid,{'reason':'OUTSIDE_OR_NO_H_CONSENSUS'});return 'DENIED'
    if tuple(p[k] for k in AX) in prior(c):
        event(c,'X_ISSUE_DENIED',rid,{'reason':'ALREADY_OBSERVED_SEMANTICS'});return 'DENIED'
    request=w.pipe.request('MESH_2',rid,tuple(p[k] for k in (*AX,'vip')))
    prepared,_=w.pipe.before_origin(request)
    ck(prepared['request']==request and prepared['opaque_payload']==p,'PREPARED_BIND')
    def commit():
        f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(tuple(f)==(w.epoch,rev,'ACTIVE'),'GATE_CAS')
        ck(c.execute('SELECT status FROM x_cert WHERE id=?',(cert_id,)).fetchone()['status']=='ACTIVE','CERT_ACTIVE')
        c.execute('INSERT INTO x_issue VALUES(?,?,?,?,?,?,?)',
                  (rid,w.epoch,rev,js(p),cert_id,pf['label'],dg(pf)))
        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (rid,'MESH_2',w.epoch,rev,cert_id,js(p),pf['label'],'PENDING',0,dg(hs)))
        c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'C5X_TRUSTED_RANGE',cert_id))
        event(c,'X_ISSUE_CERTIFIED',rid,{'epoch':w.epoch,'mode':w.mode,'proof_sha':dg(pf),
                 'prepared_sha':dg(prepared),'semantic_novel':True})
    atom(c,commit)
    ck(deliver(db,rid)['status']=='DELIVERED','PHYSICAL_DELIVERY')
    ck(deliver(db,rid)['status']=='ALREADY_ACKED','DELIVERY_DEDUP')
    return 'ISSUED'

def post(c,w,rev,rid):
    eff=c.execute('SELECT * FROM x_issue WHERE id=?',(rid,)).fetchone()
    ck(eff is not None,'POST_ISSUE_MISSING')
    pt=json.loads(eff['coord'])
    def begin():
        f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(tuple(f)==(w.epoch,rev,'ACTIVE'),'POST_ACTIVE')
        c.execute("UPDATE fences SET status='AUDIT_PENDING' WHERE tenant='MESH_2'")
        c.execute("UPDATE x_guard SET status='AUDIT_PENDING' WHERE id=?",(w.mode,))
        event(c,'X_AUDIT_BEGIN',rid,{'epoch':w.epoch})
    atom(c,begin)
    src=paid(c,w,'X:POST:'+rid,pt,'POST_ISSUE')
    ck(src['label']==eff['label'],'POST_ISSUE_DIFFERENCE')
    def finish():
        c.execute('INSERT INTO x_post VALUES(?,?,?,?,?,?,?)',
                  ('X:POST:'+rid,rid,w.epoch,src['label'],eff['label'],src['receipt_sha'],1))
        c.execute("UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")
        c.execute("UPDATE x_guard SET status='ACTIVE' WHERE id=?",(w.mode,))
        event(c,'X_AUDIT_MATCH',rid,{'receipt_sha':src['receipt_sha']})
    atom(c,finish)
    return src

def off(c,w,rev):
    def commit():
        c.execute('UPDATE x_guard SET status=\'OFF\' WHERE id=?',(w.mode,))
        c.execute("UPDATE x_cert SET status='REVOKED' WHERE epoch=?",(w.epoch,))
        c.execute("UPDATE fences SET status='OFF' WHERE tenant='MESH_2'")
        c.execute("UPDATE effects SET status='CANCELLED' WHERE tenant='MESH_2' AND status='PENDING' AND id NOT IN (SELECT id FROM receiver)")
        event(c,'X_OFF_AFTER_EXPERIMENT',w.mode,{'rev':rev,'policy_remains_changed':True})
    atom(c,commit)

def run(work,code):
    work=Path(work);code=Path(code);db=work/'LIVE.sqlite'
    c=connect(db)
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','PARENT_DB_INTEGRITY')
    ck(tuple(c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone())==(13,'OFF'),'PARENT_C5W_FINAL_OFF')
    baseline_recv=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    before1=[list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]
    prefix_seq=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    prefix_digest=dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix_seq,))])
    setup(c);(work/'PERSISTENT').mkdir(exist_ok=False)
    reports=[]
    for num,(mode,rev) in enumerate((('PERSISTENT_UNIDENTIFIABLE',14),('PERSISTENT_IDENTIFIABLE',15))):
        w=None
        try:
            w=PhysicalServiceX(code,work/'PERSISTENT'/mode,mode)
            hs=candidates();observations=[];model_count=[len(hs)]
            for i in range(9):
                next_q=choose(hs,observations)
                if next_q is None:break
                p=paid(c,w,'X:'+str(num)+':PROBE_'+str(i),next_q,'ADAPTIVE_LEARN')
                ck(p['payload']['origin_receipt']['flow_label']=='ALLOW','PROBE_FLOW_FEASIBLE')
                observations.append((next_q,p['label']))
                hs=fit(observations)
                ck(hs,'MODEL_FAMILY_EMPTY_FAIL_CLOSED')
                model_count.append(len(hs))
            ck(choose(hs,observations) is None,'NOT_FINISHED_MODEL_DISCRIMINATION')
            classification_string=classification(hs)
            row={'mode':mode,'epoch':w.epoch,'revision':rev,'models_initial':len(candidates()),
                 'models_remaining':len(hs),'model_thresholds':sorted(set(h['t'] for h in hs)),
                 'model_balance_thresholds':sorted(set(h['b'] for h in hs)),
                 'observations':len(observations),'model_counts':model_count,
                 'identification':classification_string,
                 'policy_never_restored':True}
            if mode=='PERSISTENT_UNIDENTIFIABLE':
                ck(set(h['t'] for h in hs)==set(range(74,79)) and len(hs)==20,'INDETERMINATE_SCOPE')
                ck(all(predict(h,q)=='DENY' for h in hs for q in region_points(G1)), 'ALL_DENY_G1')
                boxes=[('DENY',G1,1)]
            else:
                ck(set(h['t'] for h in hs)=={69} and len(hs)==4,'RELATIONAL_THRESHOLD_IDENTIFIED_IN_SCOPE')
                ck(all(predict(h,q)=='ALLOW' for h in hs for q in region_points(ALLOW_BOX)),'ALLOW_H_CONSENSUS')
                boxes=[('ALLOW',ALLOW_BOX,2),('DENY',DENY_BOX,1)]
            c.execute('INSERT INTO x_family VALUES(?,?,?,?,?,?,?)',
                (mode,w.epoch,rev,js(hs),js([{'point':q,'label':lb} for q,lb in observations]),dg(hs),'OBSERVED_CONSENSUS'))
            certs=[]
            spec=w.pipe.p['profile_definitions']['MESH_2']
            for j,(label,box,count) in enumerate(boxes):
                if label=='ALLOW':
                    source_pt={'balance':box['balance'][0],'credit':box['credit'][0],
                               'amount':box['amount'][1],'vip':True}
                else:
                    source_pt={'balance':box['balance'][1],'credit':box['credit'][1],
                               'amount':box['amount'][0],'vip':True}
                src=paid(c,w,'X:'+str(num)+':SOURCE_'+str(j),source_pt,'PROOF_SOURCE')
                ck(src['label']==label,'CERT_SOURCE_RESULT')
                obj=build_proof('MESH_2',mode,w.epoch,rev,box,label,hs,src,spec,w.policy,w.service_sha,PARENT_SHA)
                cid=dg(obj)
                verify_proof(obj,code/'SERVICE_C5X.py',hs,src,spec,PARENT_SHA)
                c.execute('INSERT INTO x_cert VALUES(?,?,?,?,?,?,?)',
                          (cid,w.epoch,rev,label,js(box),js(obj),'ACTIVE'))
                certs.append((cid,label,box,count))
            ck(len(certs)==len(boxes),'CERTS')
            # Both branches use the same SQLite authority, but each physical worker is
            # stopped before the next epoch. Old artifacts never carry authorization.
            c.execute('INSERT INTO x_episode VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (mode,w.epoch,rev,mode,w.service_sha,dg(w.policy),len(candidates()),
                   len(hs),classification_string,1))
            arm(c,w,rev,hs,[x[0] for x in certs],mode+':PROOF_SOURCE')
            # Rejection of an old epoch/certificate before any delivery.
            ck(issue(c,db,w,rev,hs,'NONEXISTENT_CERT',dict(balance=69,credit=28,amount=27,vip=True),
                     'X:BAD_CERT:'+str(num))=='DENIED','NEGATIVE_MISSING_CERT')
            made=[]
            for certid,label,box,count in certs:
                for pt in novel(c,box,count):
                    rid='X:ISSUE_'+str(num)+'_'+str(len(made))
                    ck(issue(c,db,w,rev,hs,certid,pt,rid)=='ISSUED','NEW_CERTIFIED_ISSUE')
                    post(c,w,rev,rid)
                    made.append({'id':rid,'coord':pt,'label':label,'certificate':certid})
            row.update(issued=len(made),allow_issues=sum(p['label']=='ALLOW' for p in made),
                deny_issues=sum(p['label']=='DENY' for p in made),issues=made)
            off(c,w,rev)
            ck(issue(c,db,w,rev,hs,certs[0][0],made[0]['coord'],
                     'X:POST_OFF_DENY:'+str(num))=='DENIED','REVOKED_ISSUE_DENIED')
            reports.append(row)
        finally:
            if w is not None:w.stop()
        if num==0:
            # Maintain a strictly increasing revision in a single authority; no reuse
            # between distinct untrusted policy regimes, even if code SHA is identical.
            pass
    c.execute("UPDATE fences SET revision=16,status='OFF' WHERE tenant='MESH_2'")
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','FINAL_DB')
    ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==baseline_recv+4,'FOUR_NEW_EFFECTS')
    ck([list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==before1,'CONTROL_TENANT_UNCHANGED')
    ck(dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix_seq,))])==prefix_digest,'C5W_PREFIX_IMMUTABLE')
    ck(c.execute('SELECT count(*) FROM x_post WHERE match=1').fetchone()[0]==4,'ALL_FOUR_POSTCHECKS')
    ck(c.execute("SELECT count(*) FROM x_cert WHERE status='ACTIVE'").fetchone()[0]==0,'ALL_PROOFS_REVOKED')
    report={'status':'PASS_LOCAL_C5X_PERSISTENT_POLICY_BOUNDED_REPAIR',
       'parent_native_sha256':PARENT_SHA,'one_sqlite_ledger':True,
       'copied_native_c5w_prefix_not_original_running_process':True,
       'parent_events_unchanged':prefix_seq,'parent_events_sha256':prefix_digest,
       'parent_receiver_effects':baseline_recv,'additional_receiver_effects':4,
       'episodes':reports,'physical_origin_calls':c.execute('SELECT count(*) FROM x_paid').fetchone()[0],
       'post_issue_matches':4,'unchanged_control_tenant':True,
       'original_g1_unchanged':True,'no_restoration_inside_new_episodes':True,
       'negative_gate_denials':c.execute("SELECT count(*) FROM events WHERE op='X_ISSUE_DENIED'").fetchone()[0],
       'limits':['TRUSTED_SINGLE_HOST_LAUNCHER_AND_PINNED_SERVICE_SOURCE',
          'PRIVATE_POLICY_VISIBLE_TO_TRUSTED_CERTIFIER_NOT_LEARNER','NOT_REMOTE_ATTESTATION',
          'FINITE_G1_SCOPE_AND_FIXED_H_GRAMMAR','C5W_PARENT_COPIED_NOT_REEXECUTED',
          'POLICY_75_UNIDENTIFIABLE_IN_G1','NO_KNOWN_UNIQUE_ADVANTAGE_OR_ECONOMIC_BASELINE',
          'NOT_FULL_P1']}
    c.close()
    write_new(work/'REPORT_C5X.json',report)
    print('C5X_REPORT='+js(report),flush=True)
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for x in ('work','code'):p.add_argument('--'+x,required=True)
    a=p.parse_args();run(a.work,a.code)
