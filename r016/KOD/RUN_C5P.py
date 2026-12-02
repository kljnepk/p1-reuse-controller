"""C5P: original C5H graph pipeline plus local authenticated adapter and C5O fences.
Finite H learning from actual labels; distinct graph/policy range certificate.
Known private policy for certification, trusted host, bounded branch scenarios.
"""
from __future__ import annotations
import argparse, hashlib, hmac, json, os, shutil, sqlite3, subprocess, sys, time, urllib.request, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from H_C5O import E1,E2,family,predict,choose,dg,js
from COMMON_C5P import BOX,G1,PH,PO,PINS,POLICY,AX,graph,verify_range,bundle

PN=PO
ISSUE_COORDS={'DEDUP':(68,29,29),'REVOKE_FIRST':(68,29,30),
    'ISSUE_FIRST':(68,30,29),'CRASH_RECONCILE':(69,29,29),'EPOCH_ROTATE':(69,30,30)}

def sha(b):return hashlib.sha256(b).hexdigest()
def ck(x,name):
    if not x:raise AssertionError('STOP_C5P_'+name)
def q(t):return {'balance':t[0],'credit':t[1],'amount':t[2],'vip':True}
def bound(side):return q((68 if side=='LO' else 70,28 if side=='LO' else 30,30 if side=='LO' else 28))
def conn(p):
    c=sqlite3.connect(str(p),timeout=25,isolation_level=None)
    c.execute('PRAGMA busy_timeout=25000')
    return c
def event(c,op,rid='',detail=None):
    c.execute('INSERT INTO events(op,rid,detail) VALUES(?,?,?)',(op,rid,js(detail or {})))
def root_check(path,name):
    path=Path(path);ck(path.is_file() and not path.is_symlink() and sha(path.read_bytes())==PINS[name],'PARENT_'+name)
    with zipfile.ZipFile(path) as z:
        ck(z.testzip() is None,'PARENT_CRC')
        m=json.loads(z.read(name+'/MANIFEST_RESULT_SHA256.json'))
        ck(set(z.namelist())=={name+'/'+x for x in m}|{name+'/MANIFEST_RESULT_SHA256.json'},'PARENT_SCOPE')
        for f,info in m.items():
            b=z.read(name+'/'+f)
            ck(len(b)==info['bytes'] and sha(b)==info['sha256'],'PARENT_MEMBER_'+f)
        st=json.loads(z.read(name+'/DOKUMENTACJA/NATIVE_STATUS.json'))
        ck(st['status'].startswith('PASS_NATIVE'),'PARENT_STATUS')
        if name==PH:
            rep=json.loads(z.read(name+'/WYNIKI/WORK/REPORT.json'))
            ck(rep['remaining_H']==1 and rep['winner_from_paid_labels']==
                {'id':'R_65_61','kind':'REL','b':65,'t':61},'C5H_PARENT_H')


def check_parents(h,n):
    root_check(h,PH);root_check(n,PN)
    with zipfile.ZipFile(n) as z:
        for k in ('KOD/H_C5O.py',):
            ck(z.read(PN+'/'+k)==(Path(__file__).parent/Path(k).name).read_bytes(),'H_CODE_PARENT')
    # Parent graph observations also checked for novelty, not just new request IDs.
    with zipfile.ZipFile(h) as z:
        seen=set()
        for line in z.read(PH+'/WYNIKI/WORK/ORIGIN_CERTIFICATES.jsonl').decode().splitlines():
            r=json.loads(line)['request']
            if r['tenant_id']=='MESH_2':seen.add(tuple(r[k] for k in AX))
        ck(not any(pt in seen for pt in ISSUE_COORDS.values()),'PARENT_GRAPH_SEMANTIC_NOVEL')

class Worker:
    def __init__(self,code,work,epoch):
        self.code=code;self.work=work;self.epoch=epoch;self.key=os.urandom(32)
        self.seq=0;self.nonce=sha(os.urandom(32));self.records=[]
        self.worker_sha=sha((code/'WORKER_C5P.py').read_bytes());self.progsha=bundle(code)
        ready=work/'READY.json';self.log=(work/'SERVICE.log').open('xb')
        cmd=[sys.executable,'-I','-B','-S',str(code/'WORKER_C5P.py'),
             '--ready',str(ready),'--epoch',epoch]
        self.proc=subprocess.Popen(cmd,cwd=str(code),stdin=subprocess.PIPE,stdout=self.log,stderr=subprocess.STDOUT)
        self.proc.stdin.write(self.key.hex().encode()+b'\n');self.proc.stdin.flush();self.proc.stdin.close()
        until=time.monotonic()+35
        while not ready.exists():
            ck(self.proc.poll() is None and time.monotonic()<until,'SERVICE_READY');time.sleep(.04)
        r=json.loads(ready.read_text());self.url=r['url'];self.pid=r['pid']
        ck(self.pid==self.proc.pid and r['epoch']==epoch and self.url.startswith('http://127.0.0.1:'),'WORKER_BOUND')
        ck(sha((code/'WORKER_C5P.py').read_bytes())==self.worker_sha,'WORKER_CODE_PIN')
    def request(self,kind,rid,**details):
        self.seq+=1
        req={'kind':kind,'request_id':rid,'nonce':self.nonce,'seq':self.seq,'epoch':self.epoch,**details}
        body=js(req).encode();request=urllib.request.Request(self.url+'/api',data=body,headers={'Content-Type':'application/json'},method='POST')
        with urllib.request.urlopen(request,timeout=8) as f:reply=json.loads(f.read())
        expect={**{k:req[k] for k in ('request_id','nonce','seq','epoch')},'worker_pid':self.pid,'program_sha':self.progsha}
        ck(all(reply.get(k)==v for k,v in expect.items()),'AUTH_IDENT')
        v={k:a for k,a in reply.items() if k!='mac'}
        ck(hmac.compare_digest(hmac.new(self.key,js(v).encode(),hashlib.sha256).hexdigest(),reply['mac']),'AUTH_MAC')
        ck(sha((self.code/'WORKER_C5P.py').read_bytes())==self.worker_sha,'WORKER_UNCHANGED')
        self.records.append({'request':req,'response':reply})
        return req,reply
    def end(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        self.log.close()
        native_exit=json.loads((self.work/'NATIVE_EXIT.json').read_text())
        ck(native_exit['terminated'] is True,'NATIVE_TERMINATED')
        (self.work/'EXPIRED_KEY.json').write_text(js({'epoch':self.epoch,'key_hex':self.key.hex(),
                     'terminated':self.proc.poll() is not None,'worker_pid':self.pid})+'\n')

def schema(c):
    c.executescript('''
        CREATE TABLE fences(tenant TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,status TEXT NOT NULL,
          worker_sha TEXT NOT NULL,program_sha TEXT NOT NULL,h_sha TEXT NOT NULL,repair_sha TEXT NOT NULL);
        CREATE TABLE hypotheses(id TEXT PRIMARY KEY,sha TEXT NOT NULL,model TEXT NOT NULL);
        CREATE TABLE checkpoints(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,stage TEXT NOT NULL,
          response TEXT NOT NULL,source_coord TEXT NOT NULL);
        CREATE TABLE paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,
          receipt TEXT NOT NULL,kind TEXT NOT NULL);
        CREATE TABLE observations(seq INTEGER PRIMARY KEY,stage TEXT NOT NULL,probe_id TEXT NOT NULL,
          point TEXT NOT NULL,before_h TEXT NOT NULL,after_h TEXT NOT NULL,label TEXT NOT NULL);
        CREATE TABLE diagnostic(id INTEGER PRIMARY KEY,origin_e1 TEXT NOT NULL,origin_e2 TEXT NOT NULL,
          consumed_old_label TEXT NOT NULL,actual_label TEXT NOT NULL,consumed_before_e2 INT NOT NULL);
        CREATE TABLE repairs(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,h_sha TEXT NOT NULL,validation_sha TEXT NOT NULL,
          cp_sha TEXT NOT NULL,old_g1_sha TEXT NOT NULL,new_g1_sha TEXT NOT NULL,receipt_e1 TEXT NOT NULL,receipt_e2 TEXT NOT NULL);
        CREATE TABLE certificates(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,epoch TEXT NOT NULL,revision INT NOT NULL,
          label TEXT NOT NULL,box TEXT NOT NULL,lo TEXT NOT NULL,hi TEXT NOT NULL,h_sha TEXT NOT NULL,
          repair_sha TEXT NOT NULL,worker_sha TEXT NOT NULL,program_sha TEXT NOT NULL,status TEXT NOT NULL);
        CREATE TABLE effects(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,epoch TEXT NOT NULL,revision INT NOT NULL,
          cert_id TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,status TEXT NOT NULL,ack INT NOT NULL,h_sha TEXT NOT NULL);
        CREATE TABLE receiver(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,label TEXT NOT NULL);
        CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,op TEXT NOT NULL,rid TEXT,detail TEXT NOT NULL);
        CREATE TABLE graph_proofs(cert_id TEXT PRIMARY KEY,proof_json TEXT NOT NULL,proof_sha TEXT NOT NULL,
          source_id TEXT NOT NULL,source_receipt_sha TEXT NOT NULL);
        CREATE TABLE preparations(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,response TEXT NOT NULL,response_sha TEXT NOT NULL);
    ''')

def paid(c,w,rid,point,kind='EVAL',ticket=None,changes=None):
    if kind=='RESUME':req,rep=w.request('RESUME',rid,ticket_id=ticket,changes=changes)
    else:req,rep=w.request('EVAL',rid,coord=point)
    xy=rep['coord'];ck(rep['kind']=='ORIGIN' and rep['label'] in ('ALLOW','DENY'),'PHYSICAL_LABEL_SHAPE')
    c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?)',(rid,w.epoch,js(xy),rep['label'],js({'request':req,'response':rep}),kind))
    event(c,'PAID_ORIGIN',rid,{'coord':xy,'label':rep['label'],'mode':rep['mode']})
    return rep

def cp(c,w,stage,point):
    req,rep=w.request('CHECKPOINT','CP:'+stage,coord=point,stage=stage)
    ck(rep['kind']=='CHECKPOINT' and rep['stage']==stage and rep['source_sha']==dg(point),'CHECKPOINT')
    c.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?)',(rep['ticket_id'],w.epoch,stage,js({'request':req,'response':rep}),js(point)))
    event(c,'CHECKPOINT',stage,{'ticket_id':rep['ticket_id'],'prepared_sha':rep['prepared_sha']})
    return rep['ticket_id']

def prepare_request(db,w,rid,point):
    req,rep=w.request('PREPARE','PREP:'+rid,coord=point)
    ck(rep['kind']=='PREPARED' and rep['coord']==point,'PREPARE_REQUEST')
    c=conn(db);c.execute('INSERT INTO preparations VALUES(?,?,?,?,?)',
        (rid,w.epoch,js(point),js(rep),dg(rep)));event(c,'PREPARE_REQUEST',rid,{'epoch':w.epoch,'response_sha':dg(rep)});c.close()

def cert(c,w,revision,hsha,repair_sha):
    pa=[];responses=[]
    for side in ('LO','HI'):
        rid='PAID:'+w.epoch[:9]+':'+side;r=paid(c,w,rid,bound(side))
        ck(r['label']=='ALLOW','ENDPOINT_ALLOW');pa.append(rid);responses.append(r)
    p=json.loads((w.code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=p['profile_definitions']['MESH_2']
    flow=responses[0]['origin_receipt']
    mathematical={'kind':'NATIVE_GRAPH_FEASIBLE_FLOW_AND_PINNED_POLICY','tenant':'MESH_2','bundle_sha':w.progsha,
       'box':BOX,'old_g1':G1,'g1_sha':dg(G1),'topology_sha':dg(spec),'policy_sha':dg(POLICY),
       'lower_graph':responses[0]['prepared']['flow_graph'],'edge_flows':flow['edge_flows'],'flow_value':flow['max_flow']}
    verify_range(mathematical,p,w.progsha)
    source_id='E1_SOURCE' if revision==2 else 'E2_VALID_ALLOW'
    sr=c.execute('SELECT epoch,label,receipt FROM paid WHERE id=?',(source_id,)).fetchone()
    ck(sr and sr[0]==w.epoch and sr[1]=='ALLOW','CERT_PAID_SOURCE')
    source_sha=dg(json.loads(sr[2]));math_sha=dg(mathematical)
    proof={'tenant':'MESH_2','epoch':w.epoch,'revision':revision,'label':'ALLOW',
       'box':BOX,'lo':pa[0],'hi':pa[1],'h_sha':hsha,'repair_sha':repair_sha,
       'worker_sha':w.worker_sha,'program_sha':w.progsha,'graph_proof_sha':math_sha,
       'source_id':source_id,'source_receipt_sha':source_sha,'g1_sha':dg(G1)}
    identifier=dg(proof)
    c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
       (identifier,'MESH_2',w.epoch,revision,'ALLOW',js(BOX),pa[0],pa[1],hsha,repair_sha,w.worker_sha,w.progsha,'ACTIVE'))
    c.execute('INSERT INTO graph_proofs VALUES(?,?,?,?,?)',(identifier,js(mathematical),math_sha,source_id,source_sha))
    event(c,'CERTIFY_GRAPH',identifier,{'proof':proof});return identifier

def subcmd(code,db,role,rid,proof=None,point=None,ready=None,go=None,crash=False):
    args=[sys.executable,'-I','-B','-S',str(code/'GATE_C5P.py'),'--db',str(db),'--role',role,'--rid',rid]
    if proof:args+=['--proof',proof]
    if point:args+=['--coord',js(point)]
    if ready:args+=['--ready',str(ready)]
    if go:args+=['--go',str(go)]
    if crash:args+=['--crash']
    return args

def sub(code,db,role,rid,proof=None,point=None,ready=None,go=None,crash=False):
    x=subprocess.run(subcmd(code,db,role,rid,proof,point,ready,go,crash),capture_output=True,text=True,timeout=30)
    ck(x.returncode==0,'CHILD_'+role+'_'+(x.stderr[-200:] if x.stderr else ''))
    return json.loads(x.stdout.strip().splitlines()[-1])['status']
def swarm(code,db,role,rid,proof,point,n):
    go=db.parent/(role+'.go')
    procs=[subprocess.Popen(subcmd(code,db,role,rid,proof,point,go=go),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(n)]
    try:
        time.sleep(.15);go.write_text('GO\n')
        ans=[]
        for p in procs:
            out,err=p.communicate(timeout=25)
            ck(p.returncode==0,'CHILD_SWARM_'+err[-100:]);ans.append(json.loads(out.strip().splitlines()[-1])['status'])
        return ans
    finally:
        for p in procs:
            if p.poll() is None:p.kill();p.wait()

def run(work,code,parent_h,parent_n):
    work=Path(work);code=Path(code)
    ck(not work.exists(),'WORK_EXISTS');check_parents(parent_h,parent_n)
    # Diagnostic learning consumes ONLY authenticated worker labels, not the DSL proof.
    work.mkdir(parents=True)
    (work/'SESSIONS').mkdir();(work/'CASES').mkdir()
    epochs=[sha(os.urandom(32)),sha(os.urandom(32))];ck(epochs[0]!=epochs[1],'EPOCH_DISTINCT')
    w=None;report={}
    try:
        s1=work/'SESSIONS'/'E1';s1.mkdir();w=Worker(code,s1,epochs[0])
        base=work/'BASE.sqlite';c=conn(base);schema(c)
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_1','CONTROL_EPOCH',2,'ACTIVE',
                   '0'*64,'0'*64,'0'*64,'CONTROL_UNTOUCHED'))
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_2',w.epoch,0,'DIAGNOSTIC',w.worker_sha,w.progsha,'0'*64,'NOT_REPAIRED'))
        event(c,'OPEN_EPOCH',w.epoch)
        control_req,control_rep=w.request('CONTROL','CONTROL_BEGIN',coord=q((54,24,29)))
        event(c,'CONTROL_TENANT_REAL','CONTROL_BEGIN',{'label':control_rep['label']})
        a=paid(c,w,'E1_SOURCE',E1)
        ck(a['label']=='ALLOW','E1_ALLOW')
        tickets={stage:cp(c,w,stage,E1) for stage in ('CP1','CP2')}
        # Wrong Y1 is used by an isolated diagnostic consumer BEFORE E2 reference.
        seq=c.execute('SELECT max(seq) FROM events').fetchone()[0]
        event(c,'WRONG_DIAGNOSTIC_CONSUMED','E2_REQUEST',{'old_result':a['label'],'receiver':'DIAGNOSTIC_ONLY'})
        diagnostic=conn(work/'DIAGNOSTIC_RECEIVER.sqlite')
        diagnostic.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,used_label TEXT,action TEXT,reference_label TEXT,before_api_seq INT)')
        diagnostic.execute('INSERT INTO effects VALUES(?,?,?,?,?)',('E2_DIAGNOSTIC',a['label'],'PERMIT' if a['label']=='ALLOW' else 'BLOCK','PENDING',w.seq))
        # Above is a committed effect in an isolated consumer, before computing Y2.
        b=paid(c,w,'E2_REFERENCE',E2)
        diagnostic.execute('UPDATE effects SET reference_label=? WHERE id=?',(b['label'],'E2_DIAGNOSTIC'))
        diagnostic.close()
        ck(b['label']=='DENY','E2_DENY')
        c.execute('INSERT INTO diagnostic VALUES(1,?,?,?,?,?)',('E1_SOURCE','E2_REFERENCE',a['label'],b['label'],seq+1))
        hs=family();ck(len(hs)==49,'H49')
        h0=len(hs)
        hs=[h for h in hs if predict(h,E1)==a['label'] and predict(h,E2)==b['label']]
        ck(len(hs)==28,'H_SEED28')
        seen={dg(E1),dg(E2)};index=0
        for tag,changes in [('DELTA_BAL',{'balance':E2['balance']}),
                            ('DELTA_CREDIT_AMOUNT',{'credit':E2['credit'],'amount':E2['amount']})]:
            qv=E1.copy();qv.update(changes);before=[h['id'] for h in hs]
            r=paid(c,w,tag,qv,'RESUME',tickets['CP1' if index%2==0 else 'CP2'],changes)
            ck(r['coord']==qv and r['prepared_reconstructed'] is True,'CHECKPOINT_REPREPARED')
            hs=[h for h in hs if predict(h,qv)==r['label']]
            c.execute('INSERT INTO observations VALUES(?,?,?,?,?,?,?)',(index,tag,tag,js(qv),js(before),js([h['id'] for h in hs]),r['label']))
            event(c,'H_ELIMINATE',tag,{'before':len(before),'after':len(hs)})
            seen.add(dg(qv));index+=1
        n_adapt=0
        while len(hs)>1 and n_adapt<16:
            pt=choose(hs,seen);ck(pt is not None,'H_NO_DISCRIMINATOR')
            changes={k:pt[k] for k in ('balance','credit','amount') if pt[k]!=E1[k]}
            before=[h['id'] for h in hs];ident='ADAPT_'+str(n_adapt)
            r=paid(c,w,ident,pt,'RESUME',tickets['CP1' if index%2==0 else 'CP2'],changes)
            ck(r['coord']==pt and r['prepared_reconstructed'] is True,'ADAPT_REPREP')
            hs=[h for h in hs if predict(h,pt)==r['label']]
            c.execute('INSERT INTO observations VALUES(?,?,?,?,?,?,?)',
                (index,ident,ident,js(pt),js(before),js([h['id'] for h in hs]),r['label']))
            event(c,'H_ELIMINATE',ident,{'before':len(before),'after':len(hs)})
            seen.add(dg(pt));n_adapt+=1;index+=1
        ck(n_adapt==4 and len(hs)==1 and hs[0]['id']=='R_65_61','H_SINGLE_SURVIVOR')
        h=hs[0];hsha=dg(h);c.execute('INSERT INTO hypotheses VALUES(?,?,?)',(hsha,hsha,js(h)))
        validation=[]
        for expected,pt in [('ALLOW',q((66,25,28))),('DENY',q((64,25,28)))]:
            ck(dg(pt) not in seen,'VALIDATION_NOVEL')
            r=paid(c,w,'VALIDATE_'+expected,pt)
            ck(predict(h,pt)==r['label']==expected,'H_VALIDATION')
            validation.append({'id':'VALIDATE_'+expected,'q':pt,'label':r['label']})
        cpsha=dg([{'stage':k,'ticket':v} for k,v in sorted(tickets.items())])
        old_g1=dg(G1)
        repair_sha=dg({'source':a['mac'],'mismatch':b['mac'],'cp':cpsha,'h':hsha,'validation':validation})
        c.execute('INSERT INTO repairs VALUES(?,?,?,?,?,?,?,?,?)',
          (repair_sha,w.epoch,hsha,dg(validation),cpsha,old_g1,
           dg({'old':old_g1,'hypothesis':h}),'E1_SOURCE','E2_REFERENCE'))
        c.execute("UPDATE fences SET revision=2,status='ACTIVE',h_sha=?,repair_sha=? WHERE tenant='MESH_2' AND status='DIAGNOSTIC'",(hsha,repair_sha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'REPAIR_COMMIT')
        event(c,'REPAIR_PROMOTED',repair_sha,{'h_sha':hsha,'revision':2})
        # A distinct certification step happens strictly after finite-H learning.
        ck(bundle(code)==w.progsha,'GRAPH_BUNDLE_BEFORE_CERT')
        event(c,'GRAPH_CONTRACT_BOUND',w.progsha)
        proof1=cert(c,w,2,hsha,repair_sha)
        control_before=c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone()
        c.close()
        def snap(name):
            d=work/'CASES'/name;ck(not d.exists(),'NEW_CASE');d.mkdir()
            dst=d/'CASE.sqlite';shutil.copy2(base,dst);return dst
        first=snap('DEDUP');q0=q(ISSUE_COORDS['DEDUP'])
        prepare_request(first,w,'RID:DEDUP',q0)
        yes=swarm(code,first,'issue','RID:DEDUP',proof1,q0,12)
        ck(yes.count('ISSUED')==1 and yes.count('DUPLICATE')==11,'DEDUP_GATES')
        rr=swarm(code,first,'deliver','RID:DEDUP',None,None,12)
        ck(rr.count('RECEIVER_WRITTEN')==1,'DEDUP_DELIVER')
        cc=conn(first);post=paid(cc,w,'POST:DEDUP',q0);ck(post['label']=='ALLOW','DEDUP_POST_MATCH');cc.close()
        report['DEDUP']={'issue_calls':12,'new_issues':1,'delivery_calls':12,'new_effects':1}
        rf=snap('REVOKE_FIRST');rdy=rf.parent/'preflight';go=rf.parent/'go'
        prepare_request(rf,w,'RID:REVOKE',q(ISSUE_COORDS['REVOKE_FIRST']))
        p=subprocess.Popen(subcmd(code,rf,'issue','RID:REVOKE',proof1,q(ISSUE_COORDS['REVOKE_FIRST']),rdy,go),
              stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            end=time.monotonic()+10
            while not rdy.exists():ck(p.poll() is None and time.monotonic()<end,'PREFLIGHT');time.sleep(.02)
            ck(sub(code,rf,'revoke','RV:BEFORE')=='REVOKED','REVOKE_FIRST')
            go.write_text('GO\n');out,err=p.communicate(timeout=20)
            ck(p.returncode==0 and json.loads(out)['status']=='DENIED','REVOKE_GATE')
        finally:
            if p.poll() is None:p.kill();p.wait()
        report['REVOKE_FIRST']={'after_preflight':'DENIED'}
        ii=snap('ISSUE_FIRST');prepare_request(ii,w,'RID:ISSUE',q(ISSUE_COORDS['ISSUE_FIRST']))
        ck(sub(code,ii,'issue','RID:ISSUE',proof1,q(ISSUE_COORDS['ISSUE_FIRST']))=='ISSUED','ISSUE_FIRST')
        ck(sub(code,ii,'revoke','RV:AFTER')=='REVOKED','ISSUE_REVOKE')
        ck(sub(code,ii,'deliver','RID:ISSUE')=='DENIED','CANCELLED_DELIVERY')
        report['ISSUE_FIRST']={'pending_cancelled':1,'receiver_effects':0}
        cr=snap('CRASH_RECONCILE')
        prepare_request(cr,w,'RID:CRASH',q(ISSUE_COORDS['CRASH_RECONCILE']))
        ck(sub(code,cr,'issue','RID:CRASH',proof1,q(ISSUE_COORDS['CRASH_RECONCILE']))=='ISSUED','CRASH_ISSUE')
        ck(sub(code,cr,'deliver','RID:CRASH',crash=True)=='RECEIVER_WRITTEN','CRASH_DELIVER')
        ck(sub(code,cr,'revoke','RV:CRASH')=='REVOKED','CRASH_REVOKE')
        ck(sub(code,cr,'deliver','RID:CRASH')=='RECONCILED','CRASH_RECOVER')
        cc=conn(cr);post=paid(cc,w,'POST:CRASH',q(ISSUE_COORDS['CRASH_RECONCILE']));ck(post['label']=='ALLOW','CRASH_POST_MATCH');cc.close()
        report['CRASH_RECONCILE']={'effect_once':True,'reconciled_after_revocation':True}
        # Actual trusted worker restart: old certificate cannot authorize new epoch.
        w.end();w=None
        s2=work/'SESSIONS'/'E2';s2.mkdir();w=Worker(code,s2,epochs[1])
        rot=snap('EPOCH_ROTATE');c=conn(rot)
        c.execute('BEGIN IMMEDIATE')
        c.execute("UPDATE fences SET epoch=?,revision=3,status='REVALIDATION_REQUIRED',worker_sha=?,program_sha=? WHERE tenant='MESH_2' AND revision=2",
                   (w.epoch,w.worker_sha,w.progsha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'ROTATE_CAS')
        c.execute("UPDATE certificates SET status='REVOKED' WHERE tenant='MESH_2' AND status='ACTIVE'")
        event(c,'EPOCH_ROTATE',w.epoch);c.execute('COMMIT');c.close()
        prepare_request(rot,w,'RID:STALE',q(ISSUE_COORDS['EPOCH_ROTATE']))
        ck(sub(code,rot,'issue','RID:STALE',proof1,q(ISSUE_COORDS['EPOCH_ROTATE']))=='DENIED','OLD_CERT_REJECT')
        c=conn(rot)
        newvalidation=[]
        for id,pt in [('E2_VALID_ALLOW',q((66,25,28))),('E2_VALID_DENY',q((64,25,28)))]:
            r=paid(c,w,id,pt)
            ck(predict(h,pt)==r['label'],'E2_REVALIDATE')
            newvalidation.append({'id':id,'q':pt,'label':r['label']})
        newrepair=dg({'epoch':w.epoch,'h':hsha,'fresh_paid':newvalidation,'parent_repair':repair_sha})
        c.execute('INSERT INTO repairs VALUES(?,?,?,?,?,?,?,?,?)',
          (newrepair,w.epoch,hsha,dg(newvalidation),cpsha,old_g1,dg({'new_epoch_revalidation':newvalidation}),
           'E1_SOURCE','E2_REFERENCE'))
        c.execute("UPDATE fences SET status='ACTIVE',h_sha=?,repair_sha=? WHERE tenant='MESH_2' AND revision=3 AND epoch=? AND status='REVALIDATION_REQUIRED'",(hsha,newrepair,w.epoch))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'REVALIDATE_CAS')
        event(c,'H_REVALIDATED_NEW_EPOCH',newrepair)
        proof2=cert(c,w,3,hsha,newrepair)
        ck(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone()==control_before,'CONTROL_TENANT_INTACT')
        c.close()
        prepare_request(rot,w,'RID:FRESH',q(ISSUE_COORDS['EPOCH_ROTATE']))
        ck(sub(code,rot,'issue','RID:FRESH',proof2,q(ISSUE_COORDS['EPOCH_ROTATE']))=='ISSUED','E2_FRESH')
        ck(sub(code,rot,'deliver','RID:FRESH')=='RECEIVER_WRITTEN','E2_DELIVER')
        c=conn(rot);post=paid(c,w,'POST:FRESH',q(ISSUE_COORDS['EPOCH_ROTATE']))
        ck(post['label']=='ALLOW','E2_POST_MATCH');c.close()
        report['EPOCH_ROTATE']={'old_denied':1,'fresh_paid_h_validation':2,'fresh_boundaries':2,
           'certified_novel':1,'post_issue_verified':1}
        crq,crp=w.request('CONTROL','CONTROL_END',coord=q((54,24,29)))
        ck(crp['label']==control_rep['label'],'REAL_CONTROL_LABEL_UNCHANGED')
        w.end();w=None
        # Validate report on disk, never assume service transcript itself proves meaning.
        report={
          'status':'PASS_LOCAL_C5P_CAUSAL_TO_EPOCH_GATE','h_initial':h0,'h_after_seeds':28,
          'delta_cp_resumptions':2,'adaptive_cp_resumptions':n_adapt,'paid_h_validations':2,
          'learned_h':h,'fresh_epoch_h_revalidations':2,'new_certificates':2,
          'physical_origin_total':21,'graph_native_origins':21,'post_issue_checks':3,'physical_control_origins':2,'original_g1_preserved':True,'trusted_worker_epochs':2,
          'diagnostic_wrong_consumptions':1,'novel_certified_effects':3,'receiver_effects':3,
          'parent_sha256':{PH:PINS[PH],PN:PINS[PN]},'cases':report,
          'limits':['BYTE_IDENTICAL_C5H_GRAPH_PIPELINE_WITH_NEW_TRUST_ADAPTER',
          'KNOWN_PINNED_PRIVATE_POLICY_FOR_RANGE_CERTIFICATION','BOUNDED_H_GRAMMAR',
          'LOCAL_TRUSTED_HOST_NOT_REMOTE_ATTESTATION','CONTROLLED_RACE_ORDERINGS_NOT_EXHAUSTIVE',
          'SINGLE_SQLITE_AUTHORITY_AND_RECEIVER','SNAPSHOT_FORKS_NOT_ONE_CONTINUOUS_PRODUCTION_HISTORY',
          'RECOVERY_FAULT_FLAG_NOT_OS_KILL','NO_FULL_P1','NO_ECONOMICS']}
        all_origins=[];all_wire=[]
        for session in ('E1','E2'):
            sd=work/'SESSIONS'/session
            all_origins += [json.loads(x) for x in (sd/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
            all_wire += [json.loads(x) for x in (sd/'HTTP.jsonl').read_text().splitlines()]
        ck(len(all_origins)==21,'PHYSICAL_ORIGIN_COUNT')
        report['original_http_events']=len(all_wire)
        report['by_service']={k:sum(e['service']==k for e in all_wire) for k in ('normalize','context','prepare','opaque_origin')}
        (work/'REPORT.json').write_text(js(report)+'\n')
        print('C5P_REPORT='+js(report),flush=True)
        return report
    finally:
        if w:w.end()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for z in ('work','code','parent-h','parent-n'):p.add_argument('--'+z,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent_h,a.parent_n)
