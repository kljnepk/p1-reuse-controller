"""C5P: original C5H graph pipeline plus local authenticated adapter and C5O fences.
Finite H learning from actual labels; distinct graph/policy range certificate.
Known private policy for certification, trusted host, bounded branch scenarios.
"""
from __future__ import annotations
import argparse, hashlib, hmac, json, os, shutil, sqlite3, subprocess, sys, time, urllib.request, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from H_C5O import E1,E2,family,predict,choose,dg,js
from COMMON_C5R import BOX,G1,PH,PO,PINS,POLICY,AX,graph,verify_range,bundle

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
        self.worker_sha=sha((code/'WORKER_C5R.py').read_bytes());self.progsha=bundle(code)
        ready=work/'READY.json';self.log=(work/'SERVICE.log').open('xb')
        cmd=[sys.executable,'-I','-B','-S',str(code/'WORKER_C5R.py'),
             '--ready',str(ready),'--epoch',epoch]
        self.proc=subprocess.Popen(cmd,cwd=str(code),stdin=subprocess.PIPE,stdout=self.log,stderr=subprocess.STDOUT)
        self.proc.stdin.write(self.key.hex().encode()+b'\n');self.proc.stdin.flush();self.proc.stdin.close()
        until=time.monotonic()+35
        while not ready.exists():
            ck(self.proc.poll() is None and time.monotonic()<until,'SERVICE_READY');time.sleep(.04)
        r=json.loads(ready.read_text());self.url=r['url'];self.pid=r['pid']
        ck(self.pid==self.proc.pid and r['epoch']==epoch and self.url.startswith('http://127.0.0.1:'),'WORKER_BOUND')
        ck(sha((code/'WORKER_C5R.py').read_bytes())==self.worker_sha,'WORKER_CODE_PIN')
    def request(self,kind,rid,**details):
        self.seq+=1
        req={'kind':kind,'request_id':rid,'nonce':self.nonce,'seq':self.seq,'epoch':self.epoch,**details}
        body=js(req).encode();request=urllib.request.Request(self.url+'/api',data=body,headers={'Content-Type':'application/json'},method='POST')
        with urllib.request.urlopen(request,timeout=8) as f:reply=json.loads(f.read())
        expect={**{k:req[k] for k in ('request_id','nonce','seq','epoch')},'worker_pid':self.pid,'program_sha':self.progsha}
        ck(all(reply.get(k)==v for k,v in expect.items()),'AUTH_IDENT')
        v={k:a for k,a in reply.items() if k!='mac'}
        ck(hmac.compare_digest(hmac.new(self.key,js(v).encode(),hashlib.sha256).hexdigest(),reply['mac']),'AUTH_MAC')
        ck(sha((self.code/'WORKER_C5R.py').read_bytes())==self.worker_sha,'WORKER_UNCHANGED')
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


def selected_paid(c,w,rid,point,source,required,changes,fixture='NONE'):
    req,rep=w.request('SELECT_RESUME',rid,coord=source,required_fields=sorted(required),changes=changes,fixture=fixture)
    c.execute('INSERT INTO selections VALUES(?,?,?,?,?)',(rid,w.epoch,js(req),js(rep),dg(rep)))
    event(c,'R_CHECKPOINT_SELECTION',rid,{'selection_sha':dg(rep['selection']),'status':rep['kind']})
    if rep['kind']=='CP_DENIED':
        ck(rep['selection']['selected'] is None and rep['wire_end']<rep['wire_start'],'DENIAL_NO_ORIGIN')
        return rep
    ck(rep['kind']=='ORIGIN' and rep['coord']==point,'SELECTED_ORIGIN')
    c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?)',(rid,w.epoch,js(point),rep['label'],js({'request':req,'response':rep}),'SELECT_RESUME'))
    event(c,'PAID_ORIGIN',rid,{'coord':point,'label':rep['label'],'mode':rep['mode']})
    return rep
