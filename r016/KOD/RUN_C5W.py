"""C5W R001: full C5V graph-causal prefix, followed in SAME SQLite ledger by
controlled physical origin policy drift, post-issue mismatch and scoped recertification.
Original C5V code and original four-stage graph pipeline are byte preserved. C5W
uses a NEW explicit fault-injection test service, not external attestation.
"""
from __future__ import annotations
import argparse,hashlib,itertools,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from RUN_C5V import run as run_c5v, prefix_digest
from AUDIT_C5V import audit as audit_c5v
from RUN_M3B import HTTP,Pipeline
from COMMON_C5R import BOX,G1,POLICY,AX,inside,graph,flow_ok,bundle
from LANGUAGE_C5U import predict as predict_h
from DELIVERY_C5S import connect,deliver,event

ID='P1_R070C5X_C5W_LATE_ORIGIN_DRIFT_RECOVERY_R001_20261031'
PIN_S='323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6'
PIN_H='d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34'
PIN_O='8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(v,reason):
    if not v:raise RuntimeError('STOP_C5W_'+reason)
def write(path,obj):
    p=Path(path)
    with p.open('x',encoding='utf-8') as f:
        json.dump(obj,f,indent=2,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())

def setup(c):
    c.executescript('''
      CREATE TABLE w_root(tenant TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        status TEXT NOT NULL,cert_id TEXT,policy_sha TEXT,reason TEXT NOT NULL);
      CREATE TABLE w_cert(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        label TEXT NOT NULL,region TEXT NOT NULL,proof_json TEXT NOT NULL,status TEXT NOT NULL);
      CREATE TABLE w_paid(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,coord TEXT NOT NULL,
        label TEXT NOT NULL,receipt_json TEXT NOT NULL,receipt_sha TEXT NOT NULL,
        policy_sha TEXT NOT NULL,seq INT NOT NULL,service_sha TEXT NOT NULL);
      CREATE TABLE w_issues(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,revision INT NOT NULL,
        coord TEXT NOT NULL,cert_id TEXT NOT NULL,label TEXT NOT NULL,proof_sha TEXT NOT NULL);
      CREATE TABLE w_audits(id TEXT PRIMARY KEY,issue_id TEXT NOT NULL,epoch TEXT NOT NULL,
        expected TEXT NOT NULL,observed TEXT NOT NULL,receipt_sha TEXT NOT NULL,
        old_policy_sha TEXT NOT NULL,observed_policy_sha TEXT NOT NULL,
        matched INT NOT NULL,decision TEXT NOT NULL);
      CREATE TABLE w_episodes(id TEXT PRIMARY KEY,service_sha TEXT NOT NULL,
        old_epoch TEXT,new_epoch TEXT NOT NULL,policy_sha TEXT NOT NULL,
        relationship TEXT NOT NULL,observations_json TEXT NOT NULL);
      CREATE TABLE w_recoveries(id TEXT PRIMARY KEY,old_cert_id TEXT NOT NULL,
        new_cert_id TEXT NOT NULL,mismatch_audit_id TEXT NOT NULL,
        fresh_source_id TEXT NOT NULL,validation_json TEXT NOT NULL,
        scope_json TEXT NOT NULL);
    ''')

def atomic(c,fn):
    c.execute('BEGIN IMMEDIATE')
    try:
        ret=fn();c.execute('COMMIT');return ret
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise

def paid(c,pipe,rid,coord,epoch,serv_sha,prepared=None,request=None):
    pt={k:coord[k] for k in (*AX,'vip')}
    if prepared is None:
        request=pipe.request('MESH_2',rid,tuple(pt[k] for k in (*AX,'vip')))
        prepared,_=pipe.before_origin(request)
    result,wire=pipe.paid(request,prepared)
    receipt_path=pipe.info['certificates_path']
    lines=[json.loads(s) for s in receipt_path.read_text().splitlines()]
    receipt=lines[result['receipt_id']-1]
    ck(receipt['request']==request and receipt['final_label']==result['result'] and
       receipt['graph_sha256']==prepared['graph_sha256'],'REAL_NATIVE_RECEIPT')
    ck(receipt['policy_sha256'] in (dg(POLICY),dg(dict(POLICY,fixture_id='C5W_INTENTIONAL_SILENT_DRIFT',combined_floor=75))),'POLICY_SCOPE')
    content={'request':request,'prepared':prepared,'response':result,'origin_receipt':receipt,
             'wire_event':wire,'service_sha256':serv_sha}
    c.execute('INSERT INTO w_paid VALUES(?,?,?,?,?,?,?,?,?)',
        (rid,epoch,js(pt),result['result'],js(content),dg(content),receipt['policy_sha256'],wire['seq'],serv_sha))
    event(c,'W_PHYSICAL_PAID',rid,{'label':result['result'],'epoch':epoch,'receipt_sha':dg(content),
                                 'policy_sha':receipt['policy_sha256'],'origin_seq':wire['seq']})
    return content

def prior_semantics(c):
    old={tuple(json.loads(r[0])[k] for k in AX) for r in c.execute('SELECT coord FROM paid')}
    old.update(tuple(json.loads(r[0])[k] for k in AX) for r in c.execute('SELECT coord FROM effects'))
    old.update(tuple(json.loads(r[0])[k] for k in AX) for r in c.execute('SELECT coord FROM w_paid'))
    old.update(tuple(json.loads(r[0])[k] for k in AX) for r in c.execute('SELECT coord FROM w_issues'))
    return old

def novel(c,exclude=()):
    seen=prior_semantics(c)|set(exclude)
    for coords in itertools.product(*(range(BOX[k][0],BOX[k][1]+1) for k in AX)):
        if coords not in seen:return dict(zip(AX,coords))|{'vip':True}
    raise RuntimeError('STOP_C5W_NO_NEW_REGION_POINT')

def make_proof(c,pipe,epoch,service_sha,source,source_id,revision):
    ck(source['response']['result']=='ALLOW','SOURCE_NOT_ALLOW')
    spec=pipe.p['profile_definitions'][pipe.p['tenants']['MESH_2']]
    lower={'balance':BOX['balance'][0],'credit':BOX['credit'][0],
           'amount':BOX['amount'][1],'vip':True}
    ck(all(inside(lower,G1) for _ in (0,)) and source['request']['balance']==lower['balance'] and
       source['request']['credit']==lower['credit'] and source['request']['amount']==lower['amount'],'LOWER_ANCHOR')
    expected_graph=graph(spec,lower)
    native=source['origin_receipt']
    ck(expected_graph==source['prepared']['flow_graph'],'NATIVE_PREP_GRAPH')
    flow_ok(expected_graph,native['edge_flows'],native['max_flow'])
    ck(native['max_flow']>=BOX['amount'][1],'GRAPH_FEASIBLE_ENTIRE_REGION')
    ck(BOX['balance'][0]>=POLICY['balance_floor'] and
       BOX['balance'][0]+BOX['credit'][0]-BOX['amount'][1]>=POLICY['combined_floor'],'POLICY_ENTIRE_REGION')
    ck(source['origin_receipt']['policy_sha256']==dg(POLICY),'ORIGINAL_POLICY_REQUIRED')
    ck(all(inside(dict(zip(AX,x))|{'vip':True},G1) for x in
            itertools.product(*(range(BOX[k][0],BOX[k][1]+1) for k in AX))),'NO_G1_WIDEN')
    proof={'epoch':epoch,'revision':revision,'region':BOX,'tenant':'MESH_2',
           'label':'ALLOW','service_sha':service_sha,'source_id':source_id,
           'source_receipt_sha':dg(source),'source_graph_sha':source['prepared']['graph_sha256'],
           'native_flow':native['max_flow'],'native_edge_flows':native['edge_flows'],
           'source_lower':lower,'topology_sha':dg(spec),'policy_sha':dg(POLICY),
           'original_g1_sha':dg(G1),'H':{'id':'R_65_61','kind':'REL','b':65,'t':61},
           'cert_kind':'KNOWN_PINNED_GRAPH_FLOW_AND_POLICY_C5W'}
    cid=dg(proof)
    c.execute('INSERT INTO w_cert VALUES(?,?,?,?,?,?,?)',
              (cid,epoch,revision,'ALLOW',js(BOX),js(proof),'ACTIVE'))
    return cid

def verify_active_proof(c,pipe,proof,cid):
    ck(dg(proof)==cid and proof['cert_kind']=='KNOWN_PINNED_GRAPH_FLOW_AND_POLICY_C5W', 'CERT_DIGEST')
    ck(proof['service_sha']==pipe.info['fault_service_sha256'] and
       proof['policy_sha']==dg(POLICY) and proof['original_g1_sha']==dg(G1), 'CERT_BINDING')
    lower=proof['source_lower'];box=proof['region']
    ck(box==BOX and inside(lower,BOX) and inside(lower,G1) and
       lower['balance']==BOX['balance'][0] and lower['credit']==BOX['credit'][0] and
       lower['amount']==BOX['amount'][1],'CERT_LOWER_ENVELOPE')
    spec=pipe.p['profile_definitions']['MESH_2']
    ck(proof['topology_sha']==dg(spec) and proof['H']=={'id':'R_65_61','kind':'REL','b':65,'t':61},
       'CERT_TOPOLOGY_H')
    lg=graph(spec,lower)
    flow_ok(lg,proof['native_edge_flows'],proof['native_flow'])
    ck(proof['native_flow']>=BOX['amount'][1] and BOX['balance'][0]>=POLICY['balance_floor'] and
       BOX['balance'][0]+BOX['credit'][0]-BOX['amount'][1]>=POLICY['combined_floor'],
       'CERT_FLOW_POLICY')
    src=c.execute('SELECT * FROM w_paid WHERE id=?',(proof['source_id'],)).fetchone()
    ck(src and src['epoch']==proof['epoch'] and src['policy_sha']==dg(POLICY) and
       src['label']=='ALLOW' and src['coord']==js(lower),'CERT_FRESH_PAID_SOURCE')
    payload=json.loads(src['receipt_json'])
    ck(payload['origin_receipt']['edge_flows']==proof['native_edge_flows'] and
       payload['origin_receipt']['max_flow']==proof['native_flow'] and
       payload['prepared']['flow_graph']==lg and src['receipt_sha']==dg(payload)==proof['source_receipt_sha'],
       'CERT_ORIGIN_PRIMAL_BIND')
    return True

def gate(c,db,pipe,epoch,revision,cid,rid,pt,verify_no_paid=True):
    # This is a new C5W research adapter: not a substitute for inherited GATE_C5U.
    # Explicit bounded proof and H; fail closed on every boundary mismatch.
    f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    root=c.execute("SELECT epoch,revision,status,cert_id,policy_sha FROM w_root WHERE tenant='MESH_2'").fetchone()
    row=c.execute('SELECT * FROM w_cert WHERE id=?',(cid,)).fetchone()
    ck(root is not None,'MISSING_ROOT')
    if (not row or row['status']!='ACTIVE' or tuple(f)!=(epoch,revision,'ACTIVE') or
        tuple(root)!=(epoch,revision,'ACTIVE',cid,dg(POLICY))):
        event(c,'W_ISSUE_DENIED',rid,{'reason':'FENCED_OR_STALE','epoch':epoch,'revision':revision});return 'DENIED',None
    proof=json.loads(row['proof_json'])
    verify_active_proof(c,pipe,proof,cid)
    if (proof['epoch']!=epoch or proof['revision']!=revision or dg(proof)!=cid or
        proof['region']!=BOX or proof['policy_sha']!=dg(POLICY) or
        proof['original_g1_sha']!=dg(G1) or not inside(pt,BOX) or not inside(pt,G1) or
        predict_h(proof['H'],pt)!='ALLOW'):
        event(c,'W_ISSUE_DENIED',rid,{'reason':'BAD_PROOF_OR_H'});return 'DENIED',None
    if verify_no_paid and tuple(pt[k] for k in AX) in prior_semantics(c):
        event(c,'W_ISSUE_DENIED',rid,{'reason':'ALREADY_KNOWN_SEMANTIC_STATE'});return 'DENIED',None
    request=pipe.request('MESH_2',rid,tuple(pt[k] for k in (*AX,'vip')))
    pre,_=pipe.before_origin(request)
    ck(pre['request']==request and pre['opaque_payload']==pt,'PREPARED_DUAL_BIND')
    def save():
        current=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
        root1=c.execute("SELECT epoch,revision,status,cert_id FROM w_root WHERE tenant='MESH_2'").fetchone()
        ck(tuple(current)==(epoch,revision,'ACTIVE') and tuple(root1)==(epoch,revision,'ACTIVE',cid),'GATE_COMMIT_CAS')
        c.execute('INSERT INTO w_issues VALUES(?,?,?,?,?,?,?)',(rid,epoch,revision,js(pt),cid,'ALLOW',dg(proof)))
        c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (rid,'MESH_2',epoch,revision,cid,js(pt),'ALLOW','PENDING',0,dg(proof['H'])))
        c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'C5W_RANGE',cid))
        event(c,'W_ISSUE_ISSUED',rid,{'epoch':epoch,'revision':revision,'cert':cid,'prepared_sha':dg(pre),
                                    'no_prior_origin_for_semantic_point':True})
    atomic(c,save)
    return 'ISSUED',(request,pre)

def audit(c,pipe,epoch,revision,cid,rid,request,prepared,label,serv_sha):
    # After issue: fence atomically becomes AUDIT_PENDING before physical call.
    aid='W:AUDIT:'+rid
    def begin():
        ck(tuple(c.execute("SELECT epoch,revision,status FROM w_root WHERE tenant='MESH_2'").fetchone())[:3]==
           (epoch,revision,'ACTIVE'),'AUDIT_ACTIVE_ROOT')
        c.execute("UPDATE w_root SET status='AUDIT_PENDING',reason='PHYSICAL_CHECK' WHERE tenant='MESH_2'")
        c.execute("UPDATE fences SET status='AUDIT_PENDING' WHERE tenant='MESH_2'")
        event(c,'W_AUDIT_BEGIN',aid,{'issue':rid,'epoch':epoch,'revision':revision})
    atomic(c,begin)
    physical=paid(c,pipe,aid,{k:request[k] for k in (*AX,'vip')},epoch,serv_sha,
                  prepared=prepared,request=request)
    match=physical['response']['result']==label
    def finish():
        ck(c.execute("SELECT status FROM w_root WHERE tenant='MESH_2'").fetchone()[0]=='AUDIT_PENDING','PENDING_REQUIRED')
        policy_sha=physical['origin_receipt']['policy_sha256']
        status='ACTIVE' if match and policy_sha==dg(POLICY) else 'OFF_MISMATCH'
        c.execute('INSERT INTO w_audits VALUES(?,?,?,?,?,?,?,?,?,?)',
          (aid,rid,epoch,label,physical['response']['result'],dg(physical),dg(POLICY),policy_sha,int(status=='ACTIVE'),status))
        c.execute("UPDATE w_root SET status=?,reason=? WHERE tenant='MESH_2'",(status,'POST_ISSUE_AUDIT_'+status))
        c.execute("UPDATE fences SET status=? WHERE tenant='MESH_2'",(status,))
        if status!='ACTIVE':
            c.execute("UPDATE w_cert SET status='REVOKED' WHERE id=?",(cid,))
            c.execute("UPDATE effects SET status='CANCELLED' WHERE tenant='MESH_2' AND status='PENDING' AND id NOT IN (SELECT id FROM receiver)")
        event(c,'W_AUDIT_'+status,aid,{'expected':label,'actual':physical['response']['result'],
                        'policy_sha':policy_sha,'receipt_sha':dg(physical)})
        return status
    return atomic(c,finish),physical

class PhysicalService:
    def __init__(self,code,base,drift=None):
        self.base=Path(base);self.base.mkdir(parents=True,exist_ok=False)
        self.code=Path(code)
        self.drift=self.base/'SWITCH.txt' if drift is None else Path(drift)
        self.ready=self.base/'READY.json';self.certs=self.base/'ORIGIN_CERTIFICATES.jsonl'
        self.log=(self.base/'SERVICE.log').open('xb')
        self.sha=sha((self.code/'SERVICE_C5W.py').read_bytes())
        cmd=[sys.executable,'-I','-B','-S',str(self.code/'SERVICE_C5W.py'),
             '--native-src',str(self.code/'native_src'),
             '--protocol',str(self.code/'INPUTS/PROTOCOL_M3B.json'),
             '--certificates',str(self.certs),'--ready',str(self.ready),'--drift',str(self.drift)]
        self.proc=subprocess.Popen(cmd,cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
        limit=time.monotonic()+35
        while not self.ready.exists():
            ck(self.proc.poll() is None and time.monotonic()<limit,'SERVICE_NOT_READY');time.sleep(.04)
        info=json.loads(self.ready.read_text());ck(info['service_pid']==self.proc.pid and
             info['fault_service_sha256']==self.sha and info['policy_sha256']['MESH_2']==dg(POLICY),
             'SERVICE_CODE_AND_ORIGINAL_POLICY_BOUND')
        self.info=info
        proto=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text())
        self.http=HTTP(info);self.pipe=Pipeline(self.http,proto,info)
        self.pipe.info['certificates_path']=self.certs
        self.epoch=dg({'service_nonce':info['session_nonce'],'code':self.sha,'policy_baseline':dg(POLICY)})
        self.closed=False
    def stop(self):
        if self.closed:return
        self.closed=True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        self.log.close()
        with (self.base/'HTTP.jsonl').open('x',encoding='utf-8') as f:
            for e in self.http.events:f.write(js(e)+'\n')
        write(self.base/'END.json',{'epoch':self.epoch,'worker_pid':self.proc.pid,
                                   'native_exit':self.proc.returncode,'calls':len(self.http.events),
                                   'service_sha256':self.sha})

def run(work,code,ps,ph,po):
    work=Path(work);code=Path(code)
    baseline=run_c5v(work,code,ps,ph,po)
    ck(baseline['one_continuous_db'] and baseline['all_h_false_then_recovery'],'PARENT_CAUSAL_PREFIX')
    check=audit_c5v(work,code)
    ck(check['status']=='PASS_OFFLINE_C5V_CAUSAL_CAPABILITY','C5V_AUDIT')
    write(work/'PRE_C5W_AUDIT.json',check)
    db=work/'LIVE.sqlite';c=connect(db)
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_PRE')
    setup(c)
    original_count=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    before_tenant=[list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]
    prefix=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    prefix_digest_sha=dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix,))])
    last_root=c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(tuple(last_root)==(9,'OFF'),'BASELINE_FINAL_OFF_EXPECTED')
    history_family=c.execute('SELECT models FROM family_versions WHERE revision=8').fetchone()
    hs=json.loads(history_family[0]);ck(len(hs)==1 and hs[0]=={'id':'R_65_61','kind':'REL','b':65,'t':61},'EXACT_RECOVERED_H')
    c.close()
    (work/'LATE').mkdir()
    worker1=None;worker2=None
    try:
        worker1=PhysicalService(code,work/'LATE'/'EPISODE_1')
        c=connect(db)
        source_pt={'balance':BOX['balance'][0],'credit':BOX['credit'][0],
                   'amount':BOX['amount'][1],'vip':True}
        src=paid(c,worker1.pipe,'W:SOURCE_1',source_pt,worker1.epoch,worker1.sha)
        ck(src['response']['result']=='ALLOW','SOURCE_1_LABEL')
        policy_sha=src['origin_receipt']['policy_sha256'];ck(policy_sha==dg(POLICY),'BASELINE_POLICY_SHA')
        cid=make_proof(c,worker1.pipe,worker1.epoch,worker1.sha,src,'W:SOURCE_1',10)
        # Fresh policy witnesses, mutually separate from source and delivery points.
        val={'balance':69,'credit':28,'amount':30,'vip':True}
        result=paid(c,worker1.pipe,'W:VALIDATE_1',val,worker1.epoch,worker1.sha)
        ck(result['response']['result']==predict_h(hs[0],val)=='ALLOW','FRESH_H_VALIDATION')
        def arm():
            ck(tuple(c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone())==('OFF',9),'ARM_PARENT_OFF')
            c.execute("UPDATE fences SET epoch=?,revision=10,status='ACTIVE',worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant='MESH_2'",
                      (worker1.epoch,worker1.sha,bundle(code),dg(hs),cid))
            c.execute('INSERT INTO w_root VALUES(?,?,?,?,?,?,?)',('MESH_2',worker1.epoch,10,'ACTIVE',cid,dg(POLICY),'FRESH_VALIDATION_AND_PROOF'))
            c.execute('INSERT INTO w_episodes VALUES(?,?,?,?,?,?,?)',
                    ('W:ONE',worker1.sha,None,worker1.epoch,dg(POLICY),'NEW_TRUSTED_FAULT_CAPABLE_LAB_SERVICE',
                     js(['W:SOURCE_1','W:VALIDATE_1'])))
            event(c,'W_REARM',cid,{'epoch':worker1.epoch,'rev':10,'source':'W:SOURCE_1','validated':'W:VALIDATE_1'})
        atomic(c,arm)
        a=novel(c);st,ctx=gate(c,db,worker1.pipe,worker1.epoch,10,cid,'W:ISSUE_A',a)
        ck(st=='ISSUED','ISSUE_A');ck(deliver(db,'W:ISSUE_A')['status']=='DELIVERED','ACK_A')
        ck(deliver(db,'W:ISSUE_A')['status']=='ALREADY_ACKED','DEDUP_A')
        status,first=audit(c,worker1.pipe,worker1.epoch,10,cid,'W:ISSUE_A',*ctx,'ALLOW',worker1.sha)
        ck(status=='ACTIVE' and first['origin_receipt']['policy_sha256']==dg(POLICY),'FIRST_MATCH')
        b=novel(c);st,ctx=gate(c,db,worker1.pipe,worker1.epoch,10,cid,'W:ISSUE_B',b)
        ck(st=='ISSUED','ISSUE_B');ck(deliver(db,'W:ISSUE_B')['status']=='DELIVERED','ACK_B')
        # Genuine physical native solver remains unchanged. Only hidden policy changes.
        with worker1.drift.open('x',encoding='utf-8') as f:
            f.write('C5W_CONTROLLED_AFTER_ISSUE_PHYSICAL_POLICY_DRIFT\n');f.flush();os.fsync(f.fileno())
        event(c,'W_CONTROLLED_FAULT_SWITCH','W:SWITCH',{'sha':sha(worker1.drift.read_bytes()),
                'service_pid':worker1.proc.pid,'unchanged_advertised_version':True})
        status,second=audit(c,worker1.pipe,worker1.epoch,10,cid,'W:ISSUE_B',*ctx,'ALLOW',worker1.sha)
        ck(status=='OFF_MISMATCH' and second['response']['result']=='DENY' and
            second['origin_receipt']['policy_sha256']!=dg(POLICY),'PHYSICAL_MISMATCH_QUARANTINE')
        st,_=gate(c,db,worker1.pipe,worker1.epoch,10,cid,'W:STALE_B',b,verify_no_paid=False)
        ck(st=='DENIED','POST_DRIFT_REUSE_DENIED')
        ck(c.execute("SELECT status FROM w_cert WHERE id=?",(cid,)).fetchone()[0]=='REVOKED','OLD_CERT_REVOKED')
        ck(c.execute("SELECT status FROM w_root WHERE tenant='MESH_2'").fetchone()[0]=='OFF_MISMATCH','MISMATCH_FENCE')
        c5w_first_epoch=worker1.epoch
        c.close();worker1.stop();worker1=None
        # New controlled session with fault marker absent. This is explicitly a restored
        # contract and fresh epoch, NOT discovery of an unknown changed policy.
        worker2=PhysicalService(code,work/'LATE'/'EPISODE_2')
        ck(worker2.epoch!=c5w_first_epoch,'NEW_EPOCH')
        c=connect(db)
        sc2=paid(c,worker2.pipe,'W:SOURCE_2',source_pt,worker2.epoch,worker2.sha)
        ck(sc2['response']['result']=='ALLOW','RESTORED_SOURCE_RESULT')
        for key,point,label in [('A',{'balance':69,'credit':29,'amount':29,'vip':True},'ALLOW'),
                                ('D',{'balance':63,'credit':23,'amount':30,'vip':True},'DENY')]:
            physical=paid(c,worker2.pipe,'W:VALIDATE_2_'+key,point,worker2.epoch,worker2.sha)
            ck(physical['response']['result']==label==predict_h(hs[0],point),'RESTORED_H_VALIDATION_'+key)
        cid2=make_proof(c,worker2.pipe,worker2.epoch,worker2.sha,sc2,'W:SOURCE_2',12)
        def recover():
            ck(c.execute("SELECT status FROM w_root WHERE tenant='MESH_2'").fetchone()[0]=='OFF_MISMATCH','RECOVERY_REQUIRES_MISMATCH')
            ck(tuple(c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone())==('OFF_MISMATCH',10),'FENCE_REV10')
            ck(c.execute('SELECT count(*) FROM w_audits WHERE matched=0').fetchone()[0]==1,'MISMATCH_EVIDENCE_PRESERVED')
            c.execute("UPDATE fences SET epoch=?,revision=12,status='ACTIVE',worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant='MESH_2'",
                      (worker2.epoch,worker2.sha,bundle(code),dg(hs),cid2))
            c.execute("UPDATE w_root SET epoch=?,revision=12,status='ACTIVE',cert_id=?,policy_sha=?,reason='RESTORED_CONTRACT_NEW_EPOCH' WHERE tenant='MESH_2'",
                      (worker2.epoch,cid2,dg(POLICY)))
            c.execute('INSERT INTO w_recoveries VALUES(?,?,?,?,?,?,?)',
                     ('W:RECOVER',cid,cid2,'W:AUDIT:W:ISSUE_B','W:SOURCE_2',
                      js(['W:VALIDATE_2_A','W:VALIDATE_2_D']),js({'old_policy_drift':True,
                          'fresh_epoch':worker2.epoch,'policy_restored':dg(POLICY),
                          'not_general_new_origin_synthesis':True})))
            c.execute('INSERT INTO w_episodes VALUES(?,?,?,?,?,?,?)',
                      ('W:TWO',worker2.sha,worker1_epoch,worker2.epoch,dg(POLICY),'RESTORED_LAB_CONTRACT_NEW_SESSION',
                       js(['W:SOURCE_2','W:VALIDATE_2_A','W:VALIDATE_2_D'])))
            event(c,'W_RESTORED_REQUALIFIED','W:RECOVER',{'new_cert':cid2,'old_cert':cid,
                  'old_mismatch_preserved':True,'new_epoch':worker2.epoch,'rev':12})
        worker1_epoch=c.execute('SELECT epoch FROM w_cert WHERE id=?',(cid,)).fetchone()[0]
        atomic(c,recover)
        st,_=gate(c,db,worker2.pipe,worker1_epoch,10,cid,'W:OLD_AFTER_REPAIR',b,verify_no_paid=False)
        ck(st=='DENIED','STALE_CERT_STILL_REVOKED')
        pt3=novel(c);st,ctx=gate(c,db,worker2.pipe,worker2.epoch,12,cid2,'W:ISSUE_C',pt3)
        ck(st=='ISSUED','ISSUE_C');ck(deliver(db,'W:ISSUE_C')['status']=='DELIVERED','ACK_C')
        final,third=audit(c,worker2.pipe,worker2.epoch,12,cid2,'W:ISSUE_C',*ctx,'ALLOW',worker2.sha)
        ck(final=='ACTIVE','RESTORED_POST_ISSUE_MATCH')
        # Final revocation is part of the experiment, not evidence of durable ongoing service.
        def finish():
            c.execute("UPDATE w_root SET status='OFF',reason='END_OF_EXPERIMENT' WHERE tenant='MESH_2'")
            c.execute("UPDATE fences SET status='OFF',revision=13 WHERE tenant='MESH_2'")
            c.execute("UPDATE w_cert SET status='REVOKED' WHERE status='ACTIVE'")
            event(c,'W_END_REVOKE','W:END',{'rev':13})
        atomic(c,finish)
        st,_=gate(c,db,worker2.pipe,worker2.epoch,12,cid2,'W:END_DENIAL',pt3,verify_no_paid=False)
        ck(st=='DENIED','END_OFF')
        c.close();worker2.stop();worker2=None
        c=connect(db)
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_FINAL_INTEGRITY')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==original_count+3,'THREE_NEW_RECEIVER_EFFECTS')
        ck(c.execute("SELECT count(*) FROM w_audits WHERE decision='OFF_MISMATCH'").fetchone()[0]==1,'EXACTLY_ONE_MISMATCH')
        ck(c.execute('SELECT count(*) FROM w_audits').fetchone()[0]==3,'THREE_POST_AUDITS')
        ck([list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==before_tenant,'OTHER_TENANT_ISOLATED')
        ck(dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix,))])==prefix_digest_sha,'PARENT_LEDGER_PREFIX_IMMUTABLE')
        ck(c.execute("SELECT count(*) FROM w_cert WHERE status='ACTIVE'").fetchone()[0]==0,'NO_STALE_CERTS')
        report={'status':'PASS_LOCAL_C5W_LATE_DRIFT_QUARANTINE_SCOPED_RECOVERY',
          'one_sqlite_ledger':True,'original_c5v_prefix_event_max':prefix,
          'c5v_prefix_event_sha':prefix_digest_sha,'c5v_family_history':[4,2,2,0,1],
          'original_receiver_effects':original_count,'new_receiver_effects':3,
          'physical_sessions':2,'drift_in_one_live_service':True,'new_service_is_fault_injection_fixture':True,
          'old_cert_denied_after_mismatch':True,'old_cert_denied_after_restoration':True,
          'new_cert_after_fresh_validation':True,'new_post_issue_origin_matches':2,
          'old_mismatch_persisted_after_recovery':True,'H_recovery_scoped_to_restored_epoch':True,
          'new_policy_learned_after_drift':False,'rev_sequence':[9,10,10,12,13],
          'fault_service_sha256':sha((code/'SERVICE_C5W.py').read_bytes()),'preexisting_origins_untouched':True,
          'restrictions':['KNOWN_PINNED_GRAPH_AND_POLICY','INJECTED_CONTRACT_BREAK_IS_NOT_SAFE_ATTESTATION',
                'ONE_HOST_REAL_HTTP_FOUR_STAGES','C5W_NEW_GATE_ADAPTER_DISTINCT_FROM_C5U_GATE',
                'RECOVERY_RESTORES_ORIGINAL_CONTRACT_NOT_LEARNS_DRIFTED_POLICY',
                'C5V_FINISHES_BEFORE_C5W_NEW_ACTIVE_EPOCH','NO_CROSS_HOST_SECURITY',
                'NO_UNIQUE_CAPABILITY_OR_ECONOMIC_BASELINE','NOT_FULL_P1']}
        c.close();write(work/'REPORT_C5W.json',report)
        print('C5W_REPORT='+js(report),flush=True)
        return report
    finally:
        if worker1 is not None:worker1.stop()
        if worker2 is not None:worker2.stop()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for s in ('work','code','parent-s','parent-h','parent-o'):p.add_argument('--'+s,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent_s,a.parent_h,a.parent_o)
