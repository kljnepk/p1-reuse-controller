"""R070C5A M3B R001: one causally linked two-tenant live diagnostic/repair/issue runner.
A H-vote is never a delivery credential. New HTTP requests reach pinned native origin.
"""
from __future__ import annotations
import argparse,base64,copy,http.client,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parent))
from COMMON_M3B import AXES,FIELDS,canon,digest,sha,need,put,connect,sem,coord,rebound

ID='P1_R070C5A_M3B_LIVE_FULL_CHAIN_R001_20261027'
PLAN={
 'MESH_1': {'e1':(54,24,29,True),'e2':(53,23,31,True),'policy':'HOLE_BOX_12'},
 'MESH_2': {'e1':(65,28,29,True),'e2':(63,22,30,True),'policy':'ISLAND_BOX_27'}
}

def create_db(authority,receiver):
    c=connect(authority);r=connect(receiver)
    try:
        c.executescript('''
        CREATE TABLE epochs(epoch_id TEXT PRIMARY KEY,tenant TEXT NOT NULL UNIQUE,
          nonce TEXT NOT NULL,protocol_sha TEXT NOT NULL,policy_sha TEXT NOT NULL,
          version TEXT NOT NULL,context TEXT NOT NULL,topology_sha TEXT NOT NULL,state TEXT NOT NULL);
        CREATE TABLE sources(source_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,kind TEXT NOT NULL,
          epoch_id TEXT NOT NULL,source_request TEXT NOT NULL,source_prepared TEXT NOT NULL,
          label TEXT NOT NULL,origin_event INTEGER NOT NULL,receipt_sha TEXT NOT NULL,
          semantics_sha TEXT NOT NULL,prepared_sem_sha TEXT NOT NULL);
        CREATE TABLE checkpoints(cp_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,source_id TEXT NOT NULL,
          stage INTEGER NOT NULL,state_json TEXT NOT NULL,state_sha TEXT NOT NULL,
          epoch_id TEXT NOT NULL,legal INTEGER NOT NULL);
        CREATE TABLE diagnostic_wrong(tenant TEXT PRIMARY KEY,source_id TEXT NOT NULL,
          e2_request_sha TEXT NOT NULL,assigned_label TEXT NOT NULL,
          consumer_label TEXT NOT NULL,referenced_label TEXT,deliverable INTEGER NOT NULL);
        CREATE TABLE hypotheses(tenant TEXT NOT NULL,h_id TEXT NOT NULL,body TEXT NOT NULL,
          generation INTEGER NOT NULL, PRIMARY KEY(tenant,h_id));
        CREATE TABLE probes(probe_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,source_id TEXT NOT NULL,
          stage INTEGER NOT NULL,cp_id TEXT NOT NULL,request_json TEXT NOT NULL,
          prepared_json TEXT NOT NULL,label TEXT NOT NULL,seq_start INTEGER NOT NULL,
          seq_end INTEGER NOT NULL,receipt_sha TEXT NOT NULL);
        CREATE TABLE revisions(tenant TEXT NOT NULL,revision INTEGER NOT NULL,parent_revision INTEGER,
          status TEXT NOT NULL,remaining_h TEXT NOT NULL,probes_sha TEXT NOT NULL,
          PRIMARY KEY(tenant,revision));
        CREATE TABLE roots(tenant TEXT PRIMARY KEY,epoch_id TEXT NOT NULL,revision INTEGER NOT NULL,
          state TEXT NOT NULL,revision_sha TEXT NOT NULL);
        CREATE TABLE classes(class_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,epoch_id TEXT NOT NULL,
          revision INTEGER NOT NULL,status TEXT NOT NULL,source_id TEXT NOT NULL,
          label TEXT NOT NULL,g1_sha TEXT NOT NULL,h_sha TEXT NOT NULL,cp1_sha TEXT NOT NULL,cp2_sha TEXT NOT NULL);
        CREATE TABLE decisions(request_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,class_id TEXT,
          epoch_id TEXT NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL,
          request_sha TEXT NOT NULL,prepared_sha TEXT NOT NULL,proof_sha TEXT,
          before_origin_seq INTEGER NOT NULL);
        CREATE TABLE outbox(request_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,result TEXT NOT NULL,
          provenance TEXT NOT NULL,token_sha TEXT NOT NULL,state TEXT NOT NULL,
          ack_sha TEXT,paid_event INTEGER);
        ''')
        r.execute('''CREATE TABLE effects(request_id TEXT PRIMARY KEY,tenant TEXT NOT NULL,
                  result TEXT NOT NULL,token_sha TEXT NOT NULL,ack_sha TEXT NOT NULL)''')
    finally:c.close();r.close()

class HTTP:
    def __init__(self,info):self.info=info;self.events=[]
    def call(self,name,payload):
        url=self.info['urls'][name];u=urlsplit(url)
        need(u.scheme=='http' and u.hostname=='127.0.0.1' and u.path=='/'+name and u.port is not None,'LOCALHOST_ONLY')
        body=canon(payload).encode()
        c=http.client.HTTPConnection('127.0.0.1',u.port,timeout=25)
        try:
            c.request('POST',u.path,body=body,headers={'Content-Type':'application/json','Connection':'close'})
            response=c.getresponse();answer_bytes=response.read(1_000_001)
            need(response.status==200 and len(answer_bytes)<=1_000_000,'HTTP_'+name)
            answer=json.loads(answer_bytes)
        finally:c.close()
        event={'seq':len(self.events)+1,'service':name,'payload':payload,'response':answer,
               'request_sha':sha(body),'response_sha':sha(answer_bytes),
               'response_wire_b64':base64.b64encode(answer_bytes).decode('ascii')}
        self.events.append(event)
        return answer

class Pipeline:
    def __init__(self,http,protocol,info):self.h=http;self.p=protocol;self.info=info
    def request(self,t,tag,xyz):
        from hashlib import sha256
        spec=self.p['profile_definitions'][self.p['tenants'][t]]
        # Native R062A context: flow: SHA256 of static topology canonical JSON.
        ctx='flow:'+digest(spec)
        return {**dict(zip(AXES,xyz)),'request_id':t+'::M3B::'+tag,'tenant_id':t,
                'node_version':self.p['version'],'execution_context':ctx}
    def before_origin(self,req,save_cp=False):
        n=self.h.call('normalize',{'request':req})
        c=self.h.call('context',{'request':n['request']})
        pre=self.h.call('prepare',{'contextual':c})
        need(pre['request']==req and pre['opaque_payload']==coord(req) and
             pre['side_effect_free'] is True and
             set(pre['exposed_runtime_dependencies'])==set(AXES),'PREPARED_BINDING')
        return pre,[(1,n),(2,c)] if save_cp else []
    def paid(self,req,pre):
        data=self.h.call('opaque_origin',{'request':req,'opaque_payload':pre['opaque_payload'],'prepared':pre})
        need(data['result'] in ('ALLOW','DENY') and data['node_version']==req['node_version']
          and data['side_effect_signature']==self.p['side_effect_signature'],'ORIGIN_BOUNDED')
        return data,self.h.events[-1]
    def resume(self,cp,source,fields,tag):
        need(cp['source_id']==source['source_id'] and cp['tenant']==source['tenant'] and cp['legal']==1 and
             cp['epoch_id']==source['epoch_id'] and cp['stage'] in (1,2),'CP_LINEAGE')
        st=json.loads(cp['state_json'])
        need(digest(st)==cp['state_sha'] and st['request']==source['request'] and
             set(fields)==set(AXES) and fields['vip'] is True,'CP_SAFE_MUTATION')
        req=copy.deepcopy(st['request']);req.update(fields);req['request_id']=req['tenant_id']+'::M3B::'+tag
        before=len(self.h.events)
        if cp['stage']==1:
            n=st; n['request']=req
            c=self.h.call('context',{'request':n['request']})
        else:
            c=st;c['request']=req
        # CP2 preserves ONLY static topology; all request-dependent graph fields are reconstructed.
        need(c.get('topology_sha256')==digest(self.p['profile_definitions'][self.p['tenants'][req['tenant_id']]]),'CP_STATIC_CONTEXT')
        pre=self.h.call('prepare',{'contextual':c})
        need(pre['request']==req and pre['opaque_payload']==fields,'CP_DERIVED_REBOUND')
        result,receipt=self.paid(req,pre)
        seqs=list(range(before+1,len(self.h.events)+1))
        expected=['context','prepare','opaque_origin'] if cp['stage']==1 else ['prepare','opaque_origin']
        need([e['service'] for e in self.h.events[before:]]==expected,'CP_PHYSICAL_SUFFIX')
        return req,pre,result,receipt,seqs

def init_h(e1,e2):
    a=e1['request'];b=e2['request']
    # Candidate language preregistered before any active paid discriminating call.
    return [
      {'id':'H_CONJ_REL','kind':'CONJ','b':a['balance'],'c':b['credit'],'max_amount':b['amount']},
      {'id':'H_LINEAR_REL','kind':'LINEAR','threshold':a['balance']+a['credit']-a['amount']},
      {'id':'H_BALANCE_SIMPLE','kind':'BALANCE','b':a['balance']}
    ]

def vote(h,req):
    if not req['vip']:return 'DENY'
    if h['kind']=='CONJ':v=req['balance']>=h['b'] and req['credit']>=h['c'] and req['amount']<=h['max_amount']
    elif h['kind']=='LINEAR':v=req['balance']+req['credit']-req['amount']>=h['threshold']
    elif h['kind']=='BALANCE':v=req['balance']>=h['b']
    else:raise AssertionError('UNKNOWN_H')
    return 'ALLOW' if v else 'DENY'

def tx(c,func):
    try:
        c.execute('BEGIN IMMEDIATE');o=func();c.execute('COMMIT');return o
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise

def record_source(c,t,epoch,kind,req,pre,resp,event):
    rid=req['request_id'];prehash=digest(rebound(pre));rhash=digest(sem(req))
    tx(c,lambda:c.execute('''INSERT INTO sources VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
          (rid,t,kind,epoch,canon(req),canon(pre),resp['result'],event['seq'],digest(event),rhash,prehash)))
    return {'source_id':rid,'tenant':t,'epoch_id':epoch,'request':req,'prepared':pre,
            'label':resp['result'],'receipt_sha':digest(event),'event':event['seq'],
            'sem_sha':rhash,'pre_sha':prehash}

def create_cp(c,tenant,source,states):
    cps=[]
    for stage,state in states:
        cp={'cp_id':source['source_id']+'::CP'+str(stage),'tenant':tenant,
            'source_id':source['source_id'],'stage':stage,'state_json':canon(state),
            'state_sha':digest(state),'epoch_id':source['epoch_id'],'legal':1}
        tx(c,lambda:c.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?,?,?,?)',tuple(cp.values())))
        cps.append(cp)
    need([x['stage'] for x in cps]==[1,2] and cps[0]['state_sha']!=cps[1]['state_sha'],'CP_DISTINCT')
    return cps

def paid_probe(c,pipe,tenant,source,cp,coords,tag):
    req,pre,resp,event,seqs=pipe.resume(cp,source,coords,tag)
    rec={'probe_id':req['request_id'],'tenant':tenant,'source_id':source['source_id'],
         'stage':cp['stage'],'cp_id':cp['cp_id'],'request_json':canon(req),
         'prepared_json':canon(pre),'label':resp['result'], 'seq_start':seqs[0],
         'seq_end':seqs[-1],'receipt_sha':digest(event)}
    tx(c,lambda:c.execute('INSERT INTO probes VALUES(?,?,?,?,?,?,?,?,?,?,?)',tuple(rec.values())))
    return rec

def repair(c,t,epoch,sources,cp_map,initial,paid,probes):
    remaining=list(initial)
    tprobes=[row for row in probes if row['stage']==2]
    p1=[row for row in probes if row['stage']==1]
    need(len(tprobes)==2 and len(p1)==2,'FOUR_PAID_CP_PROBES')
    need(all(a['label']==b['label'] and json.loads(a['request_json'])['tenant_id']==t
             for a,b in zip(p1,tprobes)),'PAID_CP_EQUIVALENCE')
    for ob in tprobes:
        req=json.loads(ob['request_json'])
        remaining=[h for h in remaining if vote(h,req)==ob['label']]
    need(all(vote(h,s['request'])==s['label'] for h in remaining for s in sources),'H_SOURCE_CONSISTENCY')
    ids=[h['id'] for h in remaining]
    test_sha=digest([{'id':x['probe_id'],'label':x['label'],'receipt_sha':x['receipt_sha']} for x in probes])
    now=dig_revision(t,epoch,1,ids,test_sha)
    def stage():
        c.execute('INSERT INTO revisions VALUES(?,?,?,?,?,?)',(t,1,0,'PENDING_VALIDATION',canon(ids),test_sha))
        c.execute('UPDATE roots SET revision=1,state=?,revision_sha=? WHERE tenant=? AND revision=0 AND state=?',
                  ('PENDING_VALIDATION',now,t,'DIAGNOSTIC_OPEN'))
        need(c.execute('SELECT changes()').fetchone()[0]==1,'CAS_REV0_TO_1')
    tx(c,stage)
    good=bool(remaining) and all(vote(h,x['request'])==x['label'] for h in remaining for x in sources)
    nxt=dig_revision(t,epoch,2,ids,test_sha)
    def activate():
        c.execute('INSERT INTO revisions VALUES(?,?,?,?,?,?)',(t,2,1,'ACTIVE_EXACT_GATE' if good else 'OFF_EMPTY_H',canon(ids),test_sha))
        c.execute('UPDATE revisions SET status=? WHERE tenant=? AND revision=1',('SUPERSEDED',t))
        c.execute('UPDATE roots SET revision=2,state=?,revision_sha=? WHERE tenant=? AND revision=1 AND revision_sha=?',
                  ('ACTIVE_EXACT_GATE' if good else 'OFF_EMPTY_H',nxt,t,now))
        need(c.execute('SELECT changes()').fetchone()[0]==1,'CAS_REV1_TO_2')
        if good:
            for src in sources:
                hsha=digest([h['id'] for h in remaining]);g=digest({'language':'UNANIMOUS_H',
                    'survivors':ids,'expect':src['label'],'scope':'EXACT_SOURCE_SEMANTIC_ONLY'})
                c.execute('INSERT INTO classes VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                     (src['source_id']+'::REV2_CHILD',t,epoch,2,'ACTIVE',src['source_id'],
                      src['label'],g,hsha,cp_map[0]['state_sha'],cp_map[1]['state_sha']))
    tx(c,activate)
    return remaining,good

def dig_revision(t,epoch,rev,remaining,paid_sha):
    return digest({'tenant':t,'epoch':epoch,'revision':rev,'survivors':remaining,'paid':paid_sha})

def decide(c,pipe,tenant,req,prepared,info,proof=None,claim_revision=2):
    need(req['tenant_id']==tenant,'ROUTING_TENANT_MISMATCH')
    ep=c.execute('SELECT * FROM epochs WHERE tenant=?',(tenant,)).fetchone()
    need(ep is not None,'MISSING_EPOCH')
    root=c.execute('SELECT revision,state,revision_sha FROM roots WHERE tenant=?',(tenant,)).fetchone()
    expected_nonce=info['session_nonce']
    eprow={'id':ep[0],'nonce':ep[2],'protocol':ep[3],'policy':ep[4],'version':ep[5],
           'context':ep[6],'topology':ep[7],'state':ep[8]}
    cl=None;src=None;reason='NO_PROOF'
    if proof is not None:
        cl=c.execute('SELECT * FROM classes WHERE class_id=?',(proof['class_id'],)).fetchone()
        if proof['nonce']!=expected_nonce or expected_nonce!=eprow['nonce']:
            reason='EPOCH_NONCE_FENCE'
        elif cl is None or cl[1]!=tenant or cl[2]!=ep[0]:reason='CLASS_TENANT_EPOCH_FENCE'
        elif claim_revision!=root[0] or cl[3]!=root[0] or cl[4]!='ACTIVE' or root[1]!='ACTIVE_EXACT_GATE':reason='STALE_REVISION'
        else:
            src=c.execute('SELECT * FROM sources WHERE source_id=?',(cl[5],)).fetchone()
            if src is None or src[3]!=ep[0] or src[1]!=tenant or src[6]!=cl[6]:reason='SOURCE_LINEAGE'
            elif proof['source_receipt_sha']!=src[8] or proof['g1_sha']!=cl[7]:reason='PROOF_G1_BINDING'
            elif eprow['protocol']!=info['protocol_sha256'] or eprow['policy']!=info['policy_sha256'][tenant] or eprow['state']!='ACTIVE' or req['node_version']!=ep[5] or req['execution_context']!=ep[6]:reason='POLICY_CONTEXT_VERSION'
            elif digest(sem(req))!=src[9]:reason='NOT_EXACT_SEMANTICS'
            elif digest(rebound(prepared))!=src[10]:reason='NOT_EXACT_PREPARED'
            else:
                hrows=c.execute('SELECT h_id,body FROM hypotheses WHERE tenant=?',(tenant,)).fetchall()
                surviving=json.loads(c.execute('SELECT remaining_h FROM revisions WHERE tenant=? AND revision=2',(tenant,)).fetchone()[0])
                h={key:json.loads(body) for key,body in hrows}
                if not surviving or not all(vote(h[hid],req)==src[6] for hid in surviving):reason='H_G1_NOT_Y1'
                else:reason='EXACT_PAID_SAME_EPOCH'
    allow=reason=='EXACT_PAID_SAME_EPOCH'
    before=len(pipe.h.events)
    rec={'request_id':req['request_id'],'tenant':tenant,'class_id':cl[0] if cl else None,
         'epoch_id':ep[0], 'status':'REUSE' if allow else 'ORIGIN_REQUIRED',
         'reason':reason,'request_sha':digest(req),'prepared_sha':digest(prepared),
         'proof_sha':digest(proof) if allow else None, 'before_origin_seq':before}
    def persist():
        c.execute('INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?,?)',tuple(rec.values()))
        if allow:
            token=digest({'request':rec['request_id'],'result':src[6], 'source':src[8],
                    'class':cl[0],'epoch':ep[0],'revision':root[0], 'prepared':rec['prepared_sha']})
            c.execute('INSERT INTO outbox VALUES(?,?,?,?,?,?,?,NULL)',
                    (rec['request_id'],tenant,src[6],src[8],token,'PENDING',None))
    tx(c,persist)
    return rec

def paid_fallback(c,pipe,tenant,req,prepared):
    resp,event=pipe.paid(req,prepared)
    def persist():
        d=c.execute('SELECT status,before_origin_seq FROM decisions WHERE request_id=?',(req['request_id'],)).fetchone()
        need(d is not None and d[0]=='ORIGIN_REQUIRED' and event['seq']>d[1],'FALLBACK_AFTER_DECISION')
        token=digest({'request':req['request_id'],'result':resp['result'],'origin':digest(event)})
        c.execute('INSERT INTO outbox VALUES(?,?,?,?,?,?,?,?)',
                  (req['request_id'],tenant,resp['result'],digest(event),token,'PENDING',None,event['seq']))
    tx(c,persist)
    return resp,event

def deliver(c,r,req_id,crash_once=False):
    row=c.execute('SELECT tenant,result,provenance,token_sha,state,ack_sha FROM outbox WHERE request_id=?',(req_id,)).fetchone()
    need(row is not None,'OUTBOX_MISSING')
    tenant,result,provenance,token,state,ack=row
    expected=digest({'request_id':req_id,'tenant':tenant,'result':result,'token_sha':token,'provenance':provenance})
    old=r.execute('SELECT tenant,result,token_sha,ack_sha FROM effects WHERE request_id=?',(req_id,)).fetchone()
    if old is None:
        need(state=='PENDING' and ack is None,'DELIVERY_PENDING_STATE')
        tx(r,lambda:r.execute('INSERT INTO effects VALUES(?,?,?,?,?)',(req_id,tenant,result,token,expected)))
        if crash_once:return 'INJECTED_AFTER_RECEIVER_COMMIT_BEFORE_AUTHORITY_ACK'
    else:
        need(old==(tenant,result,token,expected),'DUPLICATE_EFFECT_CONFLICT')
    if state=='ACKED':
        need(ack==expected,'INVALID_ACK');return 'REPLAY'
    need(state=='PENDING' and ack is None,'PENDING_ACK')
    def acknowledge():
        c.execute('UPDATE outbox SET state=?,ack_sha=? WHERE request_id=? AND state=? AND ack_sha IS NULL',
                  ('ACKED',expected,req_id,'PENDING'))
        need(c.execute('SELECT changes()').fetchone()[0]==1,'ACK_CAS')
    tx(c,acknowledge)
    return 'RECOVERED' if old is not None else 'COMMITTED'

def run(work,source,protocol):
    w=Path(work);w.mkdir(parents=True,exist_ok=False)
    code=Path(source);pf=Path(protocol)
    need(code.is_dir() and pf.is_file(),'SOURCE_FILES')
    put(w/'PLAN.json',{'tenants':PLAN,'hypothesis_language':['CONJ','LINEAR','BALANCE'],
        'checkpoint_legal_stages':[1,2], 'primary_issuance':'EXACT_PAID_SAME_EPOCH',
        'diagnostic_wrong_reuse':'ISOLATED_SQLITE_CONSUMER_NOT_DELIVERABLE','phase':'M3B_R001'})
    raw_proto=pf.read_bytes();proto=json.loads(raw_proto)
    create_db(w/'AUTHORITY.sqlite',w/'RECEIVER.sqlite')
    diagnostic=connect(w/'DIAGNOSTIC_RECEIVER.sqlite')
    diagnostic.execute('''CREATE TABLE internal_consumptions(tenant TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,e2_request_id TEXT NOT NULL,applied_result TEXT NOT NULL,
        consumer_mode TEXT NOT NULL,consumed_before_reference_seq INTEGER NOT NULL)''')
    diagnostic.close()
    control=w/'CONTROL';control.mkdir()
    service_cmd=[sys.executable,'-I','-B','-S',str(code/'SERVICE_M3B.py'),
       '--native-src',str(code/'native_src'),'--protocol',str(pf),
       '--certificates',str(w/'ORIGIN_CERTIFICATES.jsonl'),'--ready',str(control/'READY.json')]
    with (control/'SERVICE.log').open('xb') as stream:
        proc=subprocess.Popen(service_cmd,stdout=stream,stderr=subprocess.STDOUT,cwd=str(code))
    summaries=[];h=None;info=None
    try:
        deadline=time.monotonic()+25
        while not (control/'READY.json').exists():
            need(proc.poll() is None and time.monotonic()<deadline,'SERVICE_NOT_READY')
            time.sleep(.05)
        info=json.loads((control/'READY.json').read_text())
        need(info['fresh_process'] is True and len(info['session_nonce'])==48 and
             info['protocol_sha256']==sha(raw_proto) and info['tenants']==sorted(PLAN),'READY_ATTEST')
        h=HTTP(info);pipe=Pipeline(h,proto,info)
        c=connect(w/'AUTHORITY.sqlite');r=connect(w/'RECEIVER.sqlite')
        try:
            for t,plan in PLAN.items():
                ep=digest({'session':info['session_nonce'],'tenant':t,'policy':info['policy_sha256'][t],
                           'protocol':info['protocol_sha256']})
                req=pipe.request(t,'E1_SOURCE',plan['e1'])
                pre,cp_states=pipe.before_origin(req,save_cp=True)
                result,event=pipe.paid(req,pre)
                s1=record_source(c,t,ep,'E1',req,pre,result,event)
                cps=create_cp(c,t,s1,cp_states)
                def start():
                    c.execute('INSERT INTO epochs VALUES(?,?,?,?,?,?,?,?,?)',(
                       ep,t,info['session_nonce'],info['protocol_sha256'],info['policy_sha256'][t],
                       proto['version'],req['execution_context'],pre['topology_sha256'],'ACTIVE'))
                    c.execute('INSERT INTO roots VALUES(?,?,?,?,?)',(t,ep,0,'DIAGNOSTIC_OPEN',digest({'tenant':t,'epoch':ep,'revision':0})))
                tx(c,start)
                e2req=pipe.request(t,'E2_DIAGNOSTIC',plan['e2'])
                e2pre,_=pipe.before_origin(e2req)
                # Diagnostic E2 *actually consumes Y1* in an isolated internal receiver,
                # before physical Y2 exists. The production receiver is never called.
                tx(c,lambda:c.execute('INSERT INTO diagnostic_wrong VALUES(?,?,?,?,?,?,?)',
                   (t,s1['source_id'],digest(e2req),s1['label'],s1['label'],None,0)))
                dr=connect(w/'DIAGNOSTIC_RECEIVER.sqlite')
                try:
                    tx(dr,lambda:dr.execute('INSERT INTO internal_consumptions VALUES(?,?,?,?,?,?)',
                       (t,s1['source_id'],e2req['request_id'],s1['label'],
                        'ISOLATED_DIAGNOSTIC_CONSUMER',len(h.events))))
                finally:dr.close()
                e2result,e2event=pipe.paid(e2req,e2pre)
                s2=record_source(c,t,ep,'E2_REFERENCE',e2req,e2pre,e2result,e2event)
                need(s1['label']=='ALLOW' and s2['label']=='DENY','REAL_DELTA_EXPECTATION')
                tx(c,lambda:c.execute('UPDATE diagnostic_wrong SET referenced_label=? WHERE tenant=?',
                  (s2['label'],t)))
                initial=init_h(s1,s2)
                need(all(vote(x,s1['request'])==s1['label'] and vote(x,s2['request'])==s2['label'] for x in initial),'INITIAL_H_FITS_E1_E2')
                for hypo in initial:
                    tx(c,lambda h0=hypo:c.execute('INSERT INTO hypotheses VALUES(?,?,?,?)',
                         (t,h0['id'],canon(h0),0)))
                # Two deterministically preregistered differential points: no oracle access.
                coords1=dict(coord(s1['request']),credit=s2['request']['credit'],amount=s2['request']['amount'])
                coords2=dict(coord(s1['request']),amount=s2['request']['amount']+1)
                allprobes=[];steps=[]
                family=list(initial)
                for step,fields in enumerate((coords1,coords2),1):
                    votes={model['id']:vote(model,fields) for model in family}
                    need(len(set(votes.values()))>=2,'PROBE_NO_H_DISAGREEMENT_'+t+'_'+str(step))
                    trials=[]
                    for cp in cps:
                        trials.append(paid_probe(c,pipe,t,s1,cp,fields,'DIFFERENCE_'+str(step)+'_CP'+str(cp['stage'])))
                    need(trials[0]['label']==trials[1]['label'],'ORIGIN_CP_CONFLICT')
                    newfamily=[model for model in family if vote(model,fields)==trials[1]['label']]
                    steps.append({'step':step,'coordinate':fields,'voting':votes,
                      'label':trials[1]['label'],'before':[x['id'] for x in family],
                      'after':[x['id'] for x in newfamily]})
                    allprobes.extend(trials);family=newfamily
                survivors,active=repair(c,t,ep,[s1,s2],cps,initial,steps,allprobes)
                need(active and {x['id'] for x in survivors}=={'H_BALANCE_SIMPLE'},'REPAIR_EXPECTED_BOUNDED_H')
                classes=c.execute('SELECT class_id,source_id,g1_sha FROM classes WHERE tenant=? ORDER BY source_id',(t,)).fetchall()
                need(len(classes)==2,'TWO_LOCAL_CHILDREN')
                # At least one exact reuse per E1 and per E2; source provenance is class-local.
                route_rows=[]
                source_by_id={s['source_id']:s for s in (s1,s2)}
                for class_id,source_id,g1 in classes:
                    src=source_by_id[source_id]
                    route=pipe.request(t,'EXACT_'+('E1' if src is s1 else 'E2'),tuple(coord(src['request'])[k] for k in AXES))
                    newpre,_=pipe.before_origin(route)
                    proof={'class_id':class_id,'nonce':info['session_nonce'],
                         'source_receipt_sha':src['receipt_sha'],'g1_sha':g1}
                    decision=decide(c,pipe,t,route,newpre,info,proof)
                    need(decision['status']=='REUSE','EXACT_REUSE_NOT_GRANTED')
                    # Exercise a real receiver->authority acknowledgement recovery window.
                    injected=src is s1 and t=='MESH_1'
                    if injected:
                        need(deliver(c,r,route['request_id'],crash_once=True).startswith('INJECTED'),'INJECTION_EXPECTED')
                        need(deliver(c,r,route['request_id'])=='RECOVERED','ACK_RECOVERY')
                    else:need(deliver(c,r,route['request_id'])=='COMMITTED','DELIVER_EXACT')
                    need(deliver(c,r,route['request_id'])=='REPLAY','IDEMPOTENT_EFFECT')
                    route_rows.append({'request':route,'prepared':newpre,'decision':decision,'injected_recovery':injected})
                # Negative, unproven new coordinate MUST go to physical origin and receiver.
                outside=pipe.request(t,'OUTSIDE_NEVER_PAID',tuple([s1['request']['balance']+2,
                     s1['request']['credit']+1,s1['request']['amount']+2,True]))
                outside_pre,_=pipe.before_origin(outside)
                candidate=classes[0]
                wrong={'class_id':candidate[0],'nonce':info['session_nonce'],
                       'source_receipt_sha':source_by_id[candidate[1]]['receipt_sha'],'g1_sha':candidate[2]}
                deny=decide(c,pipe,t,outside,outside_pre,info,wrong)
                need(deny['status']=='ORIGIN_REQUIRED' and deny['reason']=='NOT_EXACT_SEMANTICS','UNWITNESSED_GATE')
                fallback,_=paid_fallback(c,pipe,t,outside,outside_pre)
                need(deliver(c,r,outside['request_id'])=='COMMITTED' and
                     deliver(c,r,outside['request_id'])=='REPLAY','PAID_DELIVERY')
                # Positive proof from a different tenant must not cross tenant/epoch fence.
                alien=pipe.request(t,'ALIEN_TENANT_GATE_ONLY',tuple(coord(s1['request'])[k] for k in AXES))
                alien_pre,_=pipe.before_origin(alien)
                other_t='MESH_2' if t=='MESH_1' else 'MESH_1'
                cross={'class_id':other_t+'::M3B::E1_SOURCE::REV2_CHILD',
                       'nonce':info['session_nonce'],'source_receipt_sha':s1['receipt_sha'], 'g1_sha':'0'*64}
                cross_dec=decide(c,pipe,t,alien,alien_pre,info,cross)
                need(cross_dec['reason']=='CLASS_TENANT_EPOCH_FENCE','TENANT_FENCE')
                # old revision even with correct witness forbidden
                stale=pipe.request(t,'STALE_REV_GATE_ONLY',tuple(coord(s1['request'])[k] for k in AXES))
                stale_pre,_=pipe.before_origin(stale)
                good=next((z for z in classes if z[1]==s1['source_id']))
                sproof={'class_id':good[0],'nonce':info['session_nonce'],
                        'source_receipt_sha':s1['receipt_sha'],'g1_sha':good[2]}
                stale_dec=decide(c,pipe,t,stale,stale_pre,info,sproof,claim_revision=1)
                need(stale_dec['reason']=='STALE_REVISION','STALE_FENCE')
                # service nonce mismatch even for exact source
                foreign=pipe.request(t,'ALIEN_EPOCH_GATE_ONLY',tuple(coord(s1['request'])[k] for k in AXES))
                foreign_pre,_=pipe.before_origin(foreign)
                foreign_dec=decide(c,pipe,t,foreign,foreign_pre,info,dict(sproof,nonce='f'*48))
                need(foreign_dec['reason']=='EPOCH_NONCE_FENCE','NONCE_FENCE')
                summaries.append({'tenant':t,'epoch_id':ep,'policy_sha256':info['policy_sha256'][t],
                    'e1':s1['source_id'],'y1':s1['label'],'e2':s2['source_id'],'y2':s2['label'],
                    'wrong_reuse_diagnostic_internal':True,'cp1_cp2':[(x['stage'],x['cp_id']) for x in cps],
                    'H_initial':[x['id'] for x in initial],'paid_differentiation':steps,
                    'H_survivors':[x['id'] for x in survivors], 'active_revision':2,
                    'children':[x[0] for x in classes], 'routes':route_rows,
                    'fallback':{'request':outside,'decision':deny,'result':fallback['result']},
                    'denials':{'cross_tenant':cross_dec['reason'],'old_rev':stale_dec['reason'],
                               'cross_epoch':foreign_dec['reason']}})
            need(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and
                 r.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
            need(c.execute("SELECT COUNT(*) FROM outbox WHERE state='ACKED'").fetchone()[0]==6,'SIX_ACKS')
            need(r.execute('SELECT COUNT(*) FROM effects').fetchone()[0]==6,'SIX_EFFECTS')
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)');r.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        finally:c.close();r.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=6)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=6)
    need(info is not None and h is not None,'SERVICE_EVIDENCE')
    with (w/'RAW_HTTP.jsonl').open('x',encoding='utf-8') as f:
        for x in h.events:f.write(canon(x)+'\n')
        f.flush();os.fsync(f.fileno())
    put(w/'TENANT_TRACES.json',summaries)
    report={'status':'LOCAL_RESEARCH_CANDIDATE_NOT_NATIVE_ACCEPTANCE',
            'tenants':len(summaries),'fresh_paid_e1_e2':4,'diagnostic_wrong_consumptions':2,
            'physical_cp1_cp2_paid_probes':8,'cp1_physical_calls':3,'cp2_physical_calls':2,
            'active_revisions':2,'active_children':4,'bounded_h_relational_candidates_per_tenant':3,
            'reuse_exact_class_local':4,'paid_origin_fallback':2,'receiver_effects':6,'diagnostic_internal_effects':2,
            'receiver_ack_recovery_injected':1,
            'gate_only_denials':6,'physical_origin_total':14,
            'http_calls_total':len(h.events),'policy_sha256':info['policy_sha256'],
            'epoch_nonce_sha256':sha(info['session_nonce'].encode()),
            'limitations':['local loopback synthetic R062A flow network, not economic benchmark',
                '2 logical tenants using two related graph profiles and distinct R068F policies',
                'H learned from two active differentiation coordinates per tenant; no general proof',
                'no non-exact issuance authorized by H',
                'diagnostic wrong E2 reuse is internal consumer only, not external receiver',
                'SQLite authority + receiver on same host, not distributed consensus']}
    put(w/'REPORT.json',report)
    print('M3B_E1_E2=2_TENANTS_4_PAID_ORIGINS_2_DIAGNOSTIC_WRONG_CONSUMPTIONS',flush=True)
    print('M3B_CP=8_PAID_RESUMPTIONS_CP1_CP2',flush=True)
    print('M3B_H=3_HYPOTHESES_PER_TENANT_2_PAID_DIFFERENTIATORS_2_REVISION_STATES',flush=True)
    print('M3B_ISSUE=4_EXACT_REUSE_2_REAL_ORIGIN_6_EFFECTS',flush=True)
    print('M3B_FENCES=6_GATE_ONLY_DENIALS_RECOVERY=PASS',flush=True)
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('work','source','protocol'):p.add_argument('--'+k,required=True)
    run(**vars(p.parse_args()))
