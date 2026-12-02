"""Forensic auditor. Does not import or execute C5Q runner, issuer or deliverer.
Uses preserved independent graph/H auditors; reconstructs the continuous journal
and both real-process fault records without trusting REPORT.json counters.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import shutil
import sqlite3
import tempfile
import zipfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_GRAPH_C5R import audit_graph, check_region
from AUDIT_C5P import hs_family, hp, model_choose

PARENT='P1_R070C5R_C5Q_CONTINUOUS_GRAPH_REAL_CRASH_R001_20261029'
PIN='00a6ca90a8b4a2d1c899a92758e9c988cf5b0fe0460d22ad57f6819da5b6e2e4'
AX=('balance','credit','amount')
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
BOX={'balance':[68,70],'credit':[28,30],'amount':[28,30],'vip':True}
PTS={'RID:DEDUP':(68,30,28),'RID:PENDING':(69,29,30),'RID:BLOCKED':(70,28,28),
     'RID:DURABLE_KILL':(70,28,29),'RID:ROLLBACK_KILL':(70,29,29),'RID:STALE':(70,29,29)}
POST={'RID:DEDUP':'POST:DEDUP','RID:DURABLE_KILL':'POST:DURABLE','RID:ROLLBACK_KILL':'POST:ROLLBACK'}


def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(value,message):
    if not value:raise AssertionError('AUDIT_C5R_'+message)
def coord(t):return {**dict(zip(AX,t)),'vip':True}
def rows(c,table):return [dict(x) for x in c.execute('SELECT * FROM '+table)]
def load(path):return json.loads(Path(path).read_text())
def connection(path):
    c=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True)
    c.row_factory=sqlite3.Row
    ck([tuple(x) for x in c.execute('PRAGMA integrity_check')]==[('ok',)],'SQLITE_INTEGRITY')
    return c


def verify_parent(code,parent,pp,ph,po):
    ck(sha(Path(parent).read_bytes())==PIN,'PARENT_PIN')
    deps=load(code/'DEPENDENCIES_C5R.json')
    ck(deps['parent_id']==PARENT and deps['parent_sha256']==PIN and len(deps['files'])==96,'DEPENDENCY_SCOPE')
    with zipfile.ZipFile(parent) as z:
        ck(z.testzip() is None,'PARENT_CRC')
        m=json.loads(z.read(PARENT+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(m)==132 and set(z.namelist())=={PARENT+'/'+n for n in m}|{PARENT+'/MANIFEST_RESULT_SHA256.json'},'PARENT_SCOPE')
        for n,v in m.items():
            b=z.read(PARENT+'/'+n)
            ck(len(b)==v['bytes'] and sha(b)==v['sha256'],'PARENT_MEMBER')
        for name,digest in deps['files'].items():
            b=(code/name).read_bytes()
            ck(sha(b)==digest and b==z.read(PARENT+'/KOD/'+name),'PARENT_CODE_'+name)
    seen=set()
    for path in (parent,pp,ph,po):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.endswith('ORIGIN_CERTIFICATES.jsonl'):
                    for line in z.read(name).decode().splitlines():
                        r=json.loads(line)['request']
                        if r['tenant_id']=='MESH_2':seen.add(tuple(r[k] for k in AX))
                elif Path(path)==Path(po) and name.endswith('API.jsonl'):
                    for line in z.read(name).decode().splitlines():
                        r=json.loads(line).get('response',{})
                        if r.get('kind')=='ORIGIN' and 'coord' in r:seen.add(tuple(r['coord'][k] for k in AX))
    return seen


def check(work,code,parent,pp,ph,po,finite=True):
    work=Path(work);code=Path(code)
    historical=verify_parent(code,parent,pp,ph,po)
    ck({p.relative_to(work).as_posix() for p in work.rglob('*.sqlite')}=={'LIVE.sqlite','DIAGNOSTIC_RECEIVER.sqlite'},'ONE_LIVE_HISTORY')
    ck(not (work/'CASES').exists() and not (work/'BASE.sqlite').exists(),'NO_SNAPSHOT_FORKS')
    graph=audit_graph(work,code,ph,po,finite=finite)
    epochs=graph['epochs'];binding=graph['binding'];wsha=sha((code/'WORKER_C5R.py').read_bytes())
    ck(load(work/'PRIOR_SEMANTIC_STATES.json')=={'parent':PIN,'points':[list(t) for t in sorted(historical)]},'HISTORICAL_STATES')
    c=connection(work/'LIVE.sqlite')
    try:
        tables={n:rows(c,n) for n in ('fences','hypotheses','checkpoints','paid','observations','diagnostic',
                                    'repairs','certificates','graph_proofs','preparations','effects','receiver','delivery_receipts','events','selections')}
    finally:c.close()
    paid={x['id']:x for x in tables['paid']};receipts={}
    ck(len(paid)==21 and sum(x['epoch']==epochs[0] for x in paid.values())==16,'PAID_SCOPE')
    for rid,x in paid.items():
        item=json.loads(x['receipt']);r=item['response']
        ck(graph['calls'].get((x['epoch'],rid))=={**item,'status':200},'PAID_RAW_HTTP')
        ck(x['label']==r['label'] and x['coord']==js(r['coord']) and item['request']['kind']==x['kind'],'PAID_BIND')
        receipts[rid]=item
    cp=tables['checkpoints'];ck(len(cp)==3 and {x['stage'] for x in cp}=={'CP1','CP2','CP3'},'CHECKPOINTS')
    for x in cp:
        item=json.loads(x['response']);r=item['response']
        ck(graph['cps'][(x['epoch'],x['id'])]=={**item,'status':200},'CP_RAW')
        ck(r['stage']==x['stage'] and x['source_coord']==js(coord((65,28,29))) and x['epoch']==epochs[0],'CP_SOURCE')
    for rid,item in receipts.items():
        req=item['request'];r=item['response']
        if req['kind']=='SELECT_RESUME':
            source=next(x for x in cp if x['id']==r['checkpoint_id'])
            ck({**json.loads(source['source_coord']),**req['changes']}==r['coord'] and source['stage']==r['mode'],'CP_RECONSTRUCTION')
    diagnostic=connection(work/'DIAGNOSTIC_RECEIVER.sqlite')
    dd=rows(diagnostic,'effects');diagnostic.close()
    ck(len(dd)==1 and dd[0]['used_label']=='ALLOW' and dd[0]['action']=='PERMIT' and dd[0]['reference_label']=='DENY'
       and dd[0]['before_api_seq']<receipts['E2_REFERENCE']['request']['seq'],'REAL_DIAGNOSTIC_CONSUMPTION')
    dr=tables['diagnostic'];ck(len(dr)==1 and dr[0]['origin_e1']=='E1_SOURCE' and dr[0]['origin_e2']=='E2_REFERENCE'
       and dr[0]['consumed_old_label']=='ALLOW' and dr[0]['actual_label']=='DENY','DIAGNOSTIC_PROVENANCE')
    htable=tables['hypotheses'];ck(len(htable)==1,'H_ONE')
    hrow=htable[0];h=json.loads(hrow['model'])
    ck(hrow['id']==hrow['sha']==dg(h) and h=={'id':'R_65_61','kind':'REL','b':65,'t':61},'H_HASH')
    hs=hs_family();ck(len(hs)==49,'FAMILY')
    e1=receipts['E1_SOURCE']['response'];e2=receipts['E2_REFERENCE']['response']
    ck(e1['coord']==coord((65,28,29)) and e2['coord']==coord((63,22,30)),'SOURCE_POINTS')
    hs=[x for x in hs if hp(x,e1['coord'])==e1['label'] and hp(x,e2['coord'])==e2['label']]
    ck(len(hs)==28,'FAMILY_AFTER_SEEDS')
    seen={dg(e1['coord']),dg(e2['coord'])}
    obs=sorted(tables['observations'],key=lambda x:x['seq']);ck([x['seq'] for x in obs]==list(range(6)),'H_OBSERVATION_ORDER')
    for i,row in enumerate(obs):
        tag=('DELTA_BAL' if i==0 else 'DELTA_CREDIT_AMOUNT' if i==1 else 'ADAPT_'+str(i-2))
        ck(row['stage']==row['probe_id']==tag,'OBS_STAGE')
        pt=json.loads(row['point']);actual=receipts[tag]['response']
        ck(pt==actual['coord'] and row['label']==actual['label'],'OBS_PAID')
        if i==0:ck(pt==coord((63,28,29)),'DELTA_BAL')
        elif i==1:ck(pt==coord((65,22,30)),'DELTA_CREDIT_AMOUNT')
        else:ck(pt==model_choose(hs,seen),'ADAPTIVE_SELECTION')
        ck(json.loads(row['before_h'])==[x['id'] for x in hs],'H_BEFORE')
        hs=[x for x in hs if hp(x,pt)==actual['label']]
        ck(json.loads(row['after_h'])==[x['id'] for x in hs],'H_ELIMINATION')
        seen.add(dg(pt))
    ck(hs==[h],'H_WINNER')
    validation=[{'id':'VALIDATE_ALLOW','q':coord((66,25,28)),'label':'ALLOW'},
                {'id':'VALIDATE_DENY','q':coord((64,25,28)),'label':'DENY'}]
    validation2=[{**x,'id':'E2_VALID_'+x['label']} for x in validation]
    for index,values in enumerate((validation,validation2)):
        for x in values:
            r=receipts[x['id']]['response']
            ck(r['coord']==x['q'] and r['label']==x['label'] and r['epoch']==epochs[index],'PROSPECTIVE_VALIDATION')
    cpsha=dg([{'stage':x['stage'],'ticket':x['id']} for x in sorted(cp,key=lambda x:x['stage'])])
    first=dg({'source':e1['mac'],'mismatch':e2['mac'],'cp':cpsha,'h':hrow['sha'],'validation':validation})
    second=dg({'epoch':epochs[1],'h':hrow['sha'],'fresh_paid':validation2,'parent_repair':first})
    repairs={x['id']:x for x in tables['repairs']};ck(set(repairs)=={first,second},'REPAIR_IDS')
    for ident,ep,vals,newg in [(first,epochs[0],validation,dg({'old':dg(G1),'hypothesis':h})),
                               (second,epochs[1],validation2,dg({'new_epoch_revalidation':validation2}))]:
        r=repairs[ident]
        ck(r['epoch']==ep and r['h_sha']==hrow['sha'] and r['validation_sha']==dg(vals)
           and r['cp_sha']==cpsha and r['old_g1_sha']==dg(G1) and r['new_g1_sha']==newg
           and r['receipt_e1']=='E1_SOURCE' and r['receipt_e2']=='E2_REFERENCE','REPAIR_LINEAGE')
    certs={x['id']:x for x in tables['certificates']};proofs={x['cert_id']:x for x in tables['graph_proofs']}
    ck(len(certs)==2 and set(certs)==set(proofs),'CERTIFICATE_COUNT')
    byepoch={x['epoch']:x for x in certs.values()};ck(set(byepoch)==set(epochs),'CERT_EPOCHS')
    for ep,revision,repair,source in [(epochs[0],2,first,'E1_SOURCE'),(epochs[1],4,second,'E2_VALID_ALLOW')]:
        x=byepoch[ep];gr=proofs[x['id']];math=json.loads(gr['proof_json'])
        ck(x['tenant']=='MESH_2' and x['revision']==revision and x['status']=='REVOKED' and x['label']=='ALLOW'
           and x['box']==js(BOX) and x['h_sha']==hrow['sha'] and x['repair_sha']==repair
           and x['program_sha']==binding and x['worker_sha']==wsha,'CERT_BINDINGS')
        ck(gr['source_id']==source and gr['source_receipt_sha']==dg(receipts[source]) and gr['proof_sha']==dg(math),'CERT_SOURCE')
        check_region(math,graph['protocol'],binding,finite)
        lo=receipts[x['lo']]['response'];hi=receipts[x['hi']]['response']
        ck(lo['coord']==coord((68,28,30)) and hi['coord']==coord((70,30,28))
           and lo['epoch']==hi['epoch']==ep and lo['label']==hi['label']=='ALLOW','CERT_ENDPOINTS')
        ck(math['lower_graph']==lo['prepared']['flow_graph'] and math['edge_flows']==lo['origin_receipt']['edge_flows']
           and math['flow_value']==lo['origin_receipt']['max_flow'],'PAID_GRAPH_PROOF')
        content={k:x[k] for k in ('tenant','epoch','revision','label','lo','hi','h_sha','repair_sha','worker_sha','program_sha')}
        content.update({'box':BOX,'graph_proof_sha':gr['proof_sha'],'source_id':source,
                        'source_receipt_sha':gr['source_receipt_sha'],'g1_sha':dg(G1)})
        ck(x['id']==dg(content),'CERT_ID')
    preps={x['id']:x for x in tables['preparations']};ck(set(preps)==set(PTS),'PREPARATIONS_SCOPE')
    for rid,x in preps.items():
        response=json.loads(x['response'])
        ck(graph['preps'][(x['epoch'],rid)]['response']==response and x['response_sha']==dg(response),'SIGNED_PREPARATION')
        ck(x['coord']==js(coord(PTS[rid]))==js(response['coord']),'PREPARED_POINT')
    events=sorted(tables['events'],key=lambda x:x['seq'])
    ck([x['seq'] for x in events]==list(range(1,len(events)+1)),'CONTINUOUS_EVENT_SEQUENCE')
    for x in events:x['detail']=json.loads(x['detail'])
    def select(op,rid=None):return [x for x in events if x['op']==op and (rid is None or x['rid']==rid)]
    def one(op,rid=None):
        a=select(op,rid);ck(len(a)==1,'UNIQUE_EVENT_'+op+'_'+str(rid));return a[0]
    ck(one('WRONG_DIAGNOSTIC_CONSUMED')['seq']==dr[0]['consumed_before_e2']
       and one('PAID_ORIGIN','E1_SOURCE')['seq']<one('WRONG_DIAGNOSTIC_CONSUMED')['seq']<one('PAID_ORIGIN','E2_REFERENCE')['seq'],'DIAGNOSTIC_ORDER')
    ck({x['rid'] for x in select('PAID_ORIGIN')}==set(paid) and len(select('PAID_ORIGIN'))==21,'PAID_EVENT_COVERAGE')
    for x in select('PAID_ORIGIN'):
        r=receipts[x['rid']]['response'];ck(x['detail']=={'coord':r['coord'],'label':r['label'],'mode':r['mode']},'PAID_EVENT_CONTENT')
    for rid,x in preps.items():
        ck(one('PREPARE_REQUEST',rid)['detail']=={'epoch':x['epoch'],'response_sha':x['response_sha']},'PREP_EVENT')
    ck(one('PAID_ORIGIN','VALIDATE_DENY')['seq']<one('REPAIR_PROMOTED')['seq'],'VALIDATION_BEFORE_ACTIVATION')
    ck(one('PAID_ORIGIN','E2_VALID_DENY')['seq']<one('H_REVALIDATED_NEW_EPOCH')['seq'],'NEW_VALIDATION_BEFORE_ACTIVATION')
    # Replay only durable state transitions; logs from killed uncommitted transactions must be absent.
    state={'epoch':None,'revision':None,'status':None};issued={};receiver={};acks=set();active=set();seen_paid=[]
    all_effects={x['id']:x for x in tables['effects']}
    allowed={'OPEN_EPOCH','CONTROL_TENANT_REAL','PAID_ORIGIN','CHECKPOINT','WRONG_DIAGNOSTIC_CONSUMED','H_ELIMINATE',
             'REPAIR_PROMOTED','GRAPH_CONTRACT_BOUND','CERTIFY_GRAPH','PREPARE_REQUEST','ISSUE_ISSUED','ISSUE_DUPLICATE','ISSUE_DENIED',
             'Q_ACTOR_FINISHED','Q_RECEIVER_COMMITTED','Q_RECEIVER_ALREADY_DURABLE','Q_ACK_COMMITTED','Q_ACK_REPEAT',
             'R_DELTA_COMPUTED','R_CHECKPOINT_SELECTION','Q_PROCESS_SIGKILL','REVOKE','Q_DELIVERY_DENIED','EPOCH_ROTATE','H_REVALIDATED_NEW_EPOCH'}
    for e in events:
        op=e['op'];rid=e['rid'];detail=e['detail'];ck(op in allowed,'UNKNOWN_OP')
        if op=='OPEN_EPOCH':
            ck(state['epoch'] is None and rid==epochs[0],'OPEN_ONCE');state={'epoch':rid,'revision':0,'status':'DIAGNOSTIC'}
        elif op=='PAID_ORIGIN':seen_paid.append(receipts[rid]['response'])
        elif op=='REPAIR_PROMOTED':
            ck(state['status']=='DIAGNOSTIC' and rid==first,'INITIAL_REPAIR');state.update(revision=2,status='ACTIVE')
        elif op=='CERTIFY_GRAPH':
            cr=certs[rid];ck(state['status']=='ACTIVE' and (cr['epoch'],cr['revision'])==(state['epoch'],state['revision']),'CERT_ACTIVE_REVISION')
            ck(cr['lo'] in {x['rid'] for x in events if x['op']=='PAID_ORIGIN' and x['seq']<e['seq']}
               and cr['hi'] in {x['rid'] for x in events if x['op']=='PAID_ORIGIN' and x['seq']<e['seq']},'ENDPOINTS_BEFORE_CERT')
            active.add(rid)
        elif op=='ISSUE_ISSUED':
            ck(rid not in issued and state['status']=='ACTIVE' and detail['proof'] in active,'ISSUE_FENCE')
            effect=all_effects[rid];cr=certs[detail['proof']]
            ck(effect['epoch']==cr['epoch']==state['epoch'] and effect['revision']==cr['revision']==state['revision']
               and effect['cert_id']==cr['id'] and detail['coord']==coord(PTS[rid])
               and effect['coord']==js(detail['coord']) and effect['label']==cr['label']=='ALLOW'
               and effect['h_sha']==hrow['sha'] and effect['tenant']=='MESH_2','ISSUE_CONTENT')
            ck(preps[rid]['epoch']==state['epoch'] and one('PREPARE_REQUEST',rid)['seq']<e['seq'],'PREP_BEFORE_ISSUE')
            ck(tuple(detail['coord'][k] for k in AX) not in historical and not any(r['coord']==detail['coord'] for r in seen_paid),'SEMANTIC_NOVEL_BEFORE_ISSUE')
            ck(all(G1[k][0]<=detail['coord'][k]<=G1[k][1] and BOX[k][0]<=detail['coord'][k]<=BOX[k][1] for k in AX),'ORIGINAL_G1')
            issued[rid]='PENDING'
        elif op=='ISSUE_DUPLICATE':
            ck(rid in issued and rid=='RID:DEDUP' and detail['coord']==coord(PTS[rid]) and detail['proof']==all_effects[rid]['cert_id'],'DUPLICATE_PAYLOAD')
        elif op=='ISSUE_DENIED':
            ck(rid in ('RID:BLOCKED','RID:STALE') and rid not in issued and state['status']!='ACTIVE','DENIED_NO_NEW_EFFECT')
        elif op=='Q_RECEIVER_COMMITTED':
            ck(issued.get(rid)=='PENDING' and rid not in receiver and state['status']=='ACTIVE'
               and all_effects[rid]['epoch']==state['epoch'] and all_effects[rid]['revision']==state['revision'],'DELIVERY_CURRENT_FENCE')
            receiver[rid]=e['seq']
        elif op=='Q_RECEIVER_ALREADY_DURABLE':ck(rid in receiver,'RECOVERY_DURABLE_ONLY')
        elif op=='Q_ACK_COMMITTED':
            ck(rid in receiver and rid not in acks and issued[rid]=='PENDING','ACK_ONCE')
            acks.add(rid);issued[rid]='ACKED'
        elif op=='Q_ACK_REPEAT':ck(rid in acks,'REPEAT_AFTER_ACK')
        elif op=='REVOKE':
            ck(state['status']=='ACTIVE' and detail=={'status':'REVOKED'},'REVOKE_ACTIVE')
            state['revision']+=1;state['status']='OFF';active.clear()
            for key in issued:
                if issued[key]=='PENDING' and key not in receiver:issued[key]='CANCELLED'
        elif op=='Q_DELIVERY_DENIED':ck(rid=='RID:PENDING' and issued[rid]=='CANCELLED' and rid not in receiver,'CANCELLED_NOT_DELIVERED')
        elif op=='EPOCH_ROTATE':
            ck(state=={'epoch':epochs[0],'revision':3,'status':'OFF'} and rid==epochs[1],'ROTATION_CAS')
            state={'epoch':rid,'revision':4,'status':'REVALIDATION_REQUIRED'}
        elif op=='H_REVALIDATED_NEW_EPOCH':
            ck(state['status']=='REVALIDATION_REQUIRED' and rid==second,'REVALIDATION');state['status']='ACTIVE'
    ck(set(issued)=={'RID:DEDUP','RID:PENDING','RID:DURABLE_KILL','RID:ROLLBACK_KILL'},'ISSUED_SCOPE')
    ck(set(receiver)==acks==set(POST),'ACK_RECEIVER_SCOPE')
    ck(set(all_effects)==set(issued),'EFFECT_SCOPE')
    for rid,status in issued.items():ck(all_effects[rid]['status']==status and all_effects[rid]['ack']==int(status=='ACKED'),'FINAL_EFFECT_STATE')
    fenced={x['tenant']:x for x in tables['fences']};ck(set(fenced)=={'MESH_1','MESH_2'},'TENANTS')
    f=fenced['MESH_2'];ck({k:f[k] for k in state}==state=={'epoch':epochs[1],'revision':5,'status':'OFF'},'FINAL_FENCE')
    ck(f['worker_sha']==wsha and f['program_sha']==binding and f['h_sha']==hrow['sha'] and f['repair_sha']==second,'FINAL_FENCE_BINDINGS')
    ck(fenced['MESH_1']=={'tenant':'MESH_1','epoch':'CONTROL_EPOCH','revision':2,'status':'ACTIVE',
                        'worker_sha':'0'*64,'program_sha':'0'*64,'h_sha':'0'*64,'repair_sha':'CONTROL_UNTOUCHED'},'CONTROL_UNCHANGED')
    rr={x['id']:x for x in tables['receiver']};dd={x['id']:x for x in tables['delivery_receipts']}
    ck(set(rr)==set(dd)==set(POST),'DURABLE_SCOPE')
    for rid in POST:
        effect=all_effects[rid]
        body={k:(json.loads(effect[k]) if k=='coord' else effect[k]) for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
        ck(rr[rid]=={'id':rid,'epoch':effect['epoch'],'label':effect['label']} and dd[rid]['payload']==js(body) and dd[rid]['sha256']==dg(body),'RECEIVER_FULL_PAYLOAD')
        for op in ('Q_RECEIVER_COMMITTED','Q_ACK_COMMITTED'):
            ck(one(op,rid)['detail']['payload_sha256']==dg(body),'DELIVERY_EVENT_DIGEST')
        post=POST[rid];r=receipts[post]['response']
        ck(r['coord']==json.loads(effect['coord']) and r['label']==effect['label'] and r['epoch']==effect['epoch'],'PAID_POST_MATCH')
        ck(one('ISSUE_ISSUED',rid)['seq']<one('Q_RECEIVER_COMMITTED',rid)['seq']<one('Q_ACK_COMMITTED',rid)['seq']<one('PAID_ORIGIN',post)['seq'],'ISSUE_DELIVERY_ACK_POST_ORDER')
    ck(len(select('ISSUE_DUPLICATE','RID:DEDUP'))==11,'DEDUP_COUNT')
    driver=one('OPEN_EPOCH')['detail']['driver_pid'];actor_rows=select('Q_ACTOR_FINISHED','RID:DEDUP')
    for role in ('issue','deliver'):
        acts=[x['detail'] for x in actor_rows if x['detail']['role']==role]
        ck(len(acts)==12 and len({x['pid'] for x in acts})==12 and all(type(x['pid']) is int and x['pid']>0 and x['pid']!=driver for x in acts),'TWELVE_PROCESSES_'+role)
        if role=='issue':ck(sum(x['status']=='ISSUED' for x in acts)==1 and sum(x['status']=='DUPLICATE' for x in acts)==11,'ISSUER_RESULTS')
        else:ck(sum(x['effect_created'] for x in acts)==1 and all(x['status'] in ('DELIVERED','RECONCILED','ALREADY_ACKED') for x in acts),'DELIVERY_RESULTS')
    fault_pids=[]
    for stage,rid,expected in [('AFTER_RECEIVER_COMMIT','RID:DURABLE_KILL',1),('BEFORE_RECEIVER_COMMIT','RID:ROLLBACK_KILL',0)]:
        folder=work/'FAULTS'/stage;record=load(folder/'KILL_RESULT.json');marker=load(folder/'READY.json')
        ev=one('Q_PROCESS_SIGKILL',rid);pid=record['pid'];fault_pids.append(pid)
        observed={'receiver':expected,'receipts':expected,'status':'PENDING','ack':0}
        ck(record['stage']==stage and record['rid']==rid and record['signal']==9 and record['returncode']==-9,'REAL_SIGKILL_STATUS')
        ck(record['before']==record['after']==observed,'KILL_OBSERVATIONS')
        ck(record['marker']==marker=={'stage':stage,'rid':rid,'pid':pid} and not (folder/'NEVER_RELEASED.go').exists(),'EXACT_CRASH_BARRIER')
        ck(ev['detail']=={'stage':stage,'pid':pid,'record_sha256':dg(record),'returncode':-9},'KILL_EVIDENCE_BIND')
        ck(pid!=driver and all(x['detail'].get('pid')!=pid for x in select('Q_ACTOR_FINISHED')),'KILLED_BEFORE_RETURN')
        commit=one('Q_RECEIVER_COMMITTED',rid);ack=one('Q_ACK_COMMITTED',rid)
        ck(ack['detail']['pid']!=pid and ack['seq']>ev['seq'],'RECOVERED_BY_NEW_PROCESS')
        if expected:
            ck(commit['detail']['pid']==pid and commit['seq']<ev['seq']<one('REVOKE','RV:E1')['seq']<ack['seq']<one('EPOCH_ROTATE')['seq'],'POST_COMMIT_CRASH_AND_REVOKE')
        else:
            ck(commit['detail']['pid']!=pid and ev['seq']<commit['seq']<ack['seq'],'UNCOMMITTED_TRANSACTION_ROLLED_BACK')
    ck(len(set(fault_pids))==2,'TWO_DIFFERENT_CRASH_PROCESSES')
    preflight=load(work/'PREFLIGHT.json');blocked=one('Q_ACTOR_FINISHED','RID:BLOCKED')['detail']
    ck(preflight=={'stage':'ISSUE_PREFLIGHT','rid':'RID:BLOCKED','pid':blocked['pid']} and blocked['status']=='DENIED','PREFLIGHT_RECHECK')
    ck(one('REVOKE','RV:E1')['seq']<one('ISSUE_DENIED','RID:BLOCKED')['seq'] and one('REVOKE','RV:E1')['seq']<one('Q_DELIVERY_DENIED','RID:PENDING')['seq'],'REVOCATION_DENIAL_ORDER')
    ck(one('EPOCH_ROTATE')['seq']<one('ISSUE_DENIED','RID:STALE')['seq']<one('H_REVALIDATED_NEW_EPOCH')['seq'],'STALE_EPOCH_DENIAL')
    delta={k:{'E1':e1['coord'][k],'E2':e2['coord'][k]} for k in ('balance','credit','amount','vip') if e1['coord'][k]!=e2['coord'][k]}
    de=one('R_DELTA_COMPUTED','E1_E2')
    ck(de['detail']=={'source':'E1_SOURCE','reference':'E2_REFERENCE','differences':delta} and one('PAID_ORIGIN','E2_REFERENCE')['seq']<de['seq'],'DELTA_DERIVED_FROM_PAIR')
    selections={x['id']:x for x in tables['selections']}
    expected_ids={'DELTA_BAL','DELTA_CREDIT_AMOUNT',*[f'ADAPT_{i}' for i in range(4)],
                  'R_DEMAND_ONLY','R_VERSION_FALLBACK','R_CONTEXT_STOP','R_STALE_E1'}
    ck(set(selections)==expected_ids and len(select('R_CHECKPOINT_SELECTION'))==10,'SELECTION_SCOPE')
    for rid,row in selections.items():
        req=json.loads(row['request']);rep=json.loads(row['response'])
        ck(graph['selections'][(row['epoch'],rid)]=={'request':req,'response':rep,'status':200} and row['response_sha']==dg(rep),'SELECTION_RAW_BIND')
        ev=one('R_CHECKPOINT_SELECTION',rid)
        if rid in ('DELTA_BAL','DELTA_CREDIT_AMOUNT'):
            ck(req['required_fields']==sorted(delta) and set(req['changes'])<set(delta) and all(v==e2['coord'][k] for k,v in req['changes'].items()) and de['seq']<ev['seq'],'DELTA_REQUIRED_FIELDS_NOT_LOST')
        ck(ev['detail']=={'selection_sha':dg(rep['selection']),'status':rep['kind']},'SELECTION_EVENT')
        if rep['kind']=='ORIGIN':ck(ev['seq']<one('PAID_ORIGIN',rid)['seq'],'SELECT_BEFORE_USE')
        else:ck(rid not in paid and rid not in all_effects,'DENIED_NO_PAID_NO_ISSUE')
    ck(one('R_CHECKPOINT_SELECTION','R_CONTEXT_STOP')['seq']<one('REPAIR_PROMOTED')['seq'],'FAILURE_KEPT_IN_DIAGNOSTIC_PHASE')
    ck(one('EPOCH_ROTATE')['seq']<one('R_CHECKPOINT_SELECTION','R_STALE_E1')['seq']<one('H_REVALIDATED_NEW_EPOCH')['seq'],'OLD_SOURCE_EPOCH_DENIAL')
    report=load(work/'REPORT.json')
    expected_report={'status':'PASS_LOCAL_C5R_LATEST_LEGAL_CHECKPOINT_CONTINUOUS','parent_sha256':PIN,
                     'h_initial':49,'h_after_seeds':28,'learned_h':h,'checkpoint_resumptions':8,
                     'physical_origin_total':23,'original_http_events':94,'main_databases':1,'snapshot_forks':0,
                     'epochs':2,'actual_sigkills':2,'terminated_returncodes':[-9,-9],
                     'certified_delivered_novel_states':3,'post_issue_paid_matches':3,'receiver_effects':3,
                     'pending_cancelled':1,'blocked_after_revocation':1,'stale_epoch_denied':1,
                     'dedup_issue_processes':12,'dedup_delivery_processes':12,'unchanged_parent_code_files':96}
    ck(all(report.get(k)==v for k,v in expected_report.items()),'REPORT_DERIVED_COUNTS')
    return {'status':'PASS_INDEPENDENT_OFFLINE_C5R','parent_sha256':PIN,'main_history_databases':1,
            'snapshot_forks':0,'fresh_graph_origins':23,'original_http_events':94,'checkpoint_resumptions':8,
            'independent_flow_algorithm':'EDMONDS_KARP','new_issued_requests':4,'cancelled_pending_requests':1,
            'novel_delivered_states':3,'post_issue_matches':3,'durable_receiver_effects':3,'epochs':2,
            'actual_sigkill_returncodes':[-9,-9],'dedup_issue_processes':12,'dedup_delivery_processes':12,
            'durable_reconciled_after_revocation':True,'uncommitted_receiver_rolled_back':True,
            'final_authority_off':True,'unchanged_parent_code_files':96,'event_count':len(events),'automatic_cp_stage_counts':{'CP1':1,'CP2':6,'CP3':1},'selection_denials':2,'original_native_selector_executed':True,
            'trust_scope':'TRUSTED_SINGLE_HOST_KNOWN_POLICY_NOT_POWER_FAILURE_NOT_REMOTE_ATTESTATION'}


def negatives(work,code,parent,pp,ph,po):
    sqls=[('PAID_LABEL',"UPDATE paid SET label='DENY' WHERE id='E1_SOURCE'"),
          ('CP_STAGE',"UPDATE checkpoints SET stage='CP2' WHERE stage='CP1'"),
          ('OBS_LABEL',"UPDATE observations SET label='ALLOW' WHERE stage='DELTA_BAL'"),
          ('OBS_SURVIVORS',"UPDATE observations SET after_h='[]' WHERE seq=5"),
          ('REPAIR_G1',"UPDATE repairs SET old_g1_sha='widened'"),
          ('CERT_ACTIVE_AFTER_REVOKE',"UPDATE certificates SET status='ACTIVE' WHERE revision=2"),
          ('CERT_REVISION',"UPDATE certificates SET revision=3 WHERE revision=4"),
          ('PREPARATION_ABSENT',"DELETE FROM preparations WHERE id='RID:DURABLE_KILL'"),
          ('EFFECT_LABEL',"UPDATE effects SET label='DENY' WHERE id='RID:DEDUP'"),
          ('EFFECT_OLD_EPOCH',"UPDATE effects SET epoch='old' WHERE id='RID:ROLLBACK_KILL'"),
          ('CANCELLED_BECOMES_ACK',"UPDATE effects SET status='ACKED',ack=1 WHERE id='RID:PENDING'"),
          ('RECEIVER_LABEL',"UPDATE receiver SET label='DENY' WHERE id='RID:DEDUP'"),
          ('UNDELIVERED_INJECTED',"INSERT INTO receiver VALUES('RID:PENDING','forged','ALLOW')"),
          ('ACK_EVENT_REMOVED',"UPDATE events SET op='Q_ACK_REPEAT' WHERE op='Q_ACK_COMMITTED' AND rid='RID:DURABLE_KILL'"),
          ('CONTROL_CHANGED',"UPDATE fences SET revision=3 WHERE tenant='MESH_1'"),
          ('FINAL_AUTHORITY_ACTIVE',"UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")]
    extra=['RANGE_REHASH','FLOW_REHASH','RECEIPT_REHASH','FAULT_RETURN_RESEAL','FAULT_OBSERVATION_RESEAL',
           'FAULT_PID_RESEAL','ACK_BEFORE_REVOKE','DUPLICATE_PROCESS_PID']
    results=[]
    for name in [x[0] for x in sqls]+extra:
        with tempfile.TemporaryDirectory(prefix='P1_C5R_NEG_') as directory:
            temp=Path(directory)/'WORK';shutil.copytree(work,temp)
            c=sqlite3.connect(temp/'LIVE.sqlite')
            try:
                if name in dict(sqls):
                    before=c.total_changes;c.execute(dict(sqls)[name]);ck(c.total_changes>before,'NONVACUOUS_MUTATION')
                elif name in ('RANGE_REHASH','FLOW_REHASH'):
                    ident,raw=c.execute('SELECT cert_id,proof_json FROM graph_proofs LIMIT 1').fetchone();m=json.loads(raw)
                    if name=='RANGE_REHASH':m['box']['balance'][1]=71
                    else:m['flow_value']+=1
                    c.execute('UPDATE graph_proofs SET proof_json=?,proof_sha=? WHERE cert_id=?',(js(m),dg(m),ident))
                elif name=='RECEIPT_REHASH':
                    ident,raw=c.execute("SELECT id,payload FROM delivery_receipts WHERE id='RID:DEDUP'").fetchone();m=json.loads(raw);m['label']='DENY'
                    c.execute('UPDATE delivery_receipts SET payload=?,sha256=? WHERE id=?',(js(m),dg(m),ident))
                elif name.startswith('FAULT_'):
                    folder=temp/'FAULTS/AFTER_RECEIVER_COMMIT';m=load(folder/'KILL_RESULT.json')
                    if name=='FAULT_RETURN_RESEAL':m['returncode']=0
                    elif name=='FAULT_OBSERVATION_RESEAL':m['before']['receiver']=0;m['after']['receiver']=0
                    else:
                        m['pid']+=1000000;m['marker']['pid']=m['pid'];(folder/'READY.json').write_text(js(m['marker'])+'\n')
                    (folder/'KILL_RESULT.json').write_text(js(m)+'\n')
                    detail={'stage':m['stage'],'pid':m['pid'],'record_sha256':dg(m),'returncode':m['returncode']}
                    c.execute("UPDATE events SET detail=? WHERE op='Q_PROCESS_SIGKILL' AND rid='RID:DURABLE_KILL'",(js(detail),))
                elif name=='ACK_BEFORE_REVOKE':
                    a=c.execute("SELECT seq,op,rid,detail FROM events WHERE op='Q_ACK_COMMITTED' AND rid='RID:DURABLE_KILL'").fetchone()
                    b=c.execute("SELECT seq,op,rid,detail FROM events WHERE op='REVOKE' AND rid='RV:E1'").fetchone()
                    c.execute('UPDATE events SET op=?,rid=?,detail=? WHERE seq=?',(*a[1:],b[0]))
                    c.execute('UPDATE events SET op=?,rid=?,detail=? WHERE seq=?',(*b[1:],a[0]))
                else:
                    data=c.execute("SELECT seq,detail FROM events WHERE op='Q_ACTOR_FINISHED' AND rid='RID:DEDUP'").fetchall()
                    relevant=[(seq,json.loads(raw)) for seq,raw in data if json.loads(raw)['role']=='issue']
                    relevant[1][1]['pid']=relevant[0][1]['pid']
                    c.execute('UPDATE events SET detail=? WHERE seq=?',(js(relevant[1][1]),relevant[1][0]))
                c.commit()
            finally:c.close()
            try:check(temp,code,parent,pp,ph,po,finite=False)
            except (AssertionError,ValueError,KeyError,IndexError,TypeError,sqlite3.Error,StopIteration) as exc:
                results.append({'mutation':name,'rejected':True,'reason':str(exc)[:200]})
            else:raise AssertionError('AUDIT_C5R_MUTATION_ACCEPTED_'+name)
    ck(len(results)==24,'NEGATIVE_COUNT')
    return results



def selector_negatives(work,code,parent,pp,ph,po):
    """Reseal HMAC and the corresponding SQLite receipt with disclosed EXPIRED keys.
    Attacks must fail independent semantics, not merely a stale digest/MAC.
    """
    import hmac
    cases=['SELECT_EARLIER_LEGAL','SELECT_ILLEGAL_LATE','CATALOG_MUTABLE_RESEAL','CATALOG_SOURCE_RESEAL',
           'VERSION_REJECTION_ERASED','CP3_DUAL_STALE_RESEAL','NO_LEGAL_FALSE_EXECUTION','OLD_EPOCH_REINTRODUCED']
    results=[]
    for name in cases:
        with tempfile.TemporaryDirectory(prefix='P1_C5R_SELECT_NEG_') as td:
            temp=Path(td)/'WORK';shutil.copytree(work,temp)
            folder='E2' if name=='OLD_EPOCH_REINTRODUCED' else 'E1'
            target=('DELTA_BAL' if name=='SELECT_ILLEGAL_LATE' else 'R_VERSION_FALLBACK' if name=='VERSION_REJECTION_ERASED'
                    else 'R_CONTEXT_STOP' if name=='NO_LEGAL_FALSE_EXECUTION' else 'R_STALE_E1' if name=='OLD_EPOCH_REINTRODUCED' else 'R_DEMAND_ONLY')
            path=temp/'SESSIONS'/folder/'API.jsonl';items=[json.loads(x) for x in path.read_text().splitlines()]
            item=next(x for x in items if x['request']['request_id']==target);r=item['response'];sel=r['selection']
            if name in ('SELECT_EARLIER_LEGAL','SELECT_ILLEGAL_LATE','NO_LEGAL_FALSE_EXECUTION'):
                stage={'SELECT_EARLIER_LEGAL':2,'SELECT_ILLEGAL_LATE':3,'NO_LEGAL_FALSE_EXECUTION':1}[name]
                selected=next(x['checkpoint_id'] for x in sel['catalog'] if x['stage_index']==stage)
                sel['selected']=selected;r.update(kind='ORIGIN',mode='CP'+str(stage),checkpoint_id=selected)
            elif name=='CATALOG_MUTABLE_RESEAL':
                cp=sel['catalog'][2];cp['mutable_fields']=['amount','balance'];cp['trace'][-1]['mutable_fields']=['amount','balance']
            elif name=='CATALOG_SOURCE_RESEAL':
                cp=sel['catalog'][2];cp['state']['request']['credit']+=1;cp['state_sha256']=dg(cp['state'])
                sel['candidates'][0]['state_hash']=cp['state_sha256']
            elif name=='VERSION_REJECTION_ERASED':
                next(x for x in sel['candidates'] if x['stage']==2)['reasons']=[]
            elif name=='CP3_DUAL_STALE_RESEAL':
                r['prepared']['opaque_payload']['amount']=29;r['prepared_sha']=dg(r['prepared'])
            else:
                earlier=[json.loads(x) for x in (temp/'SESSIONS/E1/API.jsonl').read_text().splitlines()]
                old=next(x['response'] for x in earlier if x['request']['request_id']=='R_DEMAND_ONLY')
                r['selection']=old['selection'];r.update(kind='ORIGIN',mode='CP3',checkpoint_id=old['checkpoint_id'])
            key=bytes.fromhex(load(temp/'SESSIONS'/folder/'EXPIRED_KEY.json')['key_hex'])
            r['mac']=hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
            path.write_text(''.join(js(x)+'\n' for x in items))
            c=sqlite3.connect(temp/'LIVE.sqlite')
            c.execute('UPDATE selections SET response=?,response_sha=? WHERE id=?',(js(r),dg(r),target))
            if c.execute('SELECT 1 FROM paid WHERE id=?',(target,)).fetchone():
                c.execute('UPDATE paid SET receipt=? WHERE id=?',(js({'request':item['request'],'response':r}),target))
            c.execute("UPDATE events SET detail=? WHERE op='R_CHECKPOINT_SELECTION' AND rid=?",(js({'selection_sha':dg(r['selection']),'status':r['kind']}),target))
            c.commit();c.close()
            try:check(temp,code,parent,pp,ph,po,finite=False)
            except AssertionError as e:
                ck(str(e).startswith('AUDIT_SELECT_C5R_'),'EXPECTED_SEMANTIC_NOT_DIGEST_FAILURE_'+name)
                results.append({'mutation':name,'rejected':True,'resealed_hmac':True,'reason':str(e)})
            else:raise AssertionError('C5R_ACCEPTED_SELECTOR_FORGERY_'+name)
    return results

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for arg in ('work','code','parent','parent-p','parent-h','parent-o'):p.add_argument('--'+arg,required=True)
    p.add_argument('--negative',action='store_true');a=p.parse_args()
    result=check(a.work,a.code,a.parent,a.parent_p,a.parent_h,a.parent_o)
    if a.negative:
        neg=negatives(a.work,a.code,a.parent,a.parent_p,a.parent_h,a.parent_o)
        neg+=selector_negatives(a.work,a.code,a.parent,a.parent_p,a.parent_h,a.parent_o)
        result['semantic_mutations_rejected']=len(neg)
        result['negative_cases']=neg
    print(js(result),flush=True)
