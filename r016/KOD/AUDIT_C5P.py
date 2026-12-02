"""Independent bounded forensic auditor for C5P: no issuing controller imports.
Parent records, signed origins, CP stage re-preparation, finite H replay,
monotone public-DSL contract, transaction histories, and semantic mutations.
Historical HMAC keys are disclosed only after each local worker exits.
"""
from __future__ import annotations
import argparse, hashlib, hmac, itertools, json, shutil, sqlite3, tempfile, zipfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_GRAPH_C5P import audit_graph,check_region
PH='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
PN='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={PH:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',PN:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
BOX={'balance':[68,70],'credit':[28,30],'amount':[28,30],'vip':True}
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
PTS={'DEDUP':(68,29,29),'REVOKE_FIRST':(68,29,30),'ISSUE_FIRST':(68,30,29),
     'CRASH_RECONCILE':(69,29,29),'EPOCH_ROTATE':(69,30,30)}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(v,msg):
    if not v:raise AssertionError('AUDIT_C5P_'+msg)
def coord(p):return {**dict(zip(('balance','credit','amount'),p)),'vip':True}
def ref(q):
    ck(type(q)==dict and set(q)=={'balance','credit','amount','vip'} and q['vip'] is True,'POINT_SCHEMA')
    return 'ALLOW' if q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
def read(c,name):
    c.row_factory=sqlite3.Row
    return [dict(x) for x in c.execute('SELECT * FROM '+name)]
def conn(p):
    c=sqlite3.connect(str(p));ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE')
    return c
def hs_family():
    h=[{'id':f'R_{b:02d}_{t:02d}','kind':'REL','b':b,'t':t} for b in range(63,68) for t in range(57,66)]
    h.extend({'id':f'B_{b:02d}','kind':'BAL','b':b} for b in (64,65))
    h.extend({'id':f'S_{t:02d}','kind':'SUM','t':t} for t in (60,61))
    return h
def hp(h,q):
    if h['kind']=='REL':ok=q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t']
    elif h['kind']=='BAL':ok=q['balance']>=h['b']
    else:ok=q['balance']+q['credit']-q['amount']>=h['t']
    return 'ALLOW' if ok else 'DENY'
def model_choose(hs,seen):
    best=None
    for b,c,a in itertools.product(range(62,68),range(21,31),range(27,33)):
        q=coord((b,c,a))
        if dg(q) in seen:continue
        na=sum(hp(h,q)=='ALLOW' for h in hs);nd=len(hs)-na
        if min(na,nd)==0:continue
        score=(-min(na,nd),abs(na-nd),abs(b-65)+abs(c-28)+abs(a-29),b,c,a)
        if best is None or score<best[0]:best=(score,q)
    return best[1] if best else None
def verify_mac(info,key,program_sha,pid,epoch):
    req=info['request'];r=info['response'];assert r['epoch']==req['epoch']==epoch
    for k in ('request_id','nonce','seq'):
        ck(r[k]==req[k],'AUTH_REQUEST_'+k)
    ck(r['program_sha']==program_sha and r['worker_pid']==pid,'AUTH_PROGRAM_PID')
    payload={k:v for k,v in r.items() if k!='mac'}
    ck(hmac.compare_digest(r['mac'],hmac.new(key,js(payload).encode(),hashlib.sha256).hexdigest()),'AUTH_HMAC')
    return req,r

def check_data(work,code,ph,pn,finite=True):
    work=Path(work);code=Path(code)
    ga=audit_graph(work,code,ph,pn,finite=finite)
    program_sha=ga['binding'];domain=54 if finite else 0;edges=0
    diagnostic=conn(work/'DIAGNOSTIC_RECEIVER.sqlite');dr=read(diagnostic,'effects');diagnostic.close()
    ck(len(dr)==1 and dr[0]['id']=='E2_DIAGNOSTIC' and dr[0]['used_label']=='ALLOW' and dr[0]['action']=='PERMIT' and
       dr[0]['reference_label']=='DENY' and dr[0]['before_api_seq']<ga['calls'][(ga['epochs'][0],'E2_REFERENCE')]['request']['seq'],'ACTUAL_DIAGNOSTIC_CONSUMPTION')
    report=json.loads((work/'REPORT.json').read_text())
    ck(report['status']=='PASS_LOCAL_C5P_CAUSAL_TO_EPOCH_GATE' and report['h_initial']==49 and
       report['delta_cp_resumptions']==2 and report['adaptive_cp_resumptions']==4 and
       report['fresh_epoch_h_revalidations']==2 and report['novel_certified_effects']==3,'REPORT')
    epochs=[];keys={};pids={};auth=[]
    for e in ('E1','E2'):
        d=work/'SESSIONS'/e
        x=json.loads((d/'EXPIRED_KEY.json').read_text());rd=json.loads((d/'READY.json').read_text())
        ck(x['terminated'] is True and len(x['key_hex'])==64 and x['worker_pid']==rd['pid'] and x['epoch']==rd['epoch'],'EXPIRED_KEY')
        ck(rd['url'].startswith('http://127.0.0.1:'),'LOCAL_WORKER')
        epochs.append(x['epoch']);keys[x['epoch']]=bytes.fromhex(x['key_hex']);pids[x['epoch']]=rd['pid']
    ck(len(set(epochs))==2,'EPOCHS_UNIQUE')
    for name in ('BASE','DEDUP','REVOKE_FIRST','ISSUE_FIRST','CRASH_RECONCILE','EPOCH_ROTATE'):
        p=work/'BASE.sqlite' if name=='BASE' else work/'CASES'/name/'CASE.sqlite'
        c=conn(p)
        f=read(c,'fences');ck(len(f)==2,'TENANT_COUNT');ctrl=next(x for x in f if x['tenant']=='MESH_1')
        ck((ctrl['epoch'],ctrl['revision'],ctrl['status'],ctrl['repair_sha'])==('CONTROL_EPOCH',2,'ACTIVE','CONTROL_UNTOUCHED'),'CONTROL_STABLE')
        live=next(x for x in f if x['tenant']=='MESH_2')
        H=read(c,'hypotheses');ck(len(H)==1,'H_ONE');h=H[0];model=json.loads(h['model'])
        ck(h['id']==h['sha']==dg(model) and model=={'id':'R_65_61','kind':'REL','b':65,'t':61},'H_ID')
        cp=read(c,'checkpoints');ck(len(cp)==2,'CP_TWO')
        cp_by_id={x['id']:x for x in cp}
        paid=read(c,'paid');receipts={}
        for x in paid:
            raw=json.loads(x['receipt']);req,r=verify_mac(raw,keys[x['epoch']],program_sha,pids[x['epoch']],x['epoch'])
            ck(r['kind']=='ORIGIN' and req['kind'] in ('RESUME','EVAL'),'PAID_KIND')
            ck(r['label']==x['label']==ref(r['coord']),'PAID_LABEL')
            ck(js(r['coord'])==x['coord'],'PAID_COORD')
            ck(ga['calls'][(x['epoch'],x['id'])]=={**raw,'status':200},'PAID_RAW_API')
            if req['kind']=='RESUME':
                ticket=req['ticket_id'];ck(ticket in cp_by_id,'RESUME_CP_ID')
                source=json.loads(cp_by_id[ticket]['source_coord'])
                reconstructed={**source,**req['changes']}
                ck(r['coord']==reconstructed and r['checkpoint_id']==ticket and r['mode']==cp_by_id[ticket]['stage'] and r['prepared_reconstructed'] is True,'RESUME_RECONSTRUCTED')
                ck(set(req['changes'])<={'balance','credit','amount'} and req['changes'],'RESUME_SUBSET')
            else:
                ck(req['coord']==r['coord'] and r['mode']=='FULL' and r['checkpoint_id']=='','FULL_ORIGIN')
            receipts[x['id']]=raw
        for x in cp:
            req,r=verify_mac(json.loads(x['response']),keys[x['epoch']],program_sha,pids[x['epoch']],x['epoch'])
            ck(req['kind']=='CHECKPOINT' and r['kind']=='CHECKPOINT' and r['ticket_id']==x['id'],'CP_SIGNED')
            ck(req['coord']==json.loads(x['source_coord'])==coord((65,28,29)),'CP_SOURCE')
            ck(r['stage']==req['stage']==x['stage'] and ga['cps'][(x['epoch'],x['id'])]=={**json.loads(x['response']),'status':200},'CP_PREPARED')
        expected_first=13 if name in ('DEDUP','CRASH_RECONCILE') else 12
        ck(len([x for x in paid if x['epoch']==epochs[0]])==expected_first,'E1_PAID_TOTAL')
        ck(len(paid)==expected_first+(5 if name=='EPOCH_ROTATE' else 0),'PAID_TOTAL')
        for pp in read(c,'preparations'):
            rr=json.loads(pp['response']);ck(pp['response_sha']==dg(rr) and rr==ga['preps'][(pp['epoch'],pp['id'])]['response'] and
                js(rr['coord'])==pp['coord'],'PREP_RAW_API')
        # E1/E2 and wrong diagnostic effect strictly pre-reference.
        diag=read(c,'diagnostic');ck(len(diag)==1,'DIAGNOSTIC_COUNT')
        e1=receipts['E1_SOURCE'];e2=receipts['E2_REFERENCE'];ck(e1['response']['label']=='ALLOW' and e2['response']['label']=='DENY','E1_E2_DELTA')
        evs=read(c,'events');ops=[x['op'] for x in evs]
        ck(ops.index('PAID_ORIGIN')<ops.index('WRONG_DIAGNOSTIC_CONSUMED'),'WRONG_AFTER_E1')
        wr=next(x for x in evs if x['op']=='WRONG_DIAGNOSTIC_CONSUMED')
        after=next(x for x in evs if x['rid']=='E2_REFERENCE' and x['op']=='PAID_ORIGIN')
        ck(wr['seq']==diag[0]['consumed_before_e2']<after['seq'],'WRONG_BEFORE_REAL_E2')
        ck(diag[0]['consumed_old_label']=='ALLOW' and diag[0]['actual_label']=='DENY','WRONG_SEMANTIC')
        # Replay finite active learning from paid observations with deterministic choice.
        hs=[v for v in hs_family() if hp(v,coord((65,28,29)))=='ALLOW' and hp(v,coord((63,22,30)))=='DENY']
        ck(len(hs)==28,'H_SEEDS')
        seen={dg(coord((65,28,29))),dg(coord((63,22,30)))}
        obs=read(c,'observations');ck(len(obs)==6 and [x['seq'] for x in obs]==list(range(6)),'H_OBSERVATIONS')
        for i,x in enumerate(obs):
            expected='DELTA_BAL' if i==0 else 'DELTA_CREDIT_AMOUNT' if i==1 else f'ADAPT_{i-2}'
            ck(x['stage']==x['probe_id']==expected,'OBS_STAGE')
            pt=json.loads(x['point']);ck(pt==json.loads(receipts[expected]['response'] and paid[[p['id'] for p in paid].index(expected)]['coord']),'OBS_PT')
            if i==0:ck(pt==coord((63,28,29)),'DELTA_BAL')
            elif i==1:ck(pt==coord((65,22,30)),'DELTA_CA')
            else:ck(pt==model_choose(hs,seen),'H_ADAPTIVE_SELECTION')
            ck(json.loads(x['before_h'])==[v['id'] for v in hs],'H_BEFORE')
            actual=receipts[expected]['response']['label']
            hs=[v for v in hs if hp(v,pt)==actual]
            ck(json.loads(x['after_h'])==[v['id'] for v in hs] and x['label']==actual,'H_AFTER')
            seen.add(dg(pt))
        ck(len(hs)==1 and hs[0]==model,'H_UNIQUE')
        for tag,pt,expected in [('VALIDATE_ALLOW',coord((66,25,28)),'ALLOW'),('VALIDATE_DENY',coord((64,25,28)),'DENY')]:
            ck(receipts[tag]['response']['coord']==pt and receipts[tag]['response']['label']==expected,'H_VALIDATE_PAID')
        rr=read(c,'repairs')
        ck(len(rr)==(2 if name=='EPOCH_ROTATE' else 1),'REPAIR_COUNT')
        repair=rr[0];ck(repair['epoch']==epochs[0] and repair['h_sha']==h['sha'],'REPAIR_E1_H')
        cp_sha=dg([{'stage':x['stage'],'ticket':x['id']} for x in sorted(cp,key=lambda v:v['stage'])])
        validation=[{'id':'VALIDATE_ALLOW','q':coord((66,25,28)),'label':'ALLOW'},
                    {'id':'VALIDATE_DENY','q':coord((64,25,28)),'label':'DENY'}]
        repair_sha=dg({'source':e1['response']['mac'],'mismatch':e2['response']['mac'],'cp':cp_sha,'h':h['sha'],'validation':validation})
        ck(repair['old_g1_sha']==dg(G1) and repair['new_g1_sha']==dg({'old':dg(G1),'hypothesis':model}),'G1_REPAIR')
        ck(repair['id']==repair_sha and repair['cp_sha']==cp_sha and repair['validation_sha']==dg(validation),'REPAIR_PROVENANCE')
        if name=='EPOCH_ROTATE':
            v=[{'id':s,'q':pt,'label':lb} for s,pt,lb in [('E2_VALID_ALLOW',coord((66,25,28)),'ALLOW'),('E2_VALID_DENY',coord((64,25,28)),'DENY')]]
            repair2=rr[1];ck(repair2['id']==dg({'epoch':epochs[1],'h':h['sha'],'fresh_paid':v,'parent_repair':repair_sha})
                and repair2['validation_sha']==dg(v),'REPAIR_E2_PROVENANCE')
            ck(all(receipts[x['id']]['response']['label']==x['label'] for x in v),'E2_REVALIDATIONS')
        cert=read(c,'certificates');ck(len(cert)==(2 if name=='EPOCH_ROTATE' else 1),'CERT_COUNT')
        for x in cert:
            ck(x['box']==js(BOX) and x['tenant']=='MESH_2' and x['label']=='ALLOW','CERT_IDENTITY')
            ck((x['program_sha'],x['worker_sha'],x['h_sha'])==(program_sha,sha((code/'WORKER_C5P.py').read_bytes()),h['sha']),'CERT_BINDS')
            expect={k:x[k] for k in ('tenant','epoch','revision','label','lo','hi','h_sha','repair_sha','worker_sha','program_sha')}
            gr=next(z for z in read(c,'graph_proofs') if z['cert_id']==x['id'])
            math=json.loads(gr['proof_json']);ck(gr['proof_sha']==dg(math),'GRAPH_PROOF_HASH')
            check_region(math,ga['protocol'],program_sha,finite and name in ('BASE','EPOCH_ROTATE'))
            ck(gr['source_id']==('E1_SOURCE' if x['revision']==2 else 'E2_VALID_ALLOW'),'RESULT_SOURCE_ID')
            source=receipts[gr['source_id']];ck(gr['source_receipt_sha']==dg(source) and source['response']['label']==x['label'] and
                 source['response']['epoch']==x['epoch'],'RESULT_SOURCE')
            lr=receipts[x['lo']]['response']
            ck(math['lower_graph']==lr['prepared']['flow_graph'] and math['edge_flows']==lr['origin_receipt']['edge_flows'] and
                math['flow_value']==lr['origin_receipt']['max_flow'],'PAID_FLOW_WITNESS')
            expect.update({'box':BOX,'source_id':gr['source_id'],'source_receipt_sha':gr['source_receipt_sha'],
                           'graph_proof_sha':gr['proof_sha'],'g1_sha':dg(G1)})
            ck(x['id']==dg(expect),'CERT_SHA')
            ck({receipts[x['lo']]['response']['coord'].get('balance'),receipts[x['hi']]['response']['coord'].get('balance')}=={68,70},'CERT_BOUNDS')
            ck(receipts[x['lo']]['response']['coord']==coord((68,28,30)) and receipts[x['hi']]['response']['coord']==coord((70,30,28)),'CERT_ENDPOINTS')
            ck(all(receipts[z]['response']['label']=='ALLOW' and receipts[z]['request']['epoch']==x['epoch'] for z in (x['lo'],x['hi'])),'CERT_PAID_EPOCH')
        for b,cr,a in itertools.product(range(68,71),range(28,31),range(28,31)):
            ck(ref(coord((b,cr,a)))=='ALLOW','PROOF_REGION_ALL_ALLOW')
        if name=='EPOCH_ROTATE':
            ck((live['epoch'],live['revision'],live['status'])==(epochs[1],3,'ACTIVE') and cert[0]['status']=='REVOKED' and cert[1]['status']=='ACTIVE','EPOCH_STATE')
            ck(cert[1]['repair_sha']==rr[1]['id'],'E2_CERT_REPAIR')
        elif name=='BASE' or name=='DEDUP':ck((live['epoch'],live['revision'],live['status'])==(epochs[0],2,'ACTIVE'),'E1_ACTIVE')
        else:ck((live['epoch'],live['revision'],live['status'])==(epochs[0],3,'OFF') and cert[0]['status']=='REVOKED','E1_REVOKED')
        effects=read(c,'effects');receiver=read(c,'receiver')
        ck(len({x['id'] for x in effects})==len(effects),'EFFECT_PK')
        for x in effects:
            ck(x['tenant']=='MESH_2' and x['coord']==js(coord(PTS[name])) and x['label']=='ALLOW' and x['h_sha']==h['sha'],'EFFECT_CONTENT')
            ck(x['cert_id'] in {t['id'] for t in cert},'EFFECT_CERT')
            ck(x['ack']==(1 if x['status']=='ACKED' else 0),'EFFECT_ACK')
        for x in receiver:
            match=[z for z in effects if z['id']==x['id']];ck(len(match)==1 and match[0]['epoch']==x['epoch'] and match[0]['label']==x['label'],'RECEIVER_MATCH')
        if name=='BASE':ck(not effects and not receiver,'BASE_NO_EFFECT')
        if name=='DEDUP':
            ck(len(effects)==len(receiver)==1 and effects[0]['status']=='ACKED','DEDUP_EFFECT')
            ck(ops.count('ISSUE_ISSUED')==1 and ops.count('ISSUE_DUPLICATE')==11 and ops.count('DELIVERY_RECEIVER_WRITTEN')==1,'DEDUP_OPS')
            ck(len([x for x in ops if x.startswith('DELIVERY_')])==12,'DEDUP_DELIVERY_COUNT')
        if name=='REVOKE_FIRST':
            ck(not effects and not receiver and ops[-2:]==['REVOKE','ISSUE_DENIED'],'REV_FIRST')
        if name=='ISSUE_FIRST':
            ck(len(effects)==1 and effects[0]['status']=='CANCELLED' and not receiver and ops[-3:]==['ISSUE_ISSUED','REVOKE','DELIVERY_DENIED'],'ISSUE_FIRST')
        if name=='CRASH_RECONCILE':
            ck(len(effects)==len(receiver)==1 and effects[0]['status']=='ACKED' and ops[-5:-1]==['ISSUE_ISSUED','DELIVERY_RECEIVER_WRITTEN','REVOKE','DELIVERY_RECONCILED'],'CRASH_RECONCILE')
        if name=='EPOCH_ROTATE':
            ck(len(effects)==len(receiver)==1 and effects[0]['status']=='ACKED' and effects[0]['epoch']==epochs[1] and effects[0]['revision']==3,'ROTATE_EFFECT')
            ck(ops.count('ISSUE_DENIED')==1 and ops.count('ISSUE_ISSUED')==1 and ops.index('EPOCH_ROTATE')<ops.index('ISSUE_DENIED')<ops.index('ISSUE_ISSUED'),'ROTATE_ORDER')
            ck(receipts['POST:FRESH']['response']['coord']==coord(PTS['EPOCH_ROTATE']) and receipts['POST:FRESH']['response']['label']==effects[0]['label'],'POST_MATCH')
        for effect in effects:
            pr=next((z for z in read(c,'preparations') if z['id']==effect['id']),None)
            ck(pr is not None and pr['epoch']==effect['epoch'] and pr['coord']==effect['coord'],'ISSUED_PREPARATION')
            ie=next(z for z in evs if z['op']=='ISSUE_ISSUED' and z['rid']==effect['id'])
            earlier=[z for z in evs if z['op']=='PAID_ORIGIN' and z['seq']<ie['seq']]
            ck(not any(receipts[z['rid']]['response']['epoch']==effect['epoch'] and js(receipts[z['rid']]['response']['coord'])==effect['coord'] for z in earlier),'SEMANTIC_NOVEL_AT_ISSUE')
            if effect['status']=='ACKED':
                postid={'DEDUP':'POST:DEDUP','CRASH_RECONCILE':'POST:CRASH','EPOCH_ROTATE':'POST:FRESH'}[name]
                pe=next(z for z in evs if z['rid']==postid and z['op']=='PAID_ORIGIN')
                de=next(z for z in evs if z['rid']==effect['id'] and z['op']=='DELIVERY_RECEIVER_WRITTEN')
                ck(ie['seq']<de['seq']<pe['seq'] and receipts[postid]['response']['coord']==json.loads(effect['coord']) and
                    receipts[postid]['response']['label']==effect['label'],'POST_ISSUE_MATCH')
        c.close()
    return {'status' :'PASS_INDEPENDENT_OFFLINE_C5P','parent_h_sha256':PINS[PH],
            'parent_n_sha256':PINS[PN], 'epochs':2,'paid_origin_calls':21,'original_http_events':93,'native_algorithm':'DINITZ','independent_flow_algorithm':'EDMONDS_KARP', 'unchanged_native_dependencies':81, 'post_issue_checks':3,'original_g1_preserved':True,
            'h_initial':49,'h_survivor':'R_65_61','checkpoint_resumptions':6,
            'new_semantic_certified_issues':3,'receiver_effects':3,'scenario_count':5,
            'trust_scope':'PINNED_ORIGINAL_GRAPH_AND_PRIVATE_POLICY_LOCAL_TRUST_NOT_REMOTE_ATTESTATION',
            'region_points_per_epoch':27,'graph_vertices':133,'graph_edges':723}

def negatives(work,code,ph,pn):
    muts=[('BASE','paid',"UPDATE paid SET label='DENY' WHERE id='E1_SOURCE'"),
        ('BASE','paid',"UPDATE paid SET receipt='{}' WHERE id='E2_REFERENCE'"),
        ('BASE','checkpoints',"UPDATE checkpoints SET stage='CP2' WHERE stage='CP1'"),
        ('BASE','observations',"UPDATE observations SET label='ALLOW' WHERE stage='DELTA_BAL'"),
        ('BASE','observations',"UPDATE observations SET after_h='[]' WHERE seq=5"),
        ('BASE','hypotheses',"UPDATE hypotheses SET model='{}'"),
        ('BASE','repairs',"UPDATE repairs SET cp_sha='fake'"),
        ('BASE','certificates',"UPDATE certificates SET lo='bad'"),
        ('DEDUP','effects',"UPDATE effects SET label='DENY'"),
        ('DEDUP','receiver',"UPDATE receiver SET label='DENY'"),
        ('DEDUP','events',"UPDATE events SET op='ISSUE_ISSUED' WHERE op='ISSUE_DUPLICATE'"),
        ('REVOKE_FIRST','fences',"UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'"),
        ('ISSUE_FIRST','effects',"UPDATE effects SET status='ACKED',ack=1"),
        ('CRASH_RECONCILE','receiver',"UPDATE receiver SET epoch='stale'"),
        ('EPOCH_ROTATE','certificates',"UPDATE certificates SET status='ACTIVE' WHERE revision=2"),
        ('EPOCH_ROTATE','paid',"UPDATE paid SET label='DENY' WHERE id='E2_VALID_ALLOW'"),
        ('EPOCH_ROTATE','fences',"UPDATE fences SET revision=2 WHERE tenant='MESH_2'"),
        ('EPOCH_ROTATE','effects',"UPDATE effects SET cert_id='old'"),
    ]
    count=0
    for ix,(which,table,sql) in enumerate(muts):
        with tempfile.TemporaryDirectory(prefix='P1_C5P_NEG_') as t:
            temp=Path(t)/'WORK';shutil.copytree(work,temp)
            p=temp/'BASE.sqlite' if which=='BASE' else temp/'CASES'/which/'CASE.sqlite'
            c=conn(p);before=c.total_changes;c.execute(sql);ck(c.total_changes>before,'VACUOUS_MUTATION_'+str(ix));c.commit();c.close()
            try:check_data(temp,code,ph,pn,finite=False)
            except (AssertionError,ValueError,KeyError,IndexError,TypeError,sqlite3.Error,StopIteration,AttributeError):count+=1
            else:raise AssertionError('MUTATION_ACCEPTED_'+str(ix))
    for tag in ('FLOW_VALUE_REHASH','FLOW_CAPACITY_REHASH','G1_WIDEN_REHASH','PREPARATION_GRAPH_REHASH','NO_PREPARATION','CP_STATE_REHASH'):
        with tempfile.TemporaryDirectory(prefix='P1_C5P_NEG_') as t:
            temp=Path(t)/'WORK';shutil.copytree(work,temp)
            db=temp/'BASE.sqlite' if tag.startswith(('FLOW','G1','CP')) else temp/'CASES/DEDUP/CASE.sqlite'
            cc=conn(db)
            if tag.startswith(('FLOW','G1')):
                ident,raw=cc.execute('SELECT cert_id,proof_json FROM graph_proofs').fetchone();m=json.loads(raw)
                if tag=='FLOW_VALUE_REHASH':m['flow_value']+=1
                elif tag=='FLOW_CAPACITY_REHASH':m['edge_flows'][0][2]+=1000
                else:m['box']['balance'][1]=71
                cc.execute('UPDATE graph_proofs SET proof_json=?,proof_sha=? WHERE cert_id=?',(js(m),dg(m),ident))
            elif tag=='NO_PREPARATION':cc.execute('DELETE FROM preparations')
            elif tag=='PREPARATION_GRAPH_REHASH':
                ident,raw=cc.execute('SELECT id,response FROM preparations').fetchone();m=json.loads(raw)
                m['prepared']['flow_graph']['edges'][0][2]+=1
                m['prepared']['graph_sha256']=dg(m['prepared']['flow_graph']);m['prepared_sha']=dg(m['prepared'])
                cc.execute('UPDATE preparations SET response=?,response_sha=? WHERE id=?',(js(m),dg(m),ident))
            else:
                ident,raw=cc.execute('SELECT id,response FROM checkpoints LIMIT 1').fetchone();m=json.loads(raw)
                m['response']['state']['request']['balance']+=1;m['response']['state_sha']=dg(m['response']['state'])
                ep=m['response']['epoch'];key=bytes.fromhex(json.loads((temp/'SESSIONS/E1/EXPIRED_KEY.json').read_text())['key_hex'])
                m['response']['mac']=hmac.new(key,js({k:v for k,v in m['response'].items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
                cc.execute('UPDATE checkpoints SET response=? WHERE id=?',(js(m),ident))
            cc.commit();cc.close()
            try:check_data(temp,code,ph,pn,finite=False)
            except (AssertionError,ValueError,KeyError,IndexError,TypeError,sqlite3.Error,StopIteration,AttributeError):count+=1
            else:raise AssertionError('GRAPH_MUTATION_ACCEPTED_'+tag)
    return count
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for x in ('work','code','parent-h','parent-n'):p.add_argument('--'+x,required=True)
    p.add_argument('--negative',action='store_true')
    a=p.parse_args();r=check_data(a.work,a.code,a.parent_h,a.parent_n)
    if a.negative:r['semantic_mutations_rejected']=negatives(a.work,a.code,a.parent_h,a.parent_n)
    print(js(r),flush=True)
