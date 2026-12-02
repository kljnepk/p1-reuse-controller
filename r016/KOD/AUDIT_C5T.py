"""Independent C5S audit: no runner, family engine, proof issuer or gate imports.
Raw signed HTTP/graph/selector audit is extended from the retained independent
C5R verifier. Family elimination, child predicates, proofs and journal are
reconstructed independently; counters in REPORT.json are never premises.
"""
from __future__ import annotations
import argparse,hashlib,hmac,itertools,json,shutil,sqlite3,tempfile,zipfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_WIRE_C5T import audit_graph,materialize,maxflow,primal,G1,POLICY,AX
from AUDIT_C5P import hp,model_choose
PARENT='P1_R070C5T_C5S_CONTINUOUS_MULTIH_CHILDREN_R001_20261029'
PIN='323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6'

def hs_family():
    # Independent grammar reconstruction; no import from H_C5T or FAMILY_C5T.
    return ([{'id':f'R_{b:02d}_{t:02d}','kind':'REL','b':b,'t':t} for b,t in itertools.product(range(63,68),(58,60,62,64))]
       + [{'id':f'B_{b:02d}','kind':'BAL','b':b} for b in (64,65)]
       + [{'id':'S_60','kind':'SUM','t':60}])

def boundary_challenge(hs,seen):
    ranked=[]
    for b,c,a in itertools.product(range(62,68),range(21,31),range(27,33)):
        q={'balance':b,'credit':c,'amount':a,'vip':True}
        if dg(q) in seen or not all(G1[k][0]<=q[k]<=G1[k][1] for k in AX):continue
        if not hs or any(hp(h,q)!='ALLOW' for h in hs):continue
        slack=0
        for h in hs:
            if h['kind'] in ('REL','BAL'):slack+=b-h['b']
            if h['kind'] in ('REL','SUM'):slack+=b+c-a-h['t']
        distance=abs(b-65)+abs(c-28)+abs(a-29)
        ranked.append(((slack,distance,b,c,a),q))
    return min(ranked)[1] if ranked else None

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(v,msg):
    if not v:raise AssertionError('AUDIT_C5T_'+msg)
def load(p):return json.loads(Path(p).read_text())
def read_db(path):
    c=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True);c.row_factory=sqlite3.Row
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE')
    names=[x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    data={n:[dict(x) for x in c.execute('SELECT * FROM '+n)] for n in names};c.close();return data

def parent_verify(code,parent):
    ck(sha(Path(parent).read_bytes())==PIN,'PARENT_SHA');deps=load(code/'DEPENDENCIES_C5T.json')
    ck(deps['parent_id']==PARENT and deps['parent_sha256']==PIN and len(deps['files'])==119,'SOURCE_SCOPE')
    seen=set()
    with zipfile.ZipFile(parent) as z:
        ck(z.testzip() is None,'PARENT_CRC');m=json.loads(z.read(PARENT+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(m)==156 and len(z.namelist())==157 and set(z.namelist())=={PARENT+'/'+k for k in m}|{PARENT+'/MANIFEST_RESULT_SHA256.json'},'PARENT_MANIFEST')
        for k,v in m.items():
            raw=z.read(PARENT+'/'+k);ck(len(raw)==v['bytes'] and sha(raw)==v['sha256'],'PARENT_MEMBER')
        for k,h in deps['files'].items():ck(sha((code/k).read_bytes())==h and (code/k).read_bytes()==z.read(PARENT+'/KOD/'+k),'SOURCE_BYTES_'+k)
        prior=json.loads(z.read(PARENT+'/WYNIKI/WORK/PRIOR_SEMANTIC_STATES.json'));seen.update(tuple(q) for q in prior['points'])
        for name in z.namelist():
            if name.endswith('ORIGIN_CERTIFICATES.jsonl'):
                for line in z.read(name).decode().splitlines():
                    q=json.loads(line)['request']
                    if q['tenant_id']=='MESH_2':seen.add(tuple(q[k] for k in AX))
    return seen

def math_check(m,protocol,binding,finite):
    box=m['box'];label=m['label'];spec=protocol['profile_definitions']['MESH_2']
    ck(m['old_g1']==G1 and m['g1_sha']==dg(G1),'NO_G1_WIDEN')
    ck(box.get('vip') is True and set(box)==set(AX)|{'vip'} and all(type(box[k]) is list and len(box[k])==2 and
       all(type(v) is int for v in box[k]) and G1[k][0]<=box[k][0]<=box[k][1]<=G1[k][1] for k in AX),'BOX_IN_G1')
    ck(m['bundle_sha']==binding and m['tenant']=='MESH_2' and m['topology_sha']==dg(spec) and m['policy_sha']==dg(POLICY),'MATH_CONTRACT')
    if label=='ALLOW':
        ck(m['kind']=='FEASIBLE_LOWER_GRAPH_AND_POLICY','ALLOW_KIND')
        lo={k:box[k][1 if k=='amount' else 0] for k in AX};lo['vip']=True;g=materialize(spec,lo)
        ck(g==m['lower_graph'],'LOWER_GRAPH');primal(g,m['edge_flows'],m['flow_value'])
        ck(m['flow_value']==maxflow(g) and m['flow_value']>=box['amount'][1] and
            box['balance'][0]>=65 and box['balance'][0]+box['credit'][0]-box['amount'][1]>=61,'ALLOW_DOMAIN')
    else:
        ck(label=='DENY' and m['kind']=='PINNED_POLICY_VETO_UPPER_ENVELOPE','DENY_KIND')
        up={k:box[k][0 if k=='amount' else 1] for k in AX};up['vip']=True
        ck(m['upper']==up and (up['balance']<65 or up['balance']+up['credit']-up['amount']<61),'DENY_DOMAIN')
    count=1
    for k in AX:count*=box[k][1]-box[k][0]+1
    ck(count<=10000,'FINITE_LIMIT')
    if finite:
        for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
            q={'balance':b,'credit':c,'amount':a,'vip':True}
            y='ALLOW' if maxflow(materialize(spec,q))>=a and b>=65 and b+c-a>=61 else 'DENY'
            ck(y==label,'FINITE_RANGE_VERIFICATION')
    return count

def check(work,code,parent,ph,po,finite=True):
    work=Path(work);code=Path(code);prior=parent_verify(code,parent)
    ck({p.relative_to(work).as_posix() for p in work.rglob('*.sqlite')}=={'LIVE.sqlite','DIAGNOSTIC_RECEIVER.sqlite'},'ONE_HISTORY_NO_FORKS')
    ck(load(work/'PRIOR_SEMANTIC_STATES.json')=={'parent':PIN,'points':[list(q) for q in sorted(prior)]},'PRIOR_SEMANTICS')
    raw=audit_graph(work,code,ph,po,finite=False);epochs=raw['epochs'];protocol=raw['protocol'];binding=raw['binding']
    ck(raw['counts']['native_graph_origin']==31 and raw['counts']['original_http_events']==149,'PHYSICAL_TOTALS')
    data=read_db(work/'LIVE.sqlite');events=data['events'];ck([x['seq'] for x in events]==list(range(1,len(events)+1)),'EVENT_SEQUENCE')
    for e in events:e['d']=json.loads(e['detail'])
    def ev(op,rid=None):return [e for e in events if e['op']==op and (rid is None or e['rid']==rid)]
    def one(op,rid=None):
        a=ev(op,rid);ck(len(a)==1,'EVENT_ONE_'+op+'_'+str(rid));return a[0]
    paid={r['id']:r for r in data['paid']};payseq={e['rid']:e['seq'] for e in ev('PAID_ORIGIN')}
    ck(len(paid)==29 and set(paid)==set(payseq),'PAID_LEDGER_SCOPE')
    receipts={}
    for rid,p in paid.items():
        rec=json.loads(p['receipt']);r=rec['response'];receipts[rid]=r
        ck(raw['calls'].get((p['epoch'],rid))=={**rec,'status':200},'PAID_RAW_BIND')
        ck(r['label']==p['label'] and js(r['coord'])==p['coord'] and r['kind']=='ORIGIN','PAID_LABEL_COORD')
        d=one('PAID_ORIGIN',rid)['d'];ck(d['coord']==r['coord'] and d['label']==p['label'] and d['mode']==r['mode'],'PAID_EVENT')
    ck(set(raw['calls'])=={(p['epoch'],rid) for rid,p in paid.items()}|{(epochs[0],'CONTROL_BEGIN'),(epochs[1],'CONTROL_END')},'ALL_HTTP_ACCOUNTED')
    ck(len(data['checkpoints'])==3,'CHECKPOINT_SCOPE')
    for r in data['checkpoints']:ck(raw['cps'][(r['epoch'],r['id'])]=={**json.loads(r['response']),'status':200},'CP_RAW_BIND')
    ck(len(data['selections'])==9,'SELECTION_SCOPE')
    for r in data['selections']:
        item=raw['selections'][(r['epoch'],r['id'])]
        ck(item['request']==json.loads(r['request']) and item['response']==json.loads(r['response']) and dg(item['response'])==r['response_sha'],'SELECTION_SQLITE_BIND')
    ck(len(data['preparations'])==len(raw['preps'])==13,'PREPARATION_SCOPE')
    preps={p['id']:p for p in data['preparations']}
    for rid,p in preps.items():
        item=raw['preps'].get((p['epoch'],rid));ck(item is not None,'PREPARATION_CURRENT_EPOCH')
        r=item['response']
        ck(js(r)==p['response'] and dg(r)==p['response_sha'] and js(r['coord'])==p['coord'],'PREPARATION_BIND')
    diag=read_db(work/'DIAGNOSTIC_RECEIVER.sqlite')['effects'];ck(len(diag)==1,'DIAGNOSTIC_ONE')
    dr=diag[0];ck(dr['used_label']=='ALLOW' and dr['reference_label']=='DENY' and dr['action']=='PERMIT' and dr['before_api_seq']<raw['calls'][(epochs[0],'E2_REFERENCE')]['request']['seq'],'REAL_WRONG_DIAGNOSTIC')
    root=one('S_K1_CREATED','K1');ck(root['d']=={'g1':G1,'source_id':'E1_SOURCE','source_label':'ALLOW'},'ORIGINAL_K1')
    dseq=one('WRONG_DIAGNOSTIC_CONSUMED','E2_REQUEST')['seq'];ck(root['seq']<dseq<payseq['E2_REFERENCE'],'DIAGNOSTIC_BEFORE_REFERENCE')
    e1=json.loads(paid['E1_SOURCE']['coord']);e2=json.loads(paid['E2_REFERENCE']['coord'])
    ck(e1=={'balance':65,'credit':28,'amount':29,'vip':True} and e2=={'balance':63,'credit':22,'amount':30,'vip':True},'SOURCE_COORDS')
    ck(all(G1[k][0]<=e2[k]<=G1[k][1] for k in AX),'E2_MET_G1')
    delta={k:{'E1':e1[k],'E2':e2[k]} for k in AX if e1[k]!=e2[k]}
    ck(one('R_DELTA_COMPUTED','E1_E2')['d']['differences']==delta,'DELTA')
    hs=[h for h in hs_family() if hp(h,e1)=='ALLOW' and hp(h,e2)=='DENY'];ck(len(hs)==15,'SEED_H')
    obs=sorted(data['observations'],key=lambda x:x['seq']);ck(len(obs)==5,'OBSERVATION_COUNT')
    for i,o in enumerate(obs):
        rid=o['probe_id'];pt=json.loads(o['point']);ck(o['seq']==i and pt==receipts[rid]['coord'] and o['label']==paid[rid]['label'],'OBS_PAID')
        ck(json.loads(o['before_h'])==[h['id'] for h in hs],'OBS_BEFORE')
        if o['stage']=='DELTA':
            want={**e1,**({'balance':e2['balance']} if i==0 else {'credit':e2['credit'],'amount':e2['amount']})}
            ck(i in (0,1) and pt==want,'REAL_DELTA_SUBSETS')
        elif o['stage'] in ('ADAPTIVE','DIVERGENCE'):
            seen={dg(json.loads(p['coord'])) for k,p in paid.items() if payseq[k]<payseq[rid]}
            ck(model_choose(hs,seen)==pt,'ADAPTIVE_MAX_DISAGREEMENT')
        else:ck(o['stage']=='VALIDATION' and i==4,'OBS_STAGE')
        hs=[h for h in hs if hp(h,pt)==o['label']]
        ck(json.loads(o['after_h'])==[h['id'] for h in hs],'OBS_ELIMINATION')
        d=one('S_H_ELIMINATE',rid)['d'];ck(d['before']==json.loads(o['before_h']) and d['after']==json.loads(o['after_h']),'OBS_EVENT')
    ck([len(json.loads(o['after_h'])) for o in obs]==[11,9,4,2,2],'LIVE_H_COUNTS')
    versions={v['id']:v for v in data['family_versions']};pub=ev('S_FAMILY_PUBLISHED')
    ck(len(versions)==len(pub)==4,'FAMILY_SCOPE');version_order=[];former=None
    for index,e in enumerate(pub):
        v=versions[e['rid']];obj={k:json.loads(v[k]) if k in ('models','g1','sources','evidence') else v[k] for k in
            ('epoch','revision','h_sha','models','g1','sources','evidence','parent_id')}
        ck(v['id']==dg(obj) and obj==e['d']['object'] and v['status']==('REVOKED' if index<3 else 'OFF_EMPTY_H'),'VERSION_HASH_EVENT')
        ck(obj['g1']==G1 and obj['h_sha']==dg(obj['models']) and obj['models']==sorted(obj['models'],key=lambda h:h['id']),'FAMILY_CANONICAL')
        evid=[p['id'] for p in data['paid'] if payseq[p['id']]<e['seq']]
        ck(obj['evidence']==evid,'ALL_PRIOR_PAID_NOT_FUTURE')
        expected=hs_family()
        for rid in evid:expected=[h for h in expected if hp(h,json.loads(paid[rid]['coord']))==paid[rid]['label']]
        ck(obj['models']==sorted(expected,key=lambda h:h['id']) and len(expected)==[4,2,2,0][index],'NO_ARBITRARY_OR_REINTRODUCED_H')
        ck(obj['revision']==[1,2,5,6][index] and obj['epoch']==epochs[0 if index<2 else 1] and obj['parent_id']==former,'FAMILY_LINEAGE')
        expected_sources={'ALLOW':'E1_SOURCE','DENY':'E2_REFERENCE'} if index<2 else {'ALLOW':'E2_VALID_ALLOW','DENY':'E2_VALID_DENY'}
        ck(obj['sources']==expected_sources,'SOURCE_LINEAGE')
        off=one('S_OLD_CHILDREN_OFF',v['id']);ons=[x for x in ev('S_CHILD_ON') if x['d']['family_id']==v['id']]
        ck(len(ons)==(2 if index<3 else 0) and [off['seq']]+[x['seq'] for x in ons]+[e['seq']]==list(range(off['seq'],off['seq']+len(ons)+2)),'OLD_OFF_BEFORE_NEW_ON_ATOMIC_JOURNAL')
        ck(e['d']['state']==('ACTIVE' if expected else 'OFF_EMPTY_H') and (bool(e['d']['children'])==bool(expected)),'NO_VACUOUS_EMPTY_CHILDREN')
        ck(off['d']=={'from_revision':[0,1,4,5][index],'to_revision':obj['revision']},'REVISION_TRANSITION')
        for tag in (['VALIDATE_ALLOW','VALIDATE_DENY'] if index==0 else ['NEW_VALID_ALLOW','NEW_VALID_DENY'] if index==1 else ['E2_VALID_ALLOW','E2_VALID_DENY'] if index==2 else []):
            ck(payseq[tag]<off['seq'] and all(hp(h,receipts[tag]['coord'])==paid[tag]['label'] for h in obj['models']),'PAID_VALIDATION_BEFORE_ON')
        former=v['id'];version_order.append(v)
    ck([v['revision'] for v in version_order]==[1,2,5,6],'REVISION_ORDER')
    children={x['id']:x for x in data['children']};certs={x['id']:x for x in data['certificates']}
    links={x['cert_id']:x['child_id'] for x in data['child_certificates']};maths={x['cert_id']:x for x in data['graph_proofs']}
    ck(len(children)==len(certs)==len(links)==len(maths)==6 and set(certs)==set(links)==set(maths) and set(links.values())==set(children),'CHILD_CERT_SCOPE')
    points_checked=0
    for cid,c in certs.items():
        ch=children[links[cid]];v=versions[ch['family_id']];hs=json.loads(v['models']);label=ch['label'];s=paid[ch['source_id']]
        expected_condition={'op':'AND','g1':G1,'all_predictions_equal':label,'models':hs}
        ck(json.loads(ch['condition'])==expected_condition,'ALL_H_CONJUNCTION_NOT_ANY')
        co={k:json.loads(ch[k]) if k=='condition' else ch[k] for k in ('family_id','epoch','revision','label','condition','source_id','source_sha')}
        ck(dg(co)==ch['id'] and ch['source_id']==json.loads(v['sources'])[label] and ch['source_sha']==dg(json.loads(s['receipt'])),'CHILD_CONCRETE_SOURCE')
        ck(s['label']==label and s['epoch']==v['epoch']==ch['epoch']==c['epoch'] and c['revision']==v['revision']==ch['revision'],'CHILD_EPOCH_REV')
        ck(ch['status']==c['status']=='REVOKED' and c['label']==label and c['h_sha']==v['h_sha'] and c['repair_sha']==v['id'],'CHILD_FINAL_STATUS')
        gr=maths[cid];m=json.loads(gr['proof_json']);ck(dg(m)==gr['proof_sha'] and m['label']==label and js(m['box'])==c['box'],'MATH_HASH_LABEL')
        points_checked+=math_check(m,protocol,binding,finite)
        ck(gr['source_id']==ch['source_id'] and gr['source_receipt_sha']==ch['source_sha'],'MATH_SOURCE')
        ck(c['worker_sha']==sha((code/'WORKER_C5R.py').read_bytes()) and c['program_sha']==binding,'CERT_EXECUTOR')
        for endpoint in (c['lo'],c['hi']):ck(paid[endpoint]['epoch']==c['epoch'] and paid[endpoint]['label']==label,'ENDPOINT_CURRENT_EPOCH')
        box=m['box']
        lo={k:box[k][1 if k=='amount' else 0] for k in AX}|{'vip':True}
        hi={k:box[k][0 if k=='amount' else 1] for k in AX}|{'vip':True}
        if label=='ALLOW':ck(receipts[c['lo']]['coord']==lo and receipts[c['hi']]['coord']==hi,'ENDPOINT_COORDINATES')
        else:
            anchors=[receipts[c[t]]['coord'] for t in ('lo','hi')]
            ck(m['anchor_role']=='PAID_CONSENSUS_CHECKS_NOT_EXTREMA' and m['paid_anchors']==anchors and
               all(all(box[k][0]<=pt[k]<=box[k][1] for k in AX) for pt in anchors),'DENY_ANCHORS_NOT_EXTREMA')
        if label=='ALLOW':
            rr=receipts[c['lo']];ck(m['lower_graph']==rr['prepared']['flow_graph'] and m['edge_flows']==rr['origin_receipt']['edge_flows'] and m['flow_value']==rr['origin_receipt']['max_flow'],'FLOW_IS_PAID')
        claim={'child_id':ch['id'],'family_id':v['id'],'tenant':'MESH_2','epoch':v['epoch'],'revision':v['revision'],
            'label':label,'box':box,'lo':c['lo'],'hi':c['hi'],'h_sha':v['h_sha'],'worker_sha':c['worker_sha'],
            'program_sha':binding,'graph_proof_sha':gr['proof_sha'],'source_id':ch['source_id'],'source_receipt_sha':ch['source_sha'],'g1_sha':dg(G1)}
        ck(dg(claim)==cid and one('S_CHILD_ON',ch['id'])['d']=={'family_id':v['id'],'certificate':cid,'claim':claim},'CERT_CHILD_HASH')
    # Continuous journal replay, including actual receiver commits and ACKs across revisions.
    effects={x['id']:x for x in data['effects']};kinds={x['id']:x for x in data['effect_kinds']}
    receivers={x['id']:x for x in data['receiver']};durable={x['id']:x for x in data['delivery_receipts']}
    ck(set(effects)==set(kinds) and set(receivers)==set(durable),'EFFECT_SCOPE')
    active=None;epoch=epochs[0];revision=0;issued=set();written=set();acked=set();cancelled=set();certissued=set()
    def payload(e):return {k:json.loads(e[k]) if k=='coord' else e[k] for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
    for e in events:
        op=e['op'];rid=e['rid'];d=e['d']
        if op=='S_OLD_CHILDREN_OFF':
            active=None;cancelled.update(issued-written-acked)
        elif op=='S_FAMILY_PUBLISHED':
            active=versions[rid];epoch=active['epoch'];revision=active['revision']
        elif op=='S_REVOKE_REVOKED':
            ck(active is not None and d['revision']==revision and d['epoch']==epoch,'REVOKE_CURRENT')
            active=None;revision+=1;cancelled.update(issued-written-acked)
        elif op=='EPOCH_ROTATE':
            ck(active is None and revision==3 and rid==epochs[1] and d['revision']==4,'EPOCH_FENCE');epoch=rid;revision=4
        elif op in ('S_ISSUE_ISSUED','S_FALLBACK_PAID_ISSUED'):
            ck(rid not in issued and rid in effects and active is not None,'ISSUE_ONLY_ACTIVE')
            fx=effects[rid];pt=json.loads(fx['coord'])
            ck(fx['tenant']=='MESH_2' and (fx['epoch'],fx['revision'],fx['h_sha'])==(epoch,revision,active['h_sha']) and
                d['coord']==pt and d['epoch']==epoch and d['revision']==revision,'ISSUE_REVISION_CONTENT')
            if op=='S_ISSUE_ISSUED':
                ck(preps[rid]['epoch']==epoch and json.loads(preps[rid]['coord'])==pt and one('PREPARE_REQUEST',rid)['seq']<e['seq'],'ISSUE_PREPARED')
            if op=='S_ISSUE_ISSUED':
                c=certs[fx['cert_id']];ch=children[links[c['id']]];hs=json.loads(active['models'])
                ck(d['proof']==c['id'] and ch['family_id']==active['id'] and c['label']==fx['label'],'ISSUE_CERT_CURRENT')
                ck(all(hp(h,pt)==fx['label'] for h in hs) and len(hs)>=2,'EVERY_H_NOT_MAJORITY')
                box=json.loads(c['box']);ck(all(G1[k][0]<=pt[k]<=G1[k][1] and box[k][0]<=pt[k]<=box[k][1] for k in AX),'ISSUE_SCOPE')
                ck(tuple(pt[k] for k in AX) not in prior and not any(p['coord']==js(pt) and payseq[k]<e['seq'] for k,p in paid.items()),'SEMANTIC_NEW_BEFORE_ORIGIN')
                ck(kinds[rid]=={'id':rid,'kind':'CERTIFIED_NONEXACT','evidence_id':ch['id']},'CERTIFIED_NOT_PAID_FALLBACK')
                certissued.add(rid)
            else:
                pid=kinds[rid]['evidence_id'];p=paid[pid]
                ck(rid in ('RID:DIVERGENCE','RID:EMPTY','RID:OFF_NEXT') and kinds[rid]['kind']=='PAID_ORIGIN' and fx['cert_id']=='PAID:'+pid and
                   fx['coord']==p['coord'] and fx['label']==p['label'] and p['epoch']==epoch and payseq[pid]<e['seq'],'REAL_FALLBACK_NOT_CERTIFIED')
            issued.add(rid)
        elif op=='S_ISSUE_DUPLICATE':ck(rid in issued and d['proof']==effects[rid]['cert_id'] and d['coord']==json.loads(effects[rid]['coord']),'DEDUP_PAYLOAD')
        elif op=='S_ISSUE_DENIED':
            ck(rid in ('RID:DIVERGENCE','RID:BLOCKED','RID:NEW_FAMILY','RID:STALE','RID:STALE_ACTIVE','RID:EMPTY','RID:EMPTY_BLOCKED','RID:OFF_CERT','RID:OFF_NEXT'),'DENIAL_SCOPE')
            if rid=='RID:DIVERGENCE':
                ck(active is not None and len({hp(h,d['coord']) for h in json.loads(active['models'])})==2 and d['reason']=='H_DIVERGENCE','DIVERGENCE_MUST_BE_REAL')
                ck(all(G1[k][0]<=d['coord'][k]<=G1[k][1] for k in AX),'DIVERGENCE_WITHIN_G1')
                box=json.loads(certs[d['proof']]['box'])
                ck(certs[d['proof']]['label']=='DENY' and not all(box[k][0]<=d['coord'][k]<=box[k][1] for k in AX),'DIVERGENCE_OUTSIDE_DENY_BOX_DECLARED')
            elif rid=='RID:STALE':ck(active is None and d['reason']=='FENCE_OFF','INACTIVE_EPOCH_DENIAL')
            elif rid=='RID:EMPTY':
                ck(active is not None and len(json.loads(active['models']))==2 and all(hp(h,d['coord'])=='ALLOW' for h in json.loads(active['models'])) and d['reason']=='OUTSIDE_CERTIFIED_REGION','UNANIMOUS_WRONG_IS_NOT_AUTHORITY')
                box=json.loads(certs[d['proof']]['box']);ck(not all(box[k][0]<=d['coord'][k]<=box[k][1] for k in AX),'CHALLENGE_OUTSIDE_PROOF')
            elif rid in ('RID:EMPTY_BLOCKED','RID:OFF_CERT','RID:OFF_NEXT'):
                ck(active is not None and json.loads(active['models'])==[] and d['reason']=='FENCE_OFF','EMPTY_REJECTS_REUSE')
            else:ck(active is not None and certs[d['proof']]['repair_sha']!=active['id'] and d['reason']=='OLD_CHILD_CERTIFICATE','OLD_CERT_DENIAL')
        elif op=='Q_RECEIVER_COMMITTED':
            ck(rid in issued and rid not in written and rid not in cancelled and active is not None,'RECEIVER_COMMIT_FENCE')
            fx=effects[rid];ck((fx['epoch'],fx['revision'])==(epoch,revision) and d['payload_sha256']==dg(payload(fx)),'RECEIVER_CONTENT')
            ck(json.loads(active['models']) or kinds[rid]['kind']=='PAID_ORIGIN','EMPTY_ONLY_PAID_DELIVERY')
            written.add(rid)
        elif op=='Q_ACK_COMMITTED':
            ck(rid in written and rid not in acked and d['payload_sha256']==dg(payload(effects[rid])),'ACK_WITH_DURABLE_EVIDENCE');acked.add(rid)
        elif op=='Q_ACK_REPEAT':ck(rid in acked,'NO_ACK_BEFORE_COMMIT')
        elif op=='Q_RECEIVER_ALREADY_DURABLE':ck(rid in written,'RECONCILIATION_REAL')
        elif op=='Q_DELIVERY_DENIED':ck(rid in cancelled and rid not in written,'CANCELLED_HAS_NO_EFFECT')
    ck(len(issued)==10 and len(written)==len(acked)==8 and len(certissued&written)==5 and cancelled=={'RID:PENDING','RID:EMPTY_PENDING'},'FINAL_COUNTS_FROM_REPLAY')
    ck(set(effects)==issued and set(receivers)==set(durable)==written,'NO_INJECTED_EFFECTS')
    for rid,e in effects.items():
        ck((e['status'],e['ack'])==(('ACKED',1) if rid in acked else ('CANCELLED',0)),'FINAL_EFFECT_STATE')
        if rid in written:
            ck(receivers[rid]=={'id':rid,'epoch':e['epoch'],'label':e['label']} and durable[rid]=={'id':rid,'payload':js(payload(e)),'sha256':dg(payload(e))},'DURABLE_FULL_PAYLOAD')
    fences={r['tenant']:r for r in data['fences']}
    ck(fences['MESH_1']=={'tenant':'MESH_1','epoch':'CONTROL_EPOCH','revision':2,'status':'ACTIVE','worker_sha':'0'*64,'program_sha':'0'*64,'h_sha':'0'*64,'repair_sha':'CONTROL_UNTOUCHED'},'OTHER_CLASS_UNCHANGED')
    ck(fences['MESH_2']['epoch']==epochs[1] and fences['MESH_2']['revision']==6 and fences['MESH_2']['status']=='OFF_EMPTY_H' and active is not None and active['id']==version_order[-1]['id'] and json.loads(active['models'])==[],'FINAL_OFF')
    posts={'RID:DEDUP':'POST:DEDUP','RID:DENY':'POST:DENY','RID:DURABLE_KILL':'POST:DURABLE','RID:NEW_FAMILY':'POST:NEW_FAMILY','RID:ROLLBACK_KILL':'POST:ROLLBACK'}
    for rid,pid in posts.items():
        ck(receipts[pid]['coord']==json.loads(effects[rid]['coord']) and receipts[pid]['label']==effects[rid]['label'] and
           one('Q_RECEIVER_COMMITTED',rid)['seq']<payseq[pid],'POST_ISSUE_ONLY_CONTROL')
    divden=one('S_ISSUE_DENIED','RID:DIVERGENCE');ck(divden['seq']<payseq['DIVERGENCE_PAID']<pub[1]['seq']<one('S_FALLBACK_PAID_ISSUED','RID:DIVERGENCE')['seq'],'DIVERGENCE_CAUSAL_ORDER')
    grammar=one('T_GRAMMAR_FROZEN','COARSE_EVEN_T_V1')
    spec={'id':'COARSE_EVEN_T_V1','scope':'DECLARED_BEFORE_FIRST_ORIGIN_NOT_ADAPTED_AFTER_LABELS','balance_thresholds':[63,64,65,66,67],
          'combined_thresholds':[58,60,62,64],'balance_only_thresholds':[64,65],'sum_only_thresholds':[60],
          'policy':'NO_REINTRODUCTION_NO_AUTOMATIC_GRAMMAR_EXPANSION','hypotheses':23}
    ck(load(code/'HYPOTHESIS_SPEC_C5T.json')==spec and grammar['d']=={'spec':spec,'models':hs_family(),'sha256':dg(spec)} and grammar['seq']<min(payseq.values()),'GRAMMAR_FROZEN_BEFORE_OBSERVATIONS')
    target=one('T_CHALLENGE_SELECTED','RID:EMPTY');previous=version_order[2];remaining=json.loads(previous['models'])
    seen={dg(json.loads(p['coord'])) for rid,p in paid.items() if payseq[rid]<target['seq']}
    pt=boundary_challenge(remaining,seen)
    ck(target['d']=={'coord':pt,'models':[h['id'] for h in remaining],'prediction':'ALLOW',
       'selection':'MIN_MODEL_SLACK_THEN_E1_DISTANCE','family_id':previous['id']} and target['seq']<payseq['EMPTY_PAID'],'PROSPECTIVE_CHALLENGE_FROM_H_NOT_ORACLE')
    exhausted=one('T_H_EXHAUSTED','EMPTY_PAID');r=receipts['EMPTY_PAID']
    ck(r['coord']==pt and r['label']=='DENY' and all(hp(h,pt)=='ALLOW' for h in remaining) and len(remaining)==2,'REAL_ORIGIN_FALSIFIES_ALL_TWO')
    ck(exhausted['d']=={'before':[h['id'] for h in remaining],'after':[],'predicted':'ALLOW','actual':'DENY','coord':pt,'same_origin_policy':True},'EMPTY_COUNTEREXAMPLE_CONTENT')
    off=one('S_OLD_CHILDREN_OFF',version_order[-1]['id'])
    ck(one('S_ISSUE_DENIED','RID:EMPTY')['seq']<payseq['EMPTY_PAID']<exhausted['seq']<off['seq']<pub[-1]['seq'],'PAID_THEN_ATOMIC_EMPTY_OFF')
    ck(not [e for e in events if e['op'] in ('S_CHILD_ON','S_ISSUE_ISSUED') and e['seq']>pub[-1]['seq']],'NO_REUSE_OR_NEW_CHILD_AFTER_EMPTY')
    for rid,pid in (('RID:EMPTY','EMPTY_PAID'),('RID:OFF_NEXT','OFF_NEXT_PAID')):
        e=one('S_FALLBACK_PAID_ISSUED',rid)
        ck(effects[rid]['cert_id']=='PAID:'+pid and payseq[pid]<e['seq'] and e['seq']>pub[-1]['seq'] and
            one('Q_RECEIVER_COMMITTED',rid)['seq']>e['seq'],'LIVE_FALLBACK_AFTER_EMPTY')
    ck(one('S_ISSUE_DENIED','RID:OFF_NEXT')['seq']<payseq['OFF_NEXT_PAID'],'OFF_NEXT_ACTUALLY_PAID_AFTER_DENIAL')
    rejected=one('T_RESURRECTION_REJECTED','STALE_PUBLISH')
    ck(rejected['d']['reason']=='FAMILY_C5T_ALL_CURRENT_EVIDENCE_REQUIRED' and len(rejected['d']['state_sha256'])==64 and
       rejected['seq']>pub[-1]['seq'],'STALE_EVIDENCE_REPOPULATION_REJECTED')
    marker0=load(work/'EMPTY_PREFLIGHT.json');den0=one('S_ISSUE_DENIED','RID:EMPTY_BLOCKED')
    ck(marker0['rid']=='RID:EMPTY_BLOCKED' and marker0['stage']=='ISSUE_PREFLIGHT' and marker0['pid']==den0['d']['pid'] and
       pub[-1]['seq']<den0['seq'],'EMPTY_PREFLIGHT_COMMIT_FENCE')
    ck(one('Q_ACK_REPEAT','RID:ROLLBACK_KILL')['seq']>pub[-1]['seq'],'OLD_DELIVERY_SURVIVES_EMPTY')
    ck(one('S_REVOKE_ALREADY_OFF','RV:END')['seq']>pub[-1]['seq'],'EMPTY_STAYS_OFF')
    # Each controlled fault file is bound to one own child and the durable event order.
    for stage,rid,written_before in [('AFTER_RECEIVER_COMMIT','RID:DURABLE_KILL',1),('BEFORE_RECEIVER_COMMIT','RID:ROLLBACK_KILL',0)]:
        f=load(work/'FAULTS'/stage/'KILL_RESULT.json');marker=load(work/'FAULTS'/stage/'READY.json');ke=one('Q_PROCESS_SIGKILL',rid)
        expected={'receiver':written_before,'receipts':written_before,'status':'PENDING','ack':0}
        ck(f['returncode']==-9 and f['signal']==9 and f['stage']==stage and f['rid']==rid and f['pid']==marker['pid'] and f['pid']>0,'REAL_SIGKILL_FIELDS')
        ck(f['before']==f['after']==expected and f['marker']==marker and marker['rid']==rid and marker['stage']==stage,'KILL_OBSERVATION')
        ck(ke['d']=={'stage':stage,'pid':f['pid'],'record_sha256':dg(f),'returncode':-9},'KILL_EVENT_RESEALED')
        rec=one('Q_RECEIVER_COMMITTED',rid);ack=one('Q_ACK_COMMITTED',rid)
        if written_before:
            ck(rec['d']['pid']==f['pid'] and rec['seq']<ke['seq']<pub[1]['seq']<ack['seq'],'ACK_AFTER_FAMILY_REPLACEMENT')
        else:ck(ke['seq']<rec['seq']<ack['seq'] and rec['d']['pid']!=f['pid'],'UNCOMMITTED_ROLLED_BACK')
    marker=load(work/'PREFLIGHT.json');blocked=one('S_ISSUE_DENIED','RID:BLOCKED')
    ck(marker['rid']=='RID:BLOCKED' and marker['stage']=='ISSUE_PREFLIGHT' and marker['pid']==blocked['d']['pid'] and pub[1]['seq']<blocked['seq'],'PREFLIGHT_REVISION_RACE')
    for role in ('issue','deliver'):
        actors=[e['d'] for e in ev('S_ACTOR_FINISHED','RID:DEDUP') if e['d']['role']==role]
        ck(len(actors)==12 and len({d['pid'] for d in actors})==12,'TWELVE_DISTINCT_PROCESSES_'+role)
        if role=='issue':ck(sum(d['status']=='ISSUED' for d in actors)==1 and sum(d['status']=='DUPLICATE' for d in actors)==11,'SWARM_ISSUE_ONCE')
        else:ck(sum(d['effect_created'] for d in actors)==1,'SWARM_RECEIVER_ONCE')
    report=load(work/'REPORT.json');ck(report['family_sizes']==[4,2,2,0] and report['physical_origins']==31 and report['original_http_events']==149 and report['receiver_effects']==8 and report['h_initial']==23 and report['live_empty_family'] is True,'REPORT_CROSSCHECK')
    return {'status':'PASS_INDEPENDENT_OFFLINE_C5T','parent_sha256':PIN,'unchanged_parent_code_files':119,
        'family_sizes':[4,2,2,0],'family_revisions':[1,2,5,6],'concrete_result_children':6,'original_g1_preserved':True,
        'certified_new_deliveries':5,'paid_divergence_fallbacks':1,'divergence_inside_valid_math_certificate':False,'receiver_effects':8,'paid_fallbacks_total':3,'live_empty_family':True,'all_remaining_h_falsified':2,'post_issue_matches':5,
        'native_graph_origins':31,'original_http_events':149,'checkpoint_resumptions':7,'checkpoint_stage_counts':{'CP1':1,'CP2':5,'CP3':1},
        'checkpoint_denials':2,'single_main_history':True,'actual_sigkill_returncodes':[-9,-9],
        'independent_flow_algorithm':'EDMONDS_KARP','range_points_checked_posthoc':points_checked if finite else 0,
        'event_count':len(events),'empty_family_scope':'FRESH_REAL_ORIGIN_UNCHANGED_POLICY_COARSE_LANGUAGE','no_certified_delivery_after_empty':True,'stale_evidence_resurrection_rejected':True,
        'trust_scope':'KNOWN_PRIVATE_POLICY_TRUSTED_SINGLE_HOST_NOT_GENERAL_BLACKBOX'}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('work','code','parent','parent-h','parent-o'):p.add_argument('--'+n,required=True)
    p.add_argument('--negative',action='store_true');a=p.parse_args()
    r=check(a.work,a.code,a.parent,a.parent_h,a.parent_o)
    if a.negative:
        from NEGATIVES_C5T import run_negatives
        r['negative_cases']=run_negatives(a.work,a.code,a.parent,a.parent_h,a.parent_o,check)
        r['semantic_mutations_rejected']=len(r['negative_cases'])
    print(js(r),flush=True)
