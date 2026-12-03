"""C5X offline auditor; no import from RUN_C5X, LEARN_C5X or PROVE_C5X.
Reconstruct model filtering and actual Edmonds-Karp maximum flow, compare native
HTTP/origin receipts, proof scopes and parent ledger history. Trust limitations
are explicit: trusted local pinned service code, no remote attestation.
"""
from __future__ import annotations
import argparse,ast,base64,collections,hashlib,itertools,json,sqlite3,sys,tempfile,zipfile
from pathlib import Path
PARENT='P1_R070C5X_C5W_LATE_ORIGIN_DRIFT_RECOVERY_R001_20261031'
PARENT_SHA='c34583a0ab05c315a156dd7099a8fd226271ceb68aa9b74109205ddde94be579'
MODES=['PERSISTENT_UNIDENTIFIABLE','PERSISTENT_IDENTIFIABLE']
AX=('balance','credit','amount')
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
B_ALLOW={'balance':[69,70],'credit':[28,30],'amount':[27,28],'vip':True}
B_DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(cond,key):
    if not cond:raise AssertionError('AUDIT_C5X_'+key)
def points(box):
    for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        yield {'balance':b,'credit':c,'amount':a,'vip':True}
def inside(q,box):
    return q.get('vip') is True and all(type(q[k]) is int and box[k][0]<=q[k]<=box[k][1] for k in AX)
def predict(h,q):
    return 'ALLOW' if q['vip'] and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t'] else 'DENY'
def models():return [{'id':f'R_{b}_{t}','kind':'REL','b':b,'t':t} for b in range(63,67) for t in range(65,79)]
def pool():return [dict(balance=b,credit=c,amount=a,vip=True) for b in range(66,71) for c in range(26,31) for a in range(27,30)]
def choose(hs,rows):
    used={tuple(p[k] for k in AX) for p,_ in rows};rank=[]
    for q in pool():
        k=tuple(q[t] for t in AX)
        if k in used:continue
        yes=sum(predict(h,q)=='ALLOW' for h in hs);no=len(hs)-yes
        if yes and no:rank.append((-yes*no,abs(yes-no),q['amount'],-q['credit'],-q['balance'],k,q))
    return sorted(rank)[0][-1] if rank else None

def materialize(spec,q):
    e=[]
    for u,v,cap in spec['edges']:
        if type(cap) is dict:
            ck(cap.get('field') in ('balance','credit'),'GRAPH_FIELD')
            value=q[cap['field']] if not cap.get('gate') or q[cap['gate']] else 0
        else:value=cap
        ck(type(value) is int and value>=0,'GRAPH_CAPACITY')
        e.append([u,v,value])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':e}

def ek(g):
    residual=[{} for _ in range(g['n'])]
    for u,v,cap in g['edges']:
        residual[u][v]=residual[u].get(v,0)+cap
        residual[v].setdefault(u,0)
    value=0;s=g['source'];t=g['sink']
    while True:
        prev={s:None};queue=collections.deque([s])
        while queue and t not in prev:
            u=queue.popleft()
            for v,c in residual[u].items():
                if c>0 and v not in prev:prev[v]=u;queue.append(v)
        if t not in prev:return value
        add=10**12;v=t
        while v!=s:
            u=prev[v];add=min(add,residual[u][v]);v=u
        v=t
        while v!=s:
            u=prev[v];residual[u][v]-=add;residual[v][u]+=add;v=u
        value+=add

def primal(g,receipt):
    capacities={(u,v):cap for u,v,cap in g['edges']};bal=[0]*g['n'];used=set()
    for u,v,val in receipt['edge_flows']:
        ck((u,v) in capacities and (u,v) not in used and 0<=val<=capacities[u,v],'PRIMAL_EDGES')
        used.add((u,v));bal[u]+=val;bal[v]-=val
    n=receipt['max_flow'];ck(all(x==(n if i==g['source'] else -n if i==g['sink'] else 0) for i,x in enumerate(bal)),'FLOW_CONSERVATION')
    cut=set(receipt['cut_source_side'])
    ck(g['source'] in cut and g['sink'] not in cut and len(cut)==len(receipt['cut_source_side']),'MINCUT_SET')
    ck(sum(cap for u,v,cap in g['edges'] if u in cut and v not in cut)==n,'MINCUT_CAPACITY')
    ck(ek(g)==n,'EDMONDS_KARP_ORIGIN')

def service_policy(code,mode):
    raw=Path(code).read_bytes();tree=ast.parse(raw)
    assignments=[n for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='policies' for t in n.targets)]
    ck(len(assignments)==1,'SERVICE_AST')
    mapping=ast.literal_eval(assignments[0].value)
    ck(set(mapping)==set(MODES),'SERVICE_MODES')
    policy=mapping[mode]
    ck(set(policy)=={'fixture_id','balance_floor','combined_floor','requires_vip'} and policy['requires_vip'] is True,'POLICY_FIELDS')
    return policy

def audit(work,code,parent):
    work=Path(work);code=Path(code);parent=Path(parent)
    ck(sha(parent.read_bytes())==PARENT_SHA,'PARENT_PIN')
    with zipfile.ZipFile(parent) as z:
        root=PARENT;manifest=json.loads(z.read(root+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(manifest)==221 and set(z.namelist())=={root+'/'+n for n in manifest}|{root+'/MANIFEST_RESULT_SHA256.json'} and z.testzip() is None,'PARENT_MANIFEST')
        for name,meta in manifest.items():
            data=z.read(root+'/'+name)
            ck(len(data)==meta['bytes'] and sha(data)==meta['sha256'],'PARENT_SHA_EACH')
            if name.startswith('KOD/'):
                ck(sha((code/name[4:]).read_bytes())==meta['sha256'],'PARENT_NATIVE_CODE_UNCHANGED')
        prefix=z.read(root+'/WYNIKI/WORK/LIVE.sqlite')
    with tempfile.TemporaryDirectory(prefix='P1_C5X_PARENT_AUDIT_') as d:
        parentdb=Path(d)/'prior.sqlite';parentdb.write_bytes(prefix)
        old=sqlite3.connect(parentdb);old.row_factory=sqlite3.Row
        c=sqlite3.connect(work/'LIVE.sqlite');c.row_factory=sqlite3.Row
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
        oldevents=[tuple(r) for r in old.execute('SELECT * FROM events ORDER BY seq')]
        nowevents=[tuple(r) for r in c.execute('SELECT * FROM events ORDER BY seq LIMIT ?', (len(oldevents),))]
        ck(oldevents==nowevents and len(oldevents)==300,'PARENT_EVENTS_IMMUTABLE')
        for table in ('paid','observations','diagnostic','repairs','checkpoints','certificates',
                       'graph_proofs','preparations','family_versions','children','child_certificates',
                       'selections','recovery_proposals','recovery_bindings',
                       'w_root','w_cert','w_paid','w_issues','w_audits','w_episodes','w_recoveries'):
            ck([tuple(r) for r in old.execute('SELECT * FROM '+table)]==[tuple(r) for r in c.execute('SELECT * FROM '+table)],'PARENT_TABLE_'+table)
        for table in ('effects','receiver','effect_kinds','delivery_receipts'):
            o=[tuple(r) for r in old.execute('SELECT * FROM '+table)]
            n=[tuple(r) for r in c.execute('SELECT * FROM '+table+' ORDER BY rowid LIMIT ?', (len(o),))]
            ck(o==n,'PARENT_EFFECT_'+table)
        ck([tuple(r) for r in old.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==[tuple(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")],'TENANT_ISOLATION')
        ck(tuple(c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone())==(16,'OFF'),'FINAL_OFF')
        ck(c.execute("SELECT count(*) FROM x_cert WHERE status='ACTIVE'").fetchone()[0]==0,'CERTS_REVOKED')
        ck(c.execute('SELECT count(*) FROM x_post').fetchone()[0]==4,'POST_COUNT')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==old.execute('SELECT count(*) FROM receiver').fetchone()[0]+4,'FOUR_NEW_DURABLE_EFFECTS')
        proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=proto['profile_definitions']['MESH_2']
        code_sha=sha((code/'SERVICE_C5X.py').read_bytes())
        report=json.loads((work/'REPORT_C5X.json').read_text())
        ck(report['status']=='PASS_LOCAL_C5X_PERSISTENT_POLICY_BOUNDED_REPAIR','REPORT_STATUS')
        ck(report['parent_native_sha256']==PARENT_SHA and report['parent_events_unchanged']==300,'REPORT_PARENT')
        ck(report['one_sqlite_ledger'] and report['original_g1_unchanged'] and report['no_restoration_inside_new_episodes'],'REPORT_SCOPE')
        paid_total=0;http_total=0;region_total=0;receivers=0;h_count=[];recovered_t=[]
        prior_semantics=set()
        for table in ('paid','effects','w_paid','w_issues'):
            for (q,) in old.execute('SELECT coord FROM '+table):
                p=json.loads(q);prior_semantics.add(tuple(p[k] for k in AX))
        for idx,mode in enumerate(MODES):
            directory=work/'PERSISTENT'/mode
            policy=service_policy(code/'SERVICE_C5X.py',mode)
            ready=json.loads((directory/'READY.json').read_text())
            end=json.loads((directory/'END.json').read_text())
            wire=[json.loads(s) for s in (directory/'HTTP.jsonl').read_text().splitlines()]
            certificates=[json.loads(s) for s in (directory/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
            ck(ready['service_sha256']==code_sha==end['service_sha'] and end['mode']==mode and
               ready['service_pid']==end['service_pid'] and end['exit']==0 and
               end['wire_events']==len(wire),'SERVICE_PIN_PROCESS')
            epoch=dg({'nonce':ready['session_nonce'],'pin':code_sha,'mode':mode})
            ck(end['epoch']==epoch,'EPOCH_NONCE')
            ck(all(w['seq']==i for i,w in enumerate(wire,1)),'WIRE_ORDER')
            i=0
            while i<len(wire):
                ck([w['service'] for w in wire[i:i+3]]==['normalize','context','prepare'],'THREE_STAGE_PREPARATION')
                i+=3
                if i<len(wire) and wire[i]['service']=='opaque_origin':i+=1
            for i,w in enumerate(wire):
                ck(w['request_sha']==dg(w['payload']) and w['response_sha']==dg(w['response']),'WIRE_SHA_RECOMPUTED')
                ck(json.loads(base64.b64decode(w['response_wire_b64']))==w['response'],'WIRE_RAW_BYTES')
            ck(len([w for w in wire if w['service']=='opaque_origin'])==len(certificates),'PHYSICAL_RECEIPTS_WIRE')
            rows=c.execute('SELECT * FROM x_paid WHERE epoch=? ORDER BY rowid',(epoch,)).fetchall()
            ck(len(rows)==len(certificates) and len(rows)>0,'PAID_ROWS')
            paid_by_id={r['id']:r for r in rows}
            for r in rows:
                payload=json.loads(r['receipt_json']);request=payload['request'];prep=payload['prepared'];rec=payload['origin_receipt'];q=json.loads(r['coord']);ev=payload['wire_event']
                ck(r['epoch']==epoch and r['service_sha']==code_sha and r['policy_sha']==dg(policy),'PAID_IDENTITY')
                ck(js(payload)==r['receipt_json'] and dg(payload)==r['receipt_sha'],'PAID_HASH')
                ck(r['label']==rec['final_label']==payload['response']['result'] and rec['policy_sha256']==dg(policy),'RECEIPT_LABEL_POLICY')
                ck(request==rec['request']==prep['request'] and request['tenant_id']=='MESH_2','PAID_REQUEST_BIND')
                ck(all(request[k]==q[k] for k in (*AX,'vip')) and prep['opaque_payload']==q,'PREP_DUAL_COORD')
                g=materialize(spec,q)
                ck(prep['flow_graph']==g and prep['graph_sha256']==dg(g) and rec['graph_sha256']==dg(g),'GRAPH_PREP_BIND')
                primal(g,rec)
                expected='ALLOW' if rec['max_flow']>=q['amount'] and q['vip'] and q['balance']>=policy['balance_floor'] and q['balance']+q['credit']-q['amount']>=policy['combined_floor'] else 'DENY'
                ck(expected==rec['final_label'] and rec['flow_label']==('ALLOW' if rec['max_flow']>=q['amount'] else 'DENY'),'POLICY_LABEL')
                ck(ev in wire and ev['seq']==r['seq'] and ev['service']=='opaque_origin','ORIGIN_WIRE_EVENT')
                ck(rec==certificates[payload['response']['receipt_id']-1],'ORIGIN_RAW_RECEIPT')
            family=c.execute('SELECT * FROM x_family WHERE id=?',(mode,)).fetchone()
            episode=c.execute('SELECT * FROM x_episode WHERE id=?',(mode,)).fetchone()
            guard=c.execute('SELECT * FROM x_guard WHERE id=?',(mode,)).fetchone()
            ck(family and episode and guard and family['epoch']==episode['epoch']==guard['epoch']==epoch,'FAMILY_EPOCH_BIND')
            rev=14+idx
            ck(episode['revision']==family['revision']==guard['revision']==rev,'EPISODE_REV')
            ck(episode['service_sha']==code_sha and episode['policy_sha']==dg(policy) and episode['trust_mode']==mode and episode['all_policy_unchanged']==1,'TRUSTED_POLICY_SESSION')
            observations=json.loads(family['observations_json']);hs=models();seen=[]
            for i,obs in enumerate(observations):
                picked=choose(hs,seen)
                q=obs['point'];lbl=obs['label']
                ck(picked==q,'ADAPTIVE_CHOICE_NOT_PRESET')
                p=paid_by_id.get(f'X:{idx}:PROBE_{i}')
                ck(p and p['reason']=='ADAPTIVE_LEARN' and json.loads(p['coord'])==q and p['label']==lbl,'ADAPTIVE_PAID_LABEL')
                ck(json.loads(p['receipt_json'])['origin_receipt']['flow_label']=='ALLOW','SCOPE_GRAPH_FEASIBLE')
                seen.append((q,lbl));hs=[h for h in hs if predict(h,q)==lbl]
                ck(hs,'EMPTY_H_UNSAFE')
            ck(choose(hs,seen) is None,'ADAPTIVE_STOP_PROOF')
            ck(family['models_json']==js(hs) and family['model_sha']==dg(hs) and guard['model_sha']==dg(hs),'FAMILY_RECONSTRUCTION')
            ck(episode['initial_h']==56 and episode['remaining_h']==len(hs),'H_COUNTS')
            if idx==0:
                ck(len(hs)==20 and {h['t'] for h in hs}==set(range(74,79)),'H_75_UNIDENTIFIABLE')
                ck(all(predict(h,p)=='DENY' for h in hs for p in points(G1)),'CONSENSUS_G1_DENY')
            else:
                ck(len(hs)==4 and {h['t'] for h in hs}=={69} and
                   all(predict(h,p)=='ALLOW' for h in hs for p in points(B_ALLOW)),'H_69_IDENTIFIABLE_THRESHOLD')
            certrows=c.execute('SELECT * FROM x_cert WHERE epoch=?',(epoch,)).fetchall()
            expected_regions={js(G1)} if idx==0 else {js(B_ALLOW),js(B_DENY)}
            ck({r['region'] for r in certrows}==expected_regions and all(r['status']=='REVOKED' for r in certrows),'CERT_SCOPE_STATUS')
            certmap={r['id']:r for r in certrows}
            for cert in certrows:
                pf=json.loads(cert['proof_json']);box=json.loads(cert['region'])
                ck(dg(pf)==cert['id'] and pf['epoch']==epoch and pf['revision']==rev and pf['region']==box,'CERT_DIGEST')
                ck(pf['service_sha256']==code_sha and pf['trusted_policy']==policy and pf['policy_sha256']==dg(policy),'CERT_TRUST')
                ck(pf['parent_sha256']==PARENT_SHA and pf['g1_sha256']==dg(G1) and pf['topology_sha256']==dg(spec),'CERT_PROVENANCE')
                ck(pf['H_sha256']==dg(hs) and pf['H_count']==len(hs),'CERT_H_BIND')
                src=paid_by_id[pf['paid_source_id']];source_payload=json.loads(src['receipt_json'])
                ck(src['reason']=='PROOF_SOURCE' and src['receipt_sha']==pf['paid_source_sha256'] and src['label']==pf['label'],'CERT_SOURCE')
                ck(all(inside(p,G1) and predict(h,p)==pf['label'] for p in points(box) for h in hs),'CERT_H_UNANIMOUS')
                for p in points(box):
                    policyok=p['balance']>=policy['balance_floor'] and p['balance']+p['credit']-p['amount']>=policy['combined_floor']
                    ck(('ALLOW' if policyok else 'DENY')==pf['label'],'CERT_ALL_POLICY_POINTS')
                    if pf['label']=='ALLOW':ck(ek(materialize(spec,p))>=p['amount'],'CERT_ALL_GRAPH_POINTS')
                    region_total+=1
                if pf['label']=='ALLOW':
                    lower={'balance':box['balance'][0],'credit':box['credit'][0],'amount':box['amount'][1],'vip':True}
                    lo=materialize(spec,lower)
                    ck(json.loads(src['coord'])==lower and pf['flow_lower_graph']==lo and
                       pf['flow_lower_value']==source_payload['origin_receipt']['max_flow'] and
                       pf['flow_lower_edges']==source_payload['origin_receipt']['edge_flows'],'CERT_LOWER_SOURCE')
                    ck(ek(lo)>=box['amount'][1],'CERT_LOWER_FEASIBLE')
                else:
                    ck(pf['flow_lower_graph'] is None and pf['flow_lower_value'] is None,'DENY_DOESNT_FAKE_FLOW')
            issued=c.execute('SELECT * FROM x_issue WHERE epoch=? ORDER BY rowid',(epoch,)).fetchall()
            ck(len(issued)==(1 if idx==0 else 3),'ISSUE_EXPECTED_COUNT')
            for issuedrow in issued:
                rid=issuedrow['id'];pt=json.loads(issuedrow['coord']);cert=certmap.get(issuedrow['cert_id'])
                ck(cert and issuedrow['epoch']==epoch and issuedrow['revision']==rev and issuedrow['label']==cert['label'] and inside(pt,json.loads(cert['region'])),'ISSUE_CERT_SCOPE')
                ck(all(predict(h,pt)==issuedrow['label'] for h in hs),'ISSUE_MODEL_UNANIMITY')
                ck(tuple(pt[k] for k in AX) not in prior_semantics,'NOVEL_ACROSS_PARENT')
                for other in issued:
                    if other['id']!=rid:ck(other['coord']!=issuedrow['coord'],'NOVEL_EACH_OTHER')
                evt=c.execute("SELECT seq FROM events WHERE op='X_ISSUE_CERTIFIED' AND rid=?",(rid,)).fetchone()
                physical=c.execute('SELECT * FROM x_paid WHERE id=?',('X:POST:'+rid,)).fetchone()
                post=c.execute('SELECT * FROM x_post WHERE issue_id=?',(rid,)).fetchone()
                ck(evt and physical and post and physical['reason']=='POST_ISSUE' and
                   physical['label']==issuedrow['label']==post['expected']==post['observed'] and post['match']==1,'ISSUE_POST_MATCH')
                # The issue must precede its paid origin in the append-only ledger.
                paidseq=c.execute("SELECT seq FROM events WHERE op='X_PAID_ORIGIN' AND rid=?",('X:POST:'+rid,)).fetchone()
                ck(paidseq and evt['seq']<paidseq['seq'],'PROSPECTIVE_NOT_RETROSPECTIVE')
                effect=c.execute('SELECT * FROM effects WHERE id=?',(rid,)).fetchone()
                receiver=c.execute('SELECT * FROM receiver WHERE id=?',(rid,)).fetchone()
                ck(effect and receiver and effect['status']=='ACKED' and effect['ack']==1 and
                   tuple(receiver)==(rid,epoch,issuedrow['label']) and effect['label']==issuedrow['label'] and
                   effect['coord']==issuedrow['coord'] and effect['cert_id']==issuedrow['cert_id'],'RECEIVER_DURABILITY')
                prior_semantics.add(tuple(pt[k] for k in AX));receivers+=1
            ck(guard['status']=='OFF' and guard['certs_json']==js([row['id'] for row in certrows]),'REVOKED_GUARD')
            h_count.append(len(hs));recovered_t.append(sorted({h['t'] for h in hs}))
            paid_total+=len(rows);http_total+=len(wire)
        ck(receivers==4 and paid_total==13,'AUDIT_TOTALS')
        ck(c.execute("SELECT count(*) FROM events WHERE op='X_ISSUE_DENIED'").fetchone()[0]>=4,'GATE_ONLY_NEGATIVES')
        result={'status':'PASS_INDEPENDENT_OFFLINE_C5X',
            'parent_manifest':221,'native_origin_ek_checked':paid_total,'raw_http_events':http_total,
            'finite_policy_and_flow_points_checked':region_total,'models_remaining':h_count,
            'unidentified_thresholds_and_identified_threshold':[recovered_t[0],recovered_t[1]],
            'certified_semantic_novel_effects':receivers,'distinct_physical_epochs':2,
            'original_g1_unchanged':True,'original_c5w_history_unchanged':True,
            'trust_limit':'TRUSTED_LOCAL_PROGRAM_SOURCE_NOT_REMOTE_ATTESTATION',
            'parent_native_sha256':PARENT_SHA}
        old.close();c.close();return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('work','code','parent'):p.add_argument('--'+name,required=True)
    a=p.parse_args()
    try: print(js(audit(a.work,a.code,a.parent)))
    except BaseException as e:print(str(e),file=sys.stderr);raise SystemExit(2)
