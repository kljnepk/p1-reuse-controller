"""Independent graph/HTTP/CP auditor: no imports of runner, gate or their verifier.
Native origin uses Dinitz; this module recomputes maximum flow by Edmonds-Karp.
"""
from __future__ import annotations
import base64,collections,hashlib,hmac,itertools,json,zipfile
from AUDIT_SELECT_C5R import verify as verify_selection
from pathlib import Path
AX=('balance','credit','amount')
PH='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
PO='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={PH:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',PO:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
POLICY={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
BOX={'balance':[68,70],'credit':[28,30],'amount':[28,30],'vip':True}
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(q,msg):
    if not q:raise AssertionError('AUDIT_GRAPH_C5R_'+msg)
def qpart(r):return {k:r[k] for k in (*AX,'vip')}
def materialize(spec,q):
    edges=[]
    for u,v,e in spec['edges']:
        if type(e) is int:c=e
        else:
            ck(type(e) is dict and e.get('field') in ('balance','credit') and set(e)<={'field','gate'} and e.get('gate') in (None,'vip'),'CAPACITY_LANG')
            c=q[e['field']] if not e.get('gate') or q['vip'] else 0
        edges.append([u,v,c])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}
def maxflow(g):
    adj=[{} for _ in range(g['n'])]
    for u,v,c in g['edges']:adj[u][v]=c;adj[v].setdefault(u,0)
    value=0;s=g['source'];t=g['sink']
    while True:
        prev={s:None};todo=collections.deque([s])
        while todo and t not in prev:
            u=todo.popleft()
            for v,c in adj[u].items():
                if c>0 and v not in prev:prev[v]=u;todo.append(v)
        if t not in prev:return value
        cap=10**18;v=t
        while v!=s:u=prev[v];cap=min(cap,adj[u][v]);v=u
        v=t
        while v!=s:u=prev[v];adj[u][v]-=cap;adj[v][u]+=cap;v=u
        value+=cap

def primal(g,flows,value):
    capacities={(u,v):c for u,v,c in g['edges']};used=set();net=collections.defaultdict(int)
    ck(type(value) is int and value>=0,'PRIMAL_VALUE')
    for row in flows:
        ck(type(row) is list and len(row)==3 and all(type(t) is int for t in row),'PRIMAL_ROW')
        u,v,f=row;ck((u,v) in capacities and (u,v) not in used and 0<=f<=capacities[(u,v)],'PRIMAL_CAPACITY')
        used.add((u,v));net[u]+=f;net[v]-=f
    ck(all(net[i]==(value if i==g['source'] else -value if i==g['sink'] else 0) for i in range(g['n'])),'PRIMAL_CONSERVATION')

def prepared(p,protocol):
    r=p['request'];tenant=r['tenant_id'];spec=protocol['profile_definitions'][protocol['tenants'][tenant]]
    ck(r['execution_context']=='flow:'+dg(spec) and r['node_version']==protocol['version'],'REQUEST_CONTEXT')
    ck(all(type(r[k]) is int for k in AX) and type(r['vip']) is bool,'REQUEST_TYPES')
    expected=materialize(spec,r)
    ck(p['flow_graph']==expected and p['graph_sha256']==dg(expected) and p['topology_sha256']==dg(spec),'PREPARED_GRAPH')
    ck(p['opaque_payload']==qpart(r) and p['tenant_id']==tenant and p['node_version']==r['node_version'] and
       p['execution_context']==r['execution_context'] and p['side_effect_signature']==protocol['side_effect_signature'],'PREPARED_ENVELOPE')
    ck(p['stage']=='prepare' and p['side_effect_free'] is True and p['exposed_runtime_dependencies']==[*AX,'vip'],'PREPARED_SCOPE')
    return expected

def verify_origin(rec,p,protocol):
    g=prepared(p,protocol);r=rec['request']
    ck(r==p['request'] and rec['graph_sha256']==p['graph_sha256'],'RECEIPT_REQUEST')
    mf=maxflow(g);ck(mf==rec['max_flow'],'MAX_FLOW_EDMONDS_KARP');primal(g,rec['edge_flows'],mf)
    cut=rec['cut_source_side'];ck(type(cut) is list and len(cut)==len(set(cut)) and g['source'] in cut and g['sink'] not in cut,'CUT_SET')
    ck(sum(c for u,v,c in g['edges'] if u in cut and v not in cut)==mf,'DUAL_MINCUT')
    feasible=mf>=r['amount']
    if r['tenant_id']=='MESH_2':policy_ok=r['vip'] is True and r['balance']>=65 and r['balance']+r['credit']-r['amount']>=61
    else:
        primary=r['vip'] is True and 50<=r['balance']<=55 and 20<=r['credit']<=25 and 29<=r['amount']<=31
        patch=r['vip'] is True and 54<=r['balance']<=55 and 23<=r['credit']<=24 and 29<=r['amount']<=31
        policy_ok=not(primary and not patch)
    result='ALLOW' if feasible and policy_ok else 'DENY'
    ck(rec['final_label']==result and rec['flow_label']==('ALLOW' if feasible else 'DENY') and rec['policy_veto']==(feasible and not policy_ok),'ORIGIN_POLICY')
    if r['tenant_id']=='MESH_2':ck(rec['policy_sha256']==dg(POLICY),'ORIGIN_PRIVATE_POLICY')
    return result

def check_region(m,protocol,binding,finite):
    ck(m['kind']=='NATIVE_GRAPH_FEASIBLE_FLOW_AND_PINNED_POLICY' and m['bundle_sha']==binding and m['tenant']=='MESH_2','REGION_CONTRACT')
    ck(m['box']==BOX and m['old_g1']==G1 and m['g1_sha']==dg(G1),'NO_G1_WIDEN')
    ck(all(G1[k][0]<=BOX[k][0]<=BOX[k][1]<=G1[k][1] for k in AX),'G1_INCLUSION')
    spec=protocol['profile_definitions']['MESH_2'];lower=materialize(spec,{'balance':68,'credit':28,'amount':30,'vip':True})
    ck(m['lower_graph']==lower and m['topology_sha']==dg(spec) and m['policy_sha']==dg(POLICY),'REGION_LOWER_BIND')
    primal(lower,m['edge_flows'],m['flow_value']);ck(m['flow_value']>=30 and m['flow_value']==maxflow(lower),'REGION_FLOW')
    ck(68>=65 and 68+28-30>=61,'REGION_POLICY')
    if finite:
        for b,c,a in itertools.product(range(68,71),range(28,31),range(28,31)):
            q={'balance':b,'credit':c,'amount':a,'vip':True};g=materialize(spec,q)
            ck(maxflow(g)>=a and b>=65 and b+c-a>=61,'REGION_ALL_POINTS')
    return 27 if finite else 0

def audit_graph(work,code,ph,po,finite=True):
    work=Path(work);code=Path(code);deps=json.loads((code/'DEPENDENCIES_C5P.json').read_text())
    ck(deps['parents']==PINS and len(deps['files'])==81,'DEPENDENCY_MANIFEST')
    for path,name in ((ph,PH),(po,PO)):
        ck(sha(Path(path).read_bytes())==PINS[name],'PARENT_SHA')
        with zipfile.ZipFile(path) as z:
            ck(z.testzip() is None,'PARENT_CRC');manifest=json.loads(z.read(name+'/MANIFEST_RESULT_SHA256.json'))
            ck(set(z.namelist())=={name+'/'+x for x in manifest}|{name+'/MANIFEST_RESULT_SHA256.json'},'PARENT_SCOPE')
            for n,meta in manifest.items():
                v=z.read(name+'/'+n);ck(len(v)==meta['bytes'] and sha(v)==meta['sha256'],'PARENT_MEMBER')
            for n,h in deps['files'].items():
                if (n=='H_C5O.py')==(name==PO):ck(sha((code/n).read_bytes())==h and (code/n).read_bytes()==z.read(name+'/KOD/'+n),'ORIGINAL_BYTES_'+n)
    binding=dg({'files':deps['files'],'adapter_sha':sha((code/'WORKER_C5P.py').read_bytes()),'adapter_support_sha':sha((code/'COMMON_C5P.py').read_bytes()),
        'protocol_sha':sha((code/'INPUTS/PROTOCOL_M3B.json').read_bytes()),'policy_sha':dg(POLICY)})
    binding=dg({'parent_graph_bundle':binding,'c5r_runtime':{n:sha((code/n).read_bytes()) for n in ('WORKER_C5R.py','CP_C5R.py','COMMON_C5R.py')}})
    protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
    calls={};preps={};cps={};epochs=[];total_origin=0;total_wire=0;cpres=0;controls=[];selections={};stages={1:0,2:0,3:0};denied=0
    for folder in ('E1','E2'):
        d=work/'SESSIONS'/folder;rd=json.loads((d/'READY.json').read_text());nr=json.loads((d/'NATIVE_READY.json').read_text())
        ex=json.loads((d/'EXPIRED_KEY.json').read_text());nx=json.loads((d/'NATIVE_EXIT.json').read_text());epoch=ex['epoch'];epochs.append(epoch)
        ck(ex['terminated'] is True and nx['terminated'] is True and nx['pid']==nr['service_pid']==rd['native_pid'],'TERMINATION')
        ck(rd['pid']==ex['worker_pid'] and rd['epoch']==epoch and rd['bundle_sha']==binding,'LOCAL_BINDING')
        ck(rd['url'].startswith('http://127.0.0.1:') and all(u.startswith('http://127.0.0.1:') for u in nr['urls'].values()),'LOCAL_ONLY')
        wire=[json.loads(x) for x in (d/'HTTP.jsonl').read_text().splitlines()]
        orig=[json.loads(x) for x in (d/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        api=[json.loads(x) for x in (d/'API.jsonl').read_text().splitlines()];key=bytes.fromhex(ex['key_hex'])
        ck([r['receipt'] for r in orig]==list(range(1,len(orig)+1)),'ORIGIN_RECEIPT_SEQUENCE')
        for i,e in enumerate(wire,1):
            raw=base64.b64decode(e['response_wire_b64'],validate=True)
            ck(e['seq']==i and sha(js(e['payload']).encode())==e['request_sha'] and sha(raw)==e['response_sha'] and json.loads(raw)==e['response'],'WIRE_HASH')
            if e['service']=='normalize':ck(e['response']['request']==e['payload']['request'] and e['response']['stage']=='normalize','NORMALIZE')
            elif e['service']=='context':
                r=e['payload']['request'];sp=protocol['profile_definitions'][r['tenant_id']]
                ck(e['response']['request']==r and e['response']['topology']==sp and e['response']['topology_sha256']==dg(sp),'CONTEXT')
            elif e['service']=='prepare':
                prepared(e['response'],protocol);ck(e['response']['request']==e['payload']['contextual']['request'],'PREP_REQUEST')
            elif e['service']=='opaque_origin':
                pp=e['payload']['prepared'];prepared(pp,protocol)
                ck(e['payload']['request']==pp['request'] and e['payload']['opaque_payload']==pp['opaque_payload'],'ORIGIN_ENVELOPE')
                rr=orig[e['response']['receipt_id']-1];label=verify_origin(rr,pp,protocol)
                ck(e['response']['result']==label and e['response']['node_version']==protocol['version'] and
                    e['response']['side_effect_signature']==protocol['side_effect_signature'],'ORIGIN_HTTP_REPLY')
            else:raise AssertionError('UNKNOWN_HTTP_SERVICE')
        used=set();lastseq=0;nonce=None;known_sources={}
        for item in api:
            ck(item['status']==200,'API_HTTP');req=item['request'];r=item['response']
            ck(req['seq']>lastseq and req['epoch']==epoch and all(r[k]==req[k] for k in ('seq','nonce','epoch','request_id')),'API_IDENT')
            lastseq=req['seq'];nonce=req['nonce'] if nonce is None else nonce;ck(req['nonce']==nonce,'SESSION_NONCE')
            ck(r['worker_pid']==rd['pid'] and r['native_pid']==nr['service_pid'] and r['native_session']==nr['session_nonce'] and r['program_sha']==binding,'SIGNED_BINDING')
            ck(hmac.compare_digest(r['mac'],hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()),'MAC')
            if r['kind']=='CHECKPOINT':
                ck(req['kind']=='CHECKPOINT' and r['stage']==req['stage'] and r['source_sha']==dg(req['coord']),'CP_ID')
                src=known_sources[dg(req['coord'])];ck(src['source_request']==r['source_request'] and src['wire_end']==r['source_origin_event'],'CP_PAID_SOURCE')
                state_index=src['wire_start']-1+int(r['stage'][-1])-1
                ck(r['state']==wire[state_index]['response'] and r['state_sha']==dg(r['state']) and r['prepared_sha']==src['prepared_sha'],'CP_ACTUAL_STATE')
                cps[(epoch,r['ticket_id'])]=item;continue
            if req['kind']=='SELECT_RESUME':
                selected=verify_selection(req,r,cps,known_sources,protocol)
                selections[(epoch,req['request_id'])]=item
                if not selected:
                    ck(r['wire_end']==(max(used) if used else 0),'DENIAL_NO_HIDDEN_HTTP');denied+=1;continue
                stages[selected]+=1
            start,end=r['wire_start'],r['wire_end'];part=wire[start-1:end]
            ck(1<=start<=end<=len(wire) and not (set(range(start,end+1))&used),'API_WIRE_PARTITION');used.update(range(start,end+1))
            expected=['normalize','context','prepare']
            if r['kind']=='ORIGIN':
                if req['kind']=='SELECT_RESUME':
                    cp=cps[(epoch,r['checkpoint_id'])]['response']
                    ck(r['mode']==cp['stage'] and r['checkpoint_id']==cp['ticket_id'],'CP_RESUME_LINK')
                    old=qpart(cp['source_request']);old.update(req['changes']);ck(r['coord']==old,'CP_POINT')
                    expected={1:['context','prepare'],2:['prepare'],3:[]}[selected];cpres+=1
                    if selected==2:
                        cctx=part[0]['payload']['contextual']
                        ck(cctx['topology']==cp['state']['topology'] and cctx['topology_sha256']==cp['state']['topology_sha256'],'CP2_STATIC')
                else:ck(req['kind'] in ('EVAL','CONTROL') and req['coord']==r['coord'] and r['mode']=='FULL','FULL_POINT')
                expected+=['opaque_origin'];rec=orig[r['origin_count']-1]
                ck(rec==r['origin_receipt'] and rec['request']==r['source_request'] and rec['final_label']==r['label'],'API_ORIGIN_BIND')
                ck(part[-1]['response']['receipt_id']==r['origin_count'],'API_ORIGIN_HTTP')
                calls[(epoch,req['request_id'])]=item
                if req['kind']=='EVAL':known_sources[dg(r['coord'])]=r
                if req['kind']=='CONTROL':controls.append(r)
            else:
                ck(r['kind']=='PREPARED' and req['kind']=='PREPARE' and req['coord']==r['coord'],'API_PREPARED');preps[(epoch,req['request_id'][5:])]=item
            ck([e['service'] for e in part]==expected,'PHYSICAL_SUFFIX')
            p=(part[-1]['payload']['prepared'] if r['kind']=='ORIGIN' and r['mode']=='CP3' else part[-2 if r['kind']=='ORIGIN' else -1]['response'])
            ck(r['prepared']==p and r['prepared_sha']==dg(p) and qpart(p['request'])==r['coord'],'API_PREP_BIND')
        ck(used==set(range(1,len(wire)+1)),'NO_UNBOUND_HTTP')
        ck(sum(e['service']=='opaque_origin' for e in wire)==len(orig),'COUNT_REAL_ORIGIN')
        total_origin+=len(orig);total_wire+=len(wire)
    ck(len(set(epochs))==2 and total_origin==23 and total_wire==94 and cpres==8 and stages=={1:1,2:6,3:1} and denied==2,'LIVE_TOTALS')
    ck(len(controls)==2 and controls[0]['coord']==controls[1]['coord']=={'balance':54,'credit':24,'amount':29,'vip':True} and
       controls[0]['label']==controls[1]['label']=='ALLOW' and all(r['tenant']=='MESH_1' for r in controls),'REAL_CONTROL')
    return {'calls':calls,'preps':preps,'cps':cps,'selections':selections,'cp_stages':stages,'cp_denied':denied,'epochs':epochs,'protocol':protocol,'binding':binding,
            'counts':{'native_graph_origin':total_origin,'original_http_events':total_wire,'real_checkpoint_resumptions':cpres,
                      'unchanged_dependency_files':81,'graph_algorithm':'EDMONDS_KARP_INDEPENDENT_OF_NATIVE_DINITZ','physical_control_calls':2}}
