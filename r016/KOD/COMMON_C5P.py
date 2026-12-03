"""C5P explicit local trust contract and pure proof checking. Standard library only."""
from __future__ import annotations
import hashlib,json
from pathlib import Path
AX=('balance','credit','amount')
BOX={'balance':[68,70],'credit':[28,30],'amount':[28,30],'vip':True}
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
PH='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
PO='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={PH:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',PO:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
POLICY={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(x,msg):
    if not x:raise ValueError('C5P_'+msg)
def valid(q):
    ck(type(q) is dict and set(q)==set(AX)|{'vip'} and q['vip'] is True,'POINT_FIELDS')
    ck(all(type(q[k]) is int and 0<=q[k]<=10000 for k in AX),'POINT_BOUNDS')
    return q
def inside(q,box):
    return q.get('vip') is True and all(type(q.get(k)) is int and box[k][0]<=q[k]<=box[k][1] for k in AX)
def bundle(code):
    code=Path(code);meta=json.loads((code/'DEPENDENCIES_C5P.json').read_text())
    for n,h in meta['files'].items():ck(sha((code/n).read_bytes())==h,'DEPENDENCY_'+n)
    return dg({'files':meta['files'],'adapter_sha':sha((code/'WORKER_C5P.py').read_bytes()),'adapter_support_sha':sha((code/'COMMON_C5P.py').read_bytes()),
               'protocol_sha':sha((code/'INPUTS/PROTOCOL_M3B.json').read_bytes()),'policy_sha':dg(POLICY)})
def graph(spec,q):
    edges=[]
    for u,v,e in spec['edges']:
        if type(e) is int:cap=e
        else:
            ck(type(e) is dict and set(e)<= {'field','gate'} and e.get('field') in ('balance','credit') and e.get('gate') in (None,'vip'),'CAPACITY_LANGUAGE')
            cap=q[e['field']] if not e.get('gate') or q[e['gate']] else 0
        ck(type(cap) is int and cap>=0,'CAPACITY')
        edges.append([u,v,cap])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}
def flow_ok(g,flows,value):
    ck(type(value) is int and value>=0 and type(flows) is list and len(flows)<=len(g['edges']),'FLOW_SIZE')
    caps={(u,v):cap for u,v,cap in g['edges']};bal=[0]*g['n'];seen=set()
    for row in flows:
        ck(type(row) is list and len(row)==3 and all(type(x) is int for x in row),'FLOW_ROW')
        u,v,flow=row;ck((u,v) in caps and (u,v) not in seen and 0<=flow<=caps[(u,v)],'FLOW_CAPACITY')
        seen.add((u,v));bal[u]+=flow;bal[v]-=flow
    ck(all(bal[i]==(value if i==g['source'] else -value if i==g['sink'] else 0) for i in range(g['n'])),'FLOW_CONSERVATION')
    return True

def verify_range(proof,protocol,bundle_sha):
    """A feasible lower-envelope flow suffices; no target max-flow execution."""
    ck(proof['kind']=='NATIVE_GRAPH_FEASIBLE_FLOW_AND_PINNED_POLICY','PROOF_KIND')
    ck(proof['bundle_sha']==bundle_sha and proof['tenant']=='MESH_2','PROOF_BIND')
    box=proof['box'];ck(box==BOX and proof['old_g1']==G1,'RANGE_G1')
    ck(all(G1[k][0]<=box[k][0]<=box[k][1]<=G1[k][1] for k in AX),'NO_G1_WIDENING')
    spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
    ck(proof['topology_sha']==dg(spec) and proof['policy_sha']==dg(POLICY),'PINNED_CONTRACT')
    lo={'balance':box['balance'][0],'credit':box['credit'][0],'amount':box['amount'][1],'vip':True}
    lg=graph(spec,lo);ck(proof['lower_graph']==lg,'LOWER_GRAPH')
    flow_ok(lg,proof['edge_flows'],proof['flow_value'])
    ck(proof['flow_value']>=box['amount'][1],'LOWER_FLOW_DEMAND')
    ck(box['balance'][0]>=POLICY['balance_floor'] and
       box['balance'][0]+box['credit'][0]-box['amount'][1]>=POLICY['combined_floor'],'POLICY_ALL_REGION')
    ck(proof['g1_sha']==dg(G1),'G1_BIND')
    return True
