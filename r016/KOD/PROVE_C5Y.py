"""Trusted local proof adapter for a credit interaction. Not imported by learner.
Proofs depend on source-pinned controlled origin policy, not arbitrary black-box inference.
"""
import ast,hashlib,itertools,json
from pathlib import Path
from COMMON_C5P import G1,AX,inside,graph,flow_ok

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(v,w):
    if not v:raise ValueError('PROVE_C5Y_'+w)

def policy(code,expected_sha):
    data=Path(code).read_bytes();ck(sha(data)==expected_sha,'SERVICE_PIN')
    tree=ast.parse(data.decode())
    values=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='private' for t in n.targets):
            values.append(ast.literal_eval(n.value))
    ck(len(values)==1,'ONE_POLICY_AST')
    p=values[0]
    ck(set(p)=={'fixture_id','balance_floor','combined_floor','credit_floor','requires_vip'} and
       p['requires_vip'] is True and p['fixture_id']=='C5Y_CREDIT_INTERACTION','POLICY_SCHEMA')
    return p

def points(box):
    for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        yield {'balance':b,'credit':c,'amount':a,'vip':True}

def label(p,q):
    return 'ALLOW' if q['vip'] and q['balance']>=p['balance_floor'] and q['balance']+q['credit']-q['amount']>=p['combined_floor'] and q['credit']>=p['credit_floor'] else 'DENY'

def make(box,y,hs,src,topology,p,service_sha,epoch,rev,parent_pin):
    from LEARN_C5Y import consensus
    ck(y in ('ALLOW','DENY') and hs,'LABEL_FAMILY')
    coords=list(points(box));ck(len(coords)>=2 and len(coords)<=1000 and all(inside(q,G1) for q in coords),'BOUNDED_G1')
    ck(all(consensus(hs,q)==y and label(p,q)==y for q in coords),'UNANIMOUS_OR_TRUSTED_POLICY')
    ck(src['label']==y and src['policy_sha']==dg(p) and src['payload']['origin_receipt']['policy_sha256']==dg(p),'PHYSICAL_SOURCE')
    ck(src['coord'] in coords,'SOURCE_IN_REGION')
    if y=='ALLOW':
        lower={'balance':box['balance'][0],'credit':box['credit'][0],
               'amount':box['amount'][1],'vip':True}
        ck(src['coord']==lower,'LOWER_PHYSICAL_SOURCE')
        g=graph(topology,lower)
        receipt=src['payload']['origin_receipt']; flow_ok(g,receipt['edge_flows'],receipt['max_flow'])
        ck(receipt['max_flow']>=box['amount'][1],'FLOW_FEASIBILITY')
        flow={'graph':g,'max_flow':receipt['max_flow'],'edge_flows':receipt['edge_flows']}
    else: flow=None
    return {'kind':'LOCAL_PINNED_INTERACTION_RANGE_C5Y','box':box,'label':y,
        'epoch':epoch,'revision':rev,'H_sha256':dg(hs),'H_count':len(hs),'G1_sha256':dg(G1),
        'parent_native_sha256':parent_pin,'topology_sha256':dg(topology),'service_sha256':service_sha,
        'trusted_policy':p,'policy_sha256':dg(p),'source_id':src['id'],'source_receipt_sha':src['receipt_sha'],
        'lower_flow_witness':flow,'trust_scope':'TRUSTED_LOCAL_PINNED_SERVICE_NOT_REMOTE_ATTESTATION'}

def verify(pf,service_code,hs,src,topology,epoch,rev,parent_pin):
    ck(pf['kind']=='LOCAL_PINNED_INTERACTION_RANGE_C5Y' and
       pf['parent_native_sha256']==parent_pin and pf['G1_sha256']==dg(G1) and
       pf['topology_sha256']==dg(topology) and pf['epoch']==epoch and pf['revision']==rev,
       'IDENTITY')
    ck(pf['H_sha256']==dg(hs) and pf['H_count']==len(hs),'MODEL_BIND')
    p=policy(service_code,pf['service_sha256'])
    ck(pf['trusted_policy']==p and pf['policy_sha256']==dg(p),'POLICY_BIND')
    expected=make(pf['box'],pf['label'],hs,src,topology,p,pf['service_sha256'],epoch,rev,parent_pin)
    ck(pf==expected,'RECONSTRUCTED_WITNESS')
    return True
