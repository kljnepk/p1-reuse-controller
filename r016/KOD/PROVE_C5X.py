"""Trusted LOCAL source-to-range proof adapter. NEVER imported by LEARN_C5X.
The proof uses a *pinned local source template* and its declared mode, not inference
of an unknown black box. No remote attestation or proof of arbitrary Python.
"""
from __future__ import annotations
import ast,hashlib,itertools,json
from pathlib import Path
from COMMON_C5P import G1,AX,inside,graph,flow_ok

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(v,why):
    if not v:raise ValueError('PROVE_C5X_'+why)

def local_policy(code,mode,expected_sha):
    raw=Path(code).read_bytes();ck(sha(raw)==expected_sha,'SERVICE_PIN')
    tree=ast.parse(raw.decode('utf-8'))
    nodes=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='policies' for t in node.targets):
            nodes.append(node)
    ck(len(nodes)==1,'SERVICE_POLICY_AST')
    policies=ast.literal_eval(nodes[0].value)
    ck(set(policies)=={'PERSISTENT_UNIDENTIFIABLE','PERSISTENT_IDENTIFIABLE'},'MODE_SCOPE')
    ck(mode in policies,'MODE_NOT_DECLARED')
    for x in policies.values():
        ck(set(x)=={'fixture_id','balance_floor','combined_floor','requires_vip'} and
           type(x['combined_floor']) is int and type(x['balance_floor']) is int and
           x['requires_vip'] is True,'POLICY_SHAPE')
    return policies[mode]

def region_points(region):
    for b,c,a in itertools.product(*(range(region[k][0],region[k][1]+1) for k in AX)):
        yield {'balance':b,'credit':c,'amount':a,'vip':True}

def policy_label(policy,p):
    return ('ALLOW' if p['vip'] and p['balance']>=policy['balance_floor']
            and p['balance']+p['credit']-p['amount']>=policy['combined_floor'] else 'DENY')

def proof(tenant,mode,epoch,rev,region,label,hs,source,topology,policy,service_sha,parent_sha):
    ck(tenant=='MESH_2' and label in ('ALLOW','DENY') and hs,'ARGUMENTS')
    ck(all(inside(p,G1) for p in region_points(region)),'G1_SCOPE')
    from LEARN_C5X import predict
    ck(all(predict(h,p)==label for h in hs for p in region_points(region)),'H_CONSENSUS')
    ck(all(policy_label(policy,p)==label for p in region_points(region)),'POLICY_SCOPE')
    src_coord=source['coord'];src=source['payload']
    ck(source['label']==label and source['policy_sha']==dg(policy) and
       src['origin_receipt']['policy_sha256']==dg(policy),'PAID_SOURCE_POLICY')
    spec=topology
    if label=='ALLOW':
        lower={'balance':region['balance'][0],'credit':region['credit'][0],
               'amount':region['amount'][1],'vip':True}
        ck(src_coord==lower,'LOWER_SOURCE_REQUIRED')
        lo_graph=graph(spec,lower)
        ck(src['prepared']['flow_graph']==lo_graph,'LOWER_GRAPH')
        flow=src['origin_receipt']['edge_flows'];value=src['origin_receipt']['max_flow']
        flow_ok(lo_graph,flow,value);ck(value>=region['amount'][1],'FLOW_LOWER_BOUND')
    else:
        ck(src_coord in list(region_points(region)),'DENY_SOURCE_IN_SCOPE')
        ck(all(policy_label(policy,p)=='DENY' for p in region_points(region)),'DENY_POLICY')
        lo_graph=None;flow=None;value=None
    obj={'kind':'LOCAL_PINNED_SOURCE_CONDITIONAL_RANGE_C5X','mode':mode,'tenant':tenant,
        'epoch':epoch,'revision':rev,'region':region,'label':label,
        'H_sha256':dg(hs),'H_count':len(hs),'g1_sha256':dg(G1),
        'parent_sha256':parent_sha,'service_sha256':service_sha,
        'policy_sha256':dg(policy),'trusted_policy':policy,
        'topology_sha256':dg(spec),'paid_source_id':source['id'],
        'paid_source_sha256':source['receipt_sha'],
        'flow_lower_graph':lo_graph,'flow_lower_value':value,'flow_lower_edges':flow,
        'trust_scope':'PINNED_LOCAL_SOURCE_TEMPLATE_AND_LAUNCHER_NOT_REMOTE_ATTESTATION'}
    return obj

def verify(obj,code,hs,paid_row,spec,expected_parent_sha):
    ck(obj['kind']=='LOCAL_PINNED_SOURCE_CONDITIONAL_RANGE_C5X' and
       obj['parent_sha256']==expected_parent_sha and obj['g1_sha256']==dg(G1),'PROOF_IDENTITY')
    ck(obj['H_sha256']==dg(hs) and obj['H_count']==len(hs),'FAMILY_BINDING')
    ck(obj['topology_sha256']==dg(spec),'GRAPH_BINDING')
    policy=local_policy(code,obj['mode'],obj['service_sha256'])
    ck(policy==obj['trusted_policy'] and dg(policy)==obj['policy_sha256'],'POLICY_BINDING')
    ck(paid_row['id']==obj['paid_source_id'] and paid_row['receipt_sha']==obj['paid_source_sha256'], 'SOURCE_BINDING')
    expected=proof(obj['tenant'],obj['mode'],obj['epoch'],obj['revision'],obj['region'],
          obj['label'],hs,paid_row,spec,policy,obj['service_sha256'],expected_parent_sha)
    ck(expected==obj,'PROOF_RECONSTRUCTION')
    return True
