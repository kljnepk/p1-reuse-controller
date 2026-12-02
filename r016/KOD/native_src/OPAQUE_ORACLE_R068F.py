"""Pre-registered synthetic admission policies confined to test origin.

No controller/learner module imports this oracle. Flow is solved physically
by the original R062A service, and a versioned synthetic veto is applied.
"""
from __future__ import annotations
import hashlib,json,time

PRIMARY=dict(vip_required=True,balance_inclusive=[50,55],
             credit_inclusive=[20,25],amount_inclusive=[29,31])
POLICIES={
 'HOLE_BOX_12':dict(policy_version='r068f-hole-box-12-v1',primary=PRIMARY,
     mode='HOLE_BOX',patch={'balance':[54,55],'credit':[23,24],'amount':[29,31]},
     description='Primary rectangle minus a 2x2x3 region not in R068C paid points'),
 'ISLAND_BOX_27':dict(policy_version='r068f-island-box-27-v1',primary=PRIMARY,
     mode='ISLAND_BOX',patch={'balance':[62,64],'credit':[21,23],'amount':[29,31]},
     description='Primary rectangle plus a disjoint 3x3x3 region'),
 'CROSS_ISLAND':dict(policy_version='r068f-cross-island-v1',primary=PRIMARY,
     mode='CROSS_ISLAND',center=[63,22,30],
     description='7-point axis cross, deliberately indistinguishable on axial probes from 27-point box')
}
SEEDS={'HOLE_BOX_12':(54,23,30,True),
       'ISLAND_BOX_27':(63,22,30,True),
       'CROSS_ISLAND':(63,22,30,True)}
# The test's immutable heldout set is never passed to the learner; first CROSS
# point refutes the learned 27-point box. The other points quantify its errors.
HELDOUT={
 'HOLE_BOX_12':[(55,24,31,True),(54,24,29,True),(56,24,30,True),
                (55,25,30,True),(54,24,30,False)],
 'ISLAND_BOX_27':[(62,21,29,True),(64,23,31,True),(61,21,30,True),
                  (64,24,30,True),(63,22,30,False)],
 'CROSS_ISLAND':[(62,21,29,True),(64,23,31,True),(61,21,30,True),
                 (64,24,30,True),(63,22,30,False)]
}

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def fingerprint(p):return hashlib.sha256(canon(p).encode('utf-8')).hexdigest()
def pinned_protocol(proto,policy):
    result=json.loads(canon(proto)); h=fingerprint(policy)
    result['version']+='-r068f-'+h[:12]
    result['side_effect_signature']+='-r068f-'+h[:12]
    return result

def in_box(req,bounds):
    return all(bounds[k][0] <= req[k] <= bounds[k][1]
               for k in ('balance','credit','amount'))

def held(req,policy):
    primary=policy['primary']
    base=req['vip'] is True and all(primary[k+'_inclusive'][0] <=req[k]<=primary[k+'_inclusive'][1]
              for k in ('balance','credit','amount'))
    patch=req['vip'] is True
    mode=policy['mode']
    if mode in ('HOLE_BOX','ISLAND_BOX'):
        patch=patch and in_box(req,policy['patch'])
    elif mode=='CROSS_ISLAND':
        center=policy['center']; xyz=(req['balance'],req['credit'],req['amount'])
        patch=patch and (xyz==tuple(center) or sum(x!=y for x,y in zip(xyz,center))==1
              and sum(abs(x-y) for x,y in zip(xyz,center))==1)
    else:raise ValueError('POLICY_UNKNOWN')
    return (base and not patch) if mode=='HOLE_BOX' else (base or patch)

def physical_origin(svc,payload,policy):
    cfg=svc.cfg;cfg.check_prepared(payload['prepared']);p=payload['prepared']
    from RUNTIME_R062A import need,solver,canon
    need(payload['request']==p['request'] and payload['opaque_payload']==p['opaque_payload'],
         'ORACLE_R068F_ENVELOPE')
    started=time.perf_counter_ns();result=solver.solve(p['flow_graph'])
    ns=time.perf_counter_ns()-started
    feasible=result['max_flow']>=p['request']['amount']
    veto=feasible and held(p['request'],policy)
    label='ALLOW' if feasible and not veto else 'DENY'
    with svc.lock:
        svc.calls+=1;receipt=svc.calls
        proof=dict(receipt=receipt,request=p['request'],graph_sha256=p['graph_sha256'],
                   solver_ns=ns,policy_sha256=fingerprint(policy),policy_veto=veto,
                   flow_label='ALLOW' if feasible else 'DENY',final_label=label,**result)
        svc.cert.write(canon(proof)+'\n');svc.cert.flush()
    return dict(result=label,node_version=cfg.p['version'],
                side_effect_signature=cfg.p['side_effect_signature'],receipt_id=receipt)
