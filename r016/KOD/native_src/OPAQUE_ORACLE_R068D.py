"""Independent versioned adversarial test policy for R068D (oracle-side only).

Never imported by the R068C controller. Policy commits before any loopback HTTP.
All decisions retain genuine max-flow computation and mathematical receipts.
"""
from __future__ import annotations
import hashlib, json, time

BASE = dict(vip_required=True, balance_inclusive=[50, 55],
            credit_inclusive=[20, 25], amount_inclusive=[29, 31])
CHALLENGES = {
    'SINGLE_HOLE': dict(policy_version='r068d-hole-v1', primary=BASE,
        exclude_exact=[50,20,30,True], extra_exact=[],
        description='Primary rectangle minus one point not sampled by R068C'),
    'SECOND_ISLAND': dict(policy_version='r068d-two-v1', primary=BASE,
        exclude_exact=None, extra_exact=[[62,22,30,True]],
        description='Primary rectangle and one separate exception'),
}

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def fingerprint(policy):return hashlib.sha256(canon(policy).encode()).hexdigest()
def pinned_protocol(p,policy):
    r=json.loads(canon(p));h=fingerprint(policy)
    r['version']+='-challenge-'+h[:12]
    r['side_effect_signature']+='-challenge-'+h[:12]
    return r

def held(request,policy):
    coords=[request[k] for k in ('balance','credit','amount','vip')]
    primary=policy['primary']
    basic=(request['vip'] is primary['vip_required'] and
          all(primary[k+'_inclusive'][0]<=request[k]<=primary[k+'_inclusive'][1]
              for k in ('balance','credit','amount')))
    if policy['exclude_exact'] is not None and coords==policy['exclude_exact']:
        basic=False
    return basic or coords in policy['extra_exact']

def physical_origin(svc,payload,policy):
    """Real local origin computes flow, applies hidden admission rule, issues certificate."""
    cfg=svc.cfg;cfg.check_prepared(payload['prepared']);p=payload['prepared']
    from RUNTIME_R062A import need,solver,canon
    need(payload['request']==p['request'] and payload['opaque_payload']==p['opaque_payload'],
         'ORACLE_R068D_ENVELOPE')
    began=time.perf_counter_ns();result=solver.solve(p['flow_graph']);ns=time.perf_counter_ns()-began
    eligible=result['max_flow']>=p['request']['amount']
    veto=eligible and held(p['request'],policy)
    label='ALLOW' if eligible and not veto else 'DENY'
    with svc.lock:
        svc.calls+=1;receipt=svc.calls
        row=dict(receipt=receipt,request=p['request'],graph_sha256=p['graph_sha256'],
                 solver_ns=ns,policy_sha256=fingerprint(policy),policy_veto=veto,
                 flow_label='ALLOW' if eligible else 'DENY',final_label=label,**result)
        svc.cert.write(canon(row)+'\n');svc.cert.flush()
    return dict(result=label,node_version=cfg.p['version'],
                side_effect_signature=cfg.p['side_effect_signature'],receipt_id=receipt)
