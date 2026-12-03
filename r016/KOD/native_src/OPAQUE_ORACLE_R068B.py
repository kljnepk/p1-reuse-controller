"""R068B deliberately synthetic *fixed-before-run* opaque origin policy.

The origin first computes and certifies genuine max flow. A separately pinned
external admission policy may refuse admission even when flow is feasible.
This is a targeted, disclosed limitation test, not an independent benchmark.
Controller and learner receive only HTTP result, receipt, and context pins.
"""
from __future__ import annotations
import hashlib, json, time

POLICY = {
    'policy_version':'admission-hold-v1',
    'reason':'synthetic_exclusive_vip_credit_window',
    'vip_required': True,
    'balance_inclusive': [50,55],
    'credit_inclusive': [20,25],
    'amount_inclusive': [29,31],
    'effect':'DENY_when_baseline_flow_would_ALLOW',
}

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def fingerprint(policy=POLICY):
    return hashlib.sha256(canonical(policy).encode('utf-8')).hexdigest()

def pin_protocol(p):
    result=json.loads(canonical(p));h=fingerprint()
    result['version'] += '-held-'+h[:12]
    result['side_effect_signature'] += '-held-'+h[:12]
    return result

def held(request, policy=POLICY):
    return (request['vip'] is policy['vip_required'] and
            policy['balance_inclusive'][0] <= request['balance'] <= policy['balance_inclusive'][1] and
            policy['credit_inclusive'][0] <= request['credit'] <= policy['credit_inclusive'][1] and
            policy['amount_inclusive'][0] <= request['amount'] <= policy['amount_inclusive'][1])

def physical_origin(svc, payload):
    """Real loopback handler, independent of controller and its chosen class."""
    cfg=svc.cfg;cfg.check_prepared(payload['prepared']);p=payload['prepared']
    from RUNTIME_R062A import need,solver,canon
    need(payload['request']==p['request'] and payload['opaque_payload']==p['opaque_payload'],
         'ORACLE_R068B_ENVELOPE')
    began=time.perf_counter_ns();result=solver.solve(p['flow_graph']);ns=time.perf_counter_ns()-began
    eligible=result['max_flow'] >= p['request']['amount']
    veto=eligible and held(p['request'])
    label='ALLOW' if eligible and not veto else 'DENY'
    with svc.lock:
        svc.calls+=1;receipt=svc.calls
        row=dict(receipt=receipt,request=p['request'],graph_sha256=p['graph_sha256'],
                 solver_ns=ns,policy_sha256=fingerprint(),policy_veto=veto,
                 flow_label='ALLOW' if eligible else 'DENY',final_label=label,**result)
        svc.cert.write(canon(row)+'\n');svc.cert.flush()
    return dict(result=label,node_version=cfg.p['version'],
                side_effect_signature=cfg.p['side_effect_signature'],receipt_id=receipt)
