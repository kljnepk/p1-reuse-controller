"""Experimental physical node with an undisclosed-to-controller relational rule.
The learner uses only actual HTTP labels, checkpoint records, a finite model language.
This is a FIXTURE, NOT an arbitrary black-box correctness demonstration.
"""
from __future__ import annotations
import argparse,hashlib,json,os,secrets,signal,sys,time
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()

def serve(a):
    native=Path(a.native_src).resolve(strict=True)
    sys.path[:0]=[str(native),str(native/'frozen')]
    import RUNTIME_R062A as runtime
    from OPAQUE_ORACLE_R068F import POLICIES,physical_origin,fingerprint
    from RUNTIME_R062A import solver,need
    protocol_path=Path(a.protocol);proto=json.loads(protocol_path.read_text())
    assert proto['tenants']=={'MESH_1':'MESH_1','MESH_2':'MESH_2'}
    # These parameters are private to the experimental origin implementation.
    # They are deliberately absent from READY, controller code, and H seeding.
    secret={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,
            'combined_floor':61,'requires_vip':True}
    cfg=runtime.Configuration(proto);svc=runtime.Services(cfg,Path(a.certificates))
    stopped=False;servers=[]
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    def paid_origin(payload):
        request=payload['request'];prepared=payload['prepared'];cfg.check_prepared(prepared)
        need(request==prepared['request'] and payload['opaque_payload']==prepared['opaque_payload'],'C5H_ORIGIN_PREPARED')
        if request['tenant_id']=='MESH_1':
            return physical_origin(svc,payload,POLICIES['HOLE_BOX_12'])
        need(request['tenant_id']=='MESH_2','C5H_TENANT')
        begin=time.perf_counter_ns()
        f=solver.solve(prepared['flow_graph'])
        ns=time.perf_counter_ns()-begin
        feas=f['max_flow']>=request['amount']
        accepted=(request['vip'] is True and request['balance']>=secret['balance_floor'] and
                  request['balance']+request['credit']-request['amount']>=secret['combined_floor'])
        label='ALLOW' if feas and accepted else 'DENY'
        with svc.lock:
            svc.calls+=1;number=svc.calls
            receipt=dict(receipt=number,request=request,graph_sha256=prepared['graph_sha256'],
                solver_ns=ns,policy_sha256=digest(secret),policy_veto=feas and not accepted,
                flow_label='ALLOW' if feas else 'DENY',final_label=label,**f)
            svc.cert.write(js(receipt)+'\n');svc.cert.flush()
        return {'result':label,'node_version':cfg.p['version'],
                'side_effect_signature':cfg.p['side_effect_signature'],'receipt_id':number}
    try:
        for tag,handler in [('normalize',svc.normalize),('context',svc.context),
                            ('prepare',svc.prepare),('opaque_origin',paid_origin)]:
            servers.append((tag,runtime.b.start_service(tag,handler)))
        ready={'fresh_process':True,'session_nonce':secrets.token_hex(24),
               'protocol_sha256':sha(protocol_path.read_bytes()),
               'policy_sha256':{'MESH_1':fingerprint(POLICIES['HOLE_BOX_12']),
                                'MESH_2':digest(secret)},
               'tenants':['MESH_1','MESH_2'],'urls':{k:s.url for k,s in servers},
               'service_pid':os.getpid(),'fixture_disclosure':'NO_RULE_TO_CONTROLLER'}
        with Path(a.ready).open('x',encoding='utf8') as f:
            f.write(js(ready)+'\n');f.flush();os.fsync(f.fileno())
        print('C5H_SERVICE_READY='+ready['session_nonce'],flush=True)
        while not stopped:time.sleep(.1)
    finally:
        for _,svcobj in reversed(servers):svcobj.close()
        svc.close()
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for f in ('native-src','protocol','certificates','ready'):p.add_argument('--'+f,required=True)
    serve(p.parse_args())
