"""C5W controlled adversarial graph origin. Native R062A solver and four real HTTP stages.
The pre-registered drift marker flips an otherwise hidden private policy threshold.
Not remote attestation; original C5H production source remains byte-identical and untouched.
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
    proto_path=Path(a.protocol);proto=json.loads(proto_path.read_text())
    assert proto['tenants']=={'MESH_1':'MESH_1','MESH_2':'MESH_2'}
    original={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
    injected=dict(original,fixture_id='C5W_INTENTIONAL_SILENT_DRIFT',combined_floor=75)
    cfg=runtime.Configuration(proto);service=runtime.Services(cfg,Path(a.certificates))
    switch=Path(a.drift);stopped=False;servers=[]
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    def physical(payload):
        request=payload['request'];prepared=payload['prepared'];cfg.check_prepared(prepared)
        need(request==prepared['request'] and payload['opaque_payload']==prepared['opaque_payload'],'C5W_PREPARED')
        if request['tenant_id']=='MESH_1':return physical_origin(service,payload,POLICIES['HOLE_BOX_12'])
        need(request['tenant_id']=='MESH_2','C5W_TENANT')
        selected=injected if switch.is_file() else original
        begin=time.perf_counter_ns();flow=solver.solve(prepared['flow_graph']);elapsed=time.perf_counter_ns()-begin
        feasible=flow['max_flow']>=request['amount']
        accepted=(request['vip'] is True and request['balance']>=selected['balance_floor'] and
            request['balance']+request['credit']-request['amount']>=selected['combined_floor'])
        label='ALLOW' if feasible and accepted else 'DENY'
        with service.lock:
            service.calls+=1;number=service.calls
            receipt=dict(receipt=number,request=request,graph_sha256=prepared['graph_sha256'],solver_ns=elapsed,
                policy_sha256=digest(selected),policy_veto=feasible and not accepted,
                flow_label='ALLOW' if feasible else 'DENY',final_label=label,**flow)
            service.cert.write(js(receipt)+'\n');service.cert.flush()
        return {'result':label,'node_version':cfg.p['version'],
            'side_effect_signature':cfg.p['side_effect_signature'],'receipt_id':number}
    try:
        for tag,func in [('normalize',service.normalize),('context',service.context),
                         ('prepare',service.prepare),('opaque_origin',physical)]:
            servers.append((tag,runtime.b.start_service(tag,func)))
        ready={'fresh_process':True,'session_nonce':secrets.token_hex(24),
            'protocol_sha256':sha(proto_path.read_bytes()),
            'policy_sha256':{'MESH_1':fingerprint(POLICIES['HOLE_BOX_12']),'MESH_2':digest(original)},
            'tenants':['MESH_1','MESH_2'],'urls':{k:s.url for k,s in servers},'service_pid':os.getpid(),
            'fault_service_sha256':sha(Path(__file__).read_bytes()),'fixture_disclosure':'NO_THRESHOLDS_IN_READY'}
        with Path(a.ready).open('x',encoding='utf-8') as f:
            f.write(js(ready)+'\n');f.flush();os.fsync(f.fileno())
        print('C5W_SERVICE_READY='+ready['session_nonce'],flush=True)
        while not stopped:time.sleep(.08)
    finally:
        for _,serv in reversed(servers):serv.close()
        service.close()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('native-src','protocol','certificates','ready','drift'):p.add_argument('--'+name,required=True)
    serve(p.parse_args())
