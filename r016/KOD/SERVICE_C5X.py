"""C5X restricted controlled origin: immutable private policy per process.
Two permanently drifted branches; **no restoration** occurs inside either session.
Actual four-stage HTTP + pinned graph solver. Not remote attestation.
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
    policies={
      'PERSISTENT_UNIDENTIFIABLE':{'fixture_id':'C5X_PERSISTENT_75','balance_floor':65,'combined_floor':75,'requires_vip':True},
      'PERSISTENT_IDENTIFIABLE':{'fixture_id':'C5X_PERSISTENT_69','balance_floor':65,'combined_floor':69,'requires_vip':True}}
    assert a.mode in policies
    private=policies[a.mode]  # Controller's learner is not given this mapping.
    cfg=runtime.Configuration(proto)
    service=runtime.Services(cfg,Path(a.certificates));stopped=False;servers=[]
    def stop(*_):
        nonlocal stopped
        stopped=True
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    def physical(payload):
        request=payload['request'];prepared=payload['prepared'];cfg.check_prepared(prepared)
        need(request==prepared['request'] and payload['opaque_payload']==prepared['opaque_payload'],'C5X_PREPARED')
        if request['tenant_id']=='MESH_1':return physical_origin(service,payload,POLICIES['HOLE_BOX_12'])
        need(request['tenant_id']=='MESH_2','C5X_TENANT')
        begin=time.perf_counter_ns();flow=solver.solve(prepared['flow_graph']);elapsed=time.perf_counter_ns()-begin
        feasible=flow['max_flow']>=request['amount']
        policy_ok=(request['vip'] is True and request['balance']>=private['balance_floor']
            and request['balance']+request['credit']-request['amount']>=private['combined_floor'])
        label='ALLOW' if feasible and policy_ok else 'DENY'
        with service.lock:
            service.calls+=1;number=service.calls
            receipt=dict(receipt=number,request=request,graph_sha256=prepared['graph_sha256'],solver_ns=elapsed,
                policy_sha256=digest(private),policy_veto=feasible and not policy_ok,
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
           'tenants':['MESH_1','MESH_2'],'urls':{k:s.url for k,s in servers},
           'service_pid':os.getpid(),'service_sha256':sha(Path(__file__).read_bytes()),
           'policy_identity':'PRIVATE_NOT_EXPOSED_TO_LEARNER','trust':'LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION'}
        with Path(a.ready).open('x',encoding='utf-8') as f:
            f.write(js(ready)+'\n');f.flush();os.fsync(f.fileno())
        print('C5X_SERVICE_READY='+ready['session_nonce'],flush=True)
        while not stopped:time.sleep(.08)
    finally:
        for _,srv in reversed(servers):srv.close()
        service.close()
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for x in ('native-src','protocol','certificates','ready','mode'):p.add_argument('--'+x,required=True)
    serve(p.parse_args())
