"""Signed local adapter around byte-identical C5H native graph HTTP pipeline.
CHECKPOINT uses E1's actual states. RESUME invokes original Pipeline.resume.
No DSL evaluator substitutes for origin. Trusted host/launcher assumed.
"""
from __future__ import annotations
import argparse,copy,hmac,hashlib,json,os,secrets,signal,subprocess,sys,threading,time
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from COMMON_C5R import js,sha,dg,ck,valid,bundle,AX
from RUN_M3B import HTTP,Pipeline
from CP_C5R import source_catalog,execute as selected_execute

def main(a):
    code=Path(__file__).resolve().parent;work=Path(a.ready).parent
    key=bytes.fromhex(sys.stdin.readline().strip());ck(len(key)==32,'KEY')
    contract=bundle(code);proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
    ready=work/'NATIVE_READY.json';log=(work/'NATIVE_SERVICE.log').open('xb');certs=work/'ORIGIN_CERTIFICATES.jsonl'
    service=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C5H.py'),'--native-src',str(code/'native_src'),
       '--protocol',str(code/'INPUTS/PROTOCOL_M3B.json'),'--certificates',str(certs),'--ready',str(ready)],
       cwd=str(code),stdout=log,stderr=subprocess.STDOUT)
    server=None;stop=False;http=None
    def cleanup_signal(*_):
        nonlocal stop
        stop=True
        if server:threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGTERM,cleanup_signal);signal.signal(signal.SIGINT,cleanup_signal)
    try:
        until=time.monotonic()+25
        while not ready.exists():
            ck(not stop and service.poll() is None and time.monotonic()<until,'NATIVE_READY');time.sleep(.03)
        info=json.loads(ready.read_text());ck(info['service_pid']==service.pid,'NATIVE_PID')
        http=HTTP(info);pipe=Pipeline(http,proto,info);sources={};tickets={};seq_seen=0
        wire=(work/'HTTP.jsonl').open('x');api=(work/'API.jsonl').open('x');flushed=0
        def flush():
            nonlocal flushed
            for e in http.events[flushed:]:wire.write(js(e)+'\n')
            flushed=len(http.events);wire.flush()
        def signed(req,payload):
            r={**payload,**{k:req[k] for k in ('request_id','nonce','seq','epoch')},'program_sha':contract,
               'worker_pid':os.getpid(),'native_pid':service.pid,'native_session':info['session_nonce']}
            r['mac']=hmac.new(key,js(r).encode(),hashlib.sha256).hexdigest();return r
        def response(req):
            nonlocal seq_seen
            ck(type(req) is dict and req.get('epoch')==a.epoch and type(req.get('seq')) is int and req['seq']>seq_seen,'EPOCH_SEQUENCE')
            ck(type(req.get('nonce')) is str and len(req['nonce'])==64 and type(req.get('request_id')) is str and len(req['request_id'])<160,'REQUEST_ID')
            seq_seen=req['seq'];ck(service.poll() is None and bundle(code)==contract,'LOCAL_DEPENDENCIES')
            kind=req['kind'];start=len(http.events)
            if kind in ('EVAL','PREPARE','CONTROL'):
                pt=valid(req['coord']);tenant='MESH_1' if kind=='CONTROL' else 'MESH_2'
                qr=pipe.request(tenant,req['request_id'],tuple(pt[k] for k in (*AX,'vip')))
                pre,states=pipe.before_origin(qr,save_cp=True)
                if kind=='PREPARE':
                    flush();return signed(req,{'kind':'PREPARED','coord':pt,'prepared':pre,'prepared_sha':dg(pre),
                        'wire_start':start+1,'wire_end':len(http.events),'tenant':tenant})
                y,event=pipe.paid(qr,pre);mode='FULL';ticket=''
                sources[(tenant,dg(pt))]={'id':qr['request_id'],'source_id':qr['request_id'],'request':qr,'prepared':pre,
                    'tenant':tenant,'epoch_id':a.epoch,'states':states,'response':y,'event':event}
            elif kind=='CHECKPOINT':
                pt=valid(req['coord']);stage=req['stage'];ck(stage in ('CP1','CP2','CP3'),'CP_STAGE')
                source=sources.get(('MESH_2',dg(pt)));ck(source is not None,'CP_PAID_SOURCE')
                state=copy.deepcopy(source['states'][int(stage[-1])-1][1] if stage!='CP3' else source['prepared']);tid=dg({'epoch':a.epoch,'stage':stage,'source':source['source_id'],'nonce':secrets.token_hex(24)})
                cp={'cp_id':tid,'tenant':'MESH_2','source_id':source['source_id'],'epoch_id':a.epoch,
                    'stage':int(stage[-1]),'legal':1,'state_json':js(state),'state_sha':dg(state)}
                tickets[tid]=(cp,source)
                return signed(req,{'kind':'CHECKPOINT','stage':stage,'ticket_id':tid,'source_sha':dg(pt),'state':state,
                    'state_sha':dg(state),'source_request':source['request'],'source_origin_event':source['event']['seq'],
                    'prepared_sha':dg(source['prepared']),'context_sha':dg(source['states'][1][1])})
            elif kind=='SELECT_RESUME':
                pt_source=valid(req['coord']);source=sources.get(('MESH_2',dg(pt_source)))
                start=len(http.events)
                if source is None:
                    selection={'source':None,'required_fields':req['required_fields'],'candidates':[],
                               'catalog':[],'selected':None,'fixture':req['fixture'],
                               'engine':'FROZEN_FLOW_ADAPTER_CHECK_PROBE_AND_INHERITED_SELECT',
                               'error':'NO_CURRENT_EPOCH_E1_SOURCE'}
                    return signed(req,{'kind':'CP_DENIED','selection':selection,'wire_start':start+1,'wire_end':start})
                source_tickets={cp['stage']:tid for tid,(cp,src) in tickets.items() if src is source}
                ck(set(source_tickets)=={1,2,3},'CATALOG_COMPLETE')
                catalog=source_catalog(source,a.epoch,source_tickets)
                selection,answer=selected_execute(proto,source,catalog,req['required_fields'],req['changes'],req['fixture'],http)
                if answer is None:
                    return signed(req,{'kind':'CP_DENIED','selection':selection,'wire_start':start+1,'wire_end':len(http.events)})
                pre=answer['prepared'];qr=pre['request'];pt={k:qr[k] for k in (*AX,'vip')}
                event=http.events[-1];y=event['response'];mode='CP'+str(answer['stage']);ticket=answer['checkpoint_id'];tenant='MESH_2'
                states=source['states']
            elif kind=='RESUME':
                ticket=req['ticket_id'];ck(ticket in tickets,'CP_TICKET');cp,source=tickets[ticket]
                changes=req['changes'];ck(type(changes) is dict and bool(changes) and set(changes)<=set(AX),'CP_CHANGES')
                pt={k:source['request'][k] for k in (*AX,'vip')};pt.update(changes);valid(pt)
                qr,pre,y,event,seqs=pipe.resume(copy.deepcopy(cp),source,pt,req['request_id'])
                states=source['states'];mode='CP'+str(cp['stage']);tenant='MESH_2'
            else:raise ValueError('UNSUPPORTED_KIND')
            receipts=[json.loads(x) for x in certs.read_text().splitlines()]
            origin=receipts[y['receipt_id']-1];ck(origin['request']==qr and origin['final_label']==y['result'],'ORIGIN_FILE_BIND')
            flush()
            return signed(req,{'kind':'ORIGIN','mode':mode,'coord':pt,'label':y['result'],'tenant':tenant,
                'checkpoint_id':ticket,'prepared':pre,'prepared_sha':dg(pre),'graph_sha':pre['graph_sha256'],
                'origin_receipt':origin,'origin_count':y['receipt_id'],'wire_start':start+1,'wire_end':len(http.events),
                'source_request':qr,'prepared_reconstructed':mode in ('CP1','CP2'),
                **({'selection':selection,'dual_rebound':True} if kind=='SELECT_RESUME' else {})})
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                req={}
                try:
                    ck(self.path=='/api','ROUTE');n=int(self.headers.get('Content-Length','0'));ck(0<n<20000,'BODY')
                    req=json.loads(self.rfile.read(n));rep=response(req);status=200
                except Exception as e:flush();rep={'error':str(e)};status=400
                api.write(js({'request':req,'response':rep,'status':status})+'\n');api.flush()
                body=js(rep).encode();self.send_response(status);self.send_header('Content-Length',str(len(body)))
                self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)
        server=HTTPServer(('127.0.0.1',0),Handler)
        Path(a.ready).write_text(js({'url':'http://127.0.0.1:'+str(server.server_port),'pid':os.getpid(),
            'native_pid':service.pid,'epoch':a.epoch,'bundle_sha':contract})+'\n')
        try:server.serve_forever(poll_interval=.04)
        finally:flush();wire.close();api.close()
    finally:
        if server:server.server_close()
        if service.poll() is None:
            service.terminate()
            try:service.wait(timeout=8)
            except subprocess.TimeoutExpired:service.kill();service.wait()
        log.close()
        (work/'NATIVE_EXIT.json').write_text(js({'terminated':service.poll() is not None,'pid':service.pid,'returncode':service.returncode})+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for f in ('ready','epoch'):p.add_argument('--'+f,required=True)
    main(p.parse_args())
