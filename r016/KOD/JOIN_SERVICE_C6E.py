"""Local physical cross-domain join worker. Contract is intentionally hidden
from learning component, not from the trusted verifier. NOT remote attestation.
Actual physical graph and SQL responses MUST be provided and audit-verified.
"""
import argparse,hashlib,hmac,json,os,secrets,signal
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path

def js(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(v):return hashlib.sha256(js(v).encode()).hexdigest()

def evaluate(req):
 q=req['coord'];g=q['graph'];s=q['sql']
 if type(g['amount']) is not int or type(s['requested']) is not int:raise ValueError('wrong coordinates')
 return 'ALLOW' if (req['graph_label']=='ALLOW' and req['sql_label']=='ALLOW' and g['amount']-s['requested']==23) else 'DENY'

def main(args):
 key=secrets.token_bytes(32); epoch=secrets.token_hex(20);count=[0]
 logfile=open(args.trace,'x',encoding='utf8')
 class H(BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def do_POST(self):
   try:
    if self.path!='/join':raise ValueError('endpoint')
    n=int(self.headers.get('Content-Length','0'))
    if n<=0 or n>20000:raise ValueError('size')
    q=json.loads(self.rfile.read(n));data=q['coord']
    if set(data)!={'graph','sql'}:raise ValueError('coordinates')
    label=evaluate(q);count[0]+=1
    rc={'id':q['id'],'epoch':epoch,'label':label,'coord':data,'graph_label':q['graph_label'],
        'sql_label':q['sql_label'],'graph_receipt_sha':q['graph_receipt_sha'],
        'sql_receipt_sha':q['sql_receipt_sha'],'seq':count[0]}
    rc['mac']=hmac.new(key,js(rc).encode(),hashlib.sha256).hexdigest()
    logfile.write(js({'request':q,'response':rc})+'\n');logfile.flush();os.fsync(logfile.fileno())
    b=js(rc).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
   except Exception as ex:
    b=js({'error':type(ex).__name__}).encode();self.send_response(400);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
 server=ThreadingHTTPServer(('127.0.0.1',0),H)
 Path(args.ready).write_text(js({'url':'http://127.0.0.1:'+str(server.server_address[1]),'epoch':epoch,'worker_sha':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()})+'\n')
 def end(signo,frame):raise KeyboardInterrupt()
 signal.signal(signal.SIGINT,end);signal.signal(signal.SIGTERM,end)
 try:server.serve_forever(poll_interval=.1)
 except KeyboardInterrupt:pass
 finally:
  server.server_close();logfile.close()
  Path(args.expired_key).write_text(js({'epoch':epoch,'expired_key_hex':key.hex(),'not_live_capability':True})+'\n')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--ready',required=True);p.add_argument('--trace',required=True);p.add_argument('--expired-key',required=True);main(p.parse_args())
