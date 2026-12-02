"""Local physical graph/SQL JOIN with externally controlled structural policy shift.
Control token belongs solely to the test administrator, not the H learner.
Same worker epoch before/after shift; phase is recorded for audit and exposed in
signed receipts (thus the *execution monitor* can see it, but GRAMMAR_C6G cannot).
This is an explicitly controlled change, NOT truly opaque remote drift.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,os,secrets,signal,sqlite3
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def label(q,phase,gl,sl):
 if gl!='ALLOW' or sl!='ALLOW':return 'DENY'
 g,s=q['graph'],q['sql']
 if g['amount']-s['requested']!=23:return 'DENY'
 if phase==0:return 'ALLOW'
 return 'ALLOW' if g['credit']-s['locked']>=28 else 'DENY'
def valid(q):
 if type(q) is not dict or set(q)!={'graph','sql'}:return False
 g,s=q['graph'],q['sql']
 if type(g) is not dict or set(g)!={'balance','credit','amount','vip'} or g['vip'] is not True:return False
 if type(s) is not dict or set(s)!={'stock','reserved','locked','requested'}:return False
 if any(type(g[k]) is not int for k in ('balance','credit','amount')) or any(type(x) is not int for x in s.values()):return False
 return (63<=g['balance']<=70 and 20<=g['credit']<=30 and 27<=g['amount']<=32 and
    10<=s['stock']<=16 and 1<=s['reserved']<=4 and 0<=s['locked']<=8 and 4<=s['requested']<=9 and
    s['reserved']+s['locked']<=s['stock'])
def run(args):
 work=Path(args.work);db=work/'JOIN_PHYSICAL.sqlite';ready=work/'JOIN_READY_C6G.json';trace=work/'JOIN_HTTP_C6G.jsonl';keyfile=work/'JOIN_EXPIRED_C6G.json'
 admin=secrets.token_hex(24);key=secrets.token_bytes(32);epoch=sha(key);phase=0
 c=sqlite3.connect(db);c.execute('CREATE TABLE physical(id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT UNIQUE, phase INTEGER, coord TEXT, label TEXT, source_graph_sha TEXT, source_sql_sha TEXT, receipt_sha TEXT)');c.commit();c.close()
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def do_POST(self):
   nonlocal phase
   try:
    size=int(self.headers.get('Content-Length','0'))
    if size<1 or size>20000:raise ValueError('SIZE')
    req=json.loads(self.rfile.read(size))
    if self.path=='/control/flip':
     if set(req)!={'admin_token','reason'} or req['admin_token']!=admin or phase!=0:raise ValueError('ADMIN_DENIED')
     phase=1
     reply={'kind':'CONTROL_FLIP','phase':1,'epoch':epoch,'reason_sha':dg(req['reason'])}
     reply['mac']=hmac.new(key,js(reply).encode(),hashlib.sha256).hexdigest()
    elif self.path=='/join':
     if set(req)!={'id','coord','graph_label','sql_label','graph_receipt_sha','sql_receipt_sha'}:raise ValueError('REQ_KEYS')
     q=req['coord']
     if not valid(q) or req['graph_label'] not in ('ALLOW','DENY') or req['sql_label'] not in ('ALLOW','DENY'):raise ValueError('INPUT_SCOPE')
     y=label(q,phase,req['graph_label'],req['sql_label'])
     conn=sqlite3.connect(db);conn.execute('BEGIN IMMEDIATE')
     try:
      conn.execute('INSERT INTO physical(request_id,phase,coord,label,source_graph_sha,source_sql_sha) VALUES(?,?,?,?,?,?)',
       (req['id'],phase,js(q),y,req['graph_receipt_sha'],req['sql_receipt_sha']))
      seq=conn.execute('SELECT last_insert_rowid()').fetchone()[0];conn.commit()
     finally:conn.close()
     fields={'id':req['id'],'coord':q,'label':y,'phase':phase,'seq':seq,'epoch':epoch,
       'graph_receipt_sha':req['graph_receipt_sha'],'sql_receipt_sha':req['sql_receipt_sha']}
     fields['mac']=hmac.new(key,js(fields).encode(),hashlib.sha256).hexdigest()
     reply=fields
     conn=sqlite3.connect(db);conn.execute('UPDATE physical SET receipt_sha=? WHERE id=?',(dg(reply),seq));conn.commit();conn.close()
    else:raise ValueError('PATH')
    with trace.open('a',encoding='utf8') as f:
     f.write(js({'op':self.path,'request':({k:v for k,v in req.items() if k!='admin_token'}),'response':reply})+'\n');f.flush();os.fsync(f.fileno())
    payload=js(reply).encode();self.send_response(200)
   except Exception as exc:
    payload=js({'error':str(exc)}).encode();self.send_response(422)
   self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
 server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
 ready.write_text(js({'url':'http://127.0.0.1:'+str(server.server_address[1]),'pid':os.getpid(),'epoch':epoch,'control_token':admin})+'\n')
 signal.signal(signal.SIGINT,lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
 try:server.serve_forever(poll_interval=.04)
 except KeyboardInterrupt:pass
 finally:
  server.server_close();keyfile.write_text(js({'epoch':epoch,'expired_key_hex':key.hex(),'final_phase':phase,'not_remote_attestation':True})+'\n')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);run(p.parse_args())
