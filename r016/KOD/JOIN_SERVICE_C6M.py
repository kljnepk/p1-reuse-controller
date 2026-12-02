"""Local physical graph/SQL JOIN with externally controlled structural policy shift.
Control token belongs solely to the test administrator, not the H learner. Five predeclared private policies; atomic generation-fenced effects.
C6M is a derived service; the original C6K source is preserved byte-identically.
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
 if phase in (1,2):return 'ALLOW' if g['credit']-s['locked']>=(28 if phase==1 else 29) else 'DENY'
 if phase==3:return 'ALLOW' if g['credit']-s['locked']+s['reserved']>=31 else 'DENY'
 if phase==4:return 'ALLOW' if (s['locked']+s['reserved'])%2==1 else 'DENY'
 raise ValueError('UNKNOWN_PRIVATE_POLICY')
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
 admin=secrets.token_hex(24);key=secrets.token_bytes(32);epoch=sha(key)
 c=sqlite3.connect(db)
 c.executescript('''PRAGMA journal_mode=WAL;
 CREATE TABLE generation(id INTEGER PRIMARY KEY CHECK(id=1), phase INTEGER NOT NULL CHECK(phase IN (0,1,2,3,4)));
 INSERT INTO generation VALUES(1,0);
 CREATE TABLE physical(id INTEGER PRIMARY KEY AUTOINCREMENT,request_id TEXT UNIQUE,phase INTEGER,coord TEXT,label TEXT,source_graph_sha TEXT,source_sql_sha TEXT,receipt_sha TEXT);
 CREATE TABLE receiver(id TEXT PRIMARY KEY,phase INTEGER NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,cert_sha TEXT NOT NULL,source_sha TEXT NOT NULL,lease_sha TEXT NOT NULL,receipt TEXT NOT NULL);
 CREATE TABLE denied(id TEXT PRIMARY KEY,phase_claimed INTEGER,phase_current INTEGER,reason TEXT,lease_sha TEXT);
 ''');c.close()
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def do_POST(self):
   try:
    size=int(self.headers.get('Content-Length','0'))
    if size<1 or size>20000:raise ValueError('SIZE')
    req=json.loads(self.rfile.read(size))
    if self.path=='/control/advance':
     if set(req)!={'admin_token','reason'} or req['admin_token']!=admin:raise ValueError('ADMIN_DENIED')
     conn=sqlite3.connect(db);conn.execute('BEGIN IMMEDIATE')
     try:
      phase=conn.execute('SELECT phase FROM generation WHERE id=1').fetchone()[0]
      if phase>=4:raise ValueError('ADMIN_MAX_PHASE')
      conn.execute('UPDATE generation SET phase=? WHERE id=1',(phase+1,));conn.commit()
     finally:conn.close()
     reply={'kind':'CONTROL_ADVANCE','phase':phase+1,'epoch':epoch,'reason_sha':dg(req['reason'])}
     reply['mac']=hmac.new(key,js(reply).encode(),hashlib.sha256).hexdigest()
    elif self.path=='/join':
     if set(req)!={'id','coord','graph_label','sql_label','graph_receipt_sha','sql_receipt_sha'}:raise ValueError('REQ_KEYS')
     q=req['coord']
     if not valid(q) or req['graph_label'] not in ('ALLOW','DENY') or req['sql_label'] not in ('ALLOW','DENY'):raise ValueError('INPUT_SCOPE')
     conn=sqlite3.connect(db);conn.execute('BEGIN IMMEDIATE')
     try:
      phase=conn.execute('SELECT phase FROM generation WHERE id=1').fetchone()[0]
      y=label(q,phase,req['graph_label'],req['sql_label'])
      conn.execute('INSERT INTO physical(request_id,phase,coord,label,source_graph_sha,source_sql_sha) VALUES(?,?,?,?,?,?)',
       (req['id'],phase,js(q),y,req['graph_receipt_sha'],req['sql_receipt_sha']))
      seq=conn.execute('SELECT last_insert_rowid()').fetchone()[0]
      lease_body={'epoch':epoch,'phase':phase,'monitor_id':req['id'],'monitor_seq':seq}
      lease={**lease_body,'mac':hmac.new(key,js(lease_body).encode(),hashlib.sha256).hexdigest()}
      fields={'id':req['id'],'coord':q,'label':y,'phase':phase,'seq':seq,'epoch':epoch,
       'graph_receipt_sha':req['graph_receipt_sha'],'sql_receipt_sha':req['sql_receipt_sha'],'lease':lease}
      fields['mac']=hmac.new(key,js(fields).encode(),hashlib.sha256).hexdigest()
      conn.execute('UPDATE physical SET receipt_sha=? WHERE id=?',(dg(fields),seq));conn.commit()
      reply=fields
     finally:conn.close()
    elif self.path=='/effect/commit':
     if set(req)!={'id','coord','label','cert_sha','source_sha','lease'}:raise ValueError('COMMIT_KEYS')
     if not valid(req['coord']) or req['label'] not in ('ALLOW','DENY'):raise ValueError('COMMIT_COORD')
     lease=req['lease'];body={k:lease[k] for k in ('epoch','phase','monitor_id','monitor_seq')}
     if lease['epoch']!=epoch or not hmac.compare_digest(lease['mac'],hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()):raise ValueError('LEASE_MAC_INVALID')
     if not isinstance(req['cert_sha'],str) or len(req['cert_sha'])!=64 or not isinstance(req['source_sha'],str) or len(req['source_sha'])!=64:raise ValueError('PROOF_HASH_FORMAT')
     conn=sqlite3.connect(db);conn.execute('BEGIN IMMEDIATE')
     try:
      phase=conn.execute('SELECT phase FROM generation WHERE id=1').fetchone()[0]
      monitor=conn.execute('SELECT id,phase,request_id FROM physical WHERE id=?',(lease['monitor_seq'],)).fetchone()
      if not monitor or monitor[1]!=lease['phase'] or monitor[2]!=lease['monitor_id']:raise ValueError('MONITOR_BIND_INVALID')
      existing=conn.execute('SELECT receipt FROM receiver WHERE id=?',(req['id'],)).fetchone()
      if existing:
       saved=json.loads(existing[0]);expected={'id':req['id'],'coord':req['coord'],'label':req['label'],'cert_sha':req['cert_sha'],'source_sha':req['source_sha'],'lease_sha':dg(lease)}
       if any(saved[k]!=expected[k] for k in expected):raise ValueError('IDEMPOTENCY_CONFLICT')
       reply={**saved,'reconciled':True}
      elif phase!=lease['phase']:
       conn.execute('INSERT INTO denied VALUES(?,?,?,?,?)',(req['id'],lease['phase'],phase,'STALE_GENERATION',dg(lease)))
       conn.commit()
       reply={'status':'DENIED_STALE_GENERATION','id':req['id'],'phase_claimed':lease['phase'],'phase_current':phase,'epoch':epoch}
       reply['mac']=hmac.new(key,js(reply).encode(),hashlib.sha256).hexdigest()
      else:
       fields={'status':'COMMITTED','id':req['id'],'coord':req['coord'],'label':req['label'],
        'cert_sha':req['cert_sha'],'source_sha':req['source_sha'],'lease_sha':dg(lease),'phase':phase,'epoch':epoch}
       fields['mac']=hmac.new(key,js(fields).encode(),hashlib.sha256).hexdigest()
       conn.execute('INSERT INTO receiver VALUES(?,?,?,?,?,?,?,?)',(req['id'],phase,js(req['coord']),req['label'],req['cert_sha'],req['source_sha'],dg(lease),js(fields)))
       conn.commit()
       reply=fields
     finally:conn.close()
    else:raise ValueError('PATH')
    with trace.open('a',encoding='utf8') as f:
     f.write(js({'op':self.path,'request':({k:v for k,v in req.items() if k!='admin_token'}),'response':reply})+'\n');f.flush();os.fsync(f.fileno())
    payload=js(reply).encode();self.send_response(409 if reply.get('status')=='DENIED_STALE_GENERATION' else 200)
   except Exception as exc:
    payload=js({'error':str(exc)}).encode();self.send_response(422)
   self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
 server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
 ready.write_text(js({'url':'http://127.0.0.1:'+str(server.server_address[1]),'pid':os.getpid(),'epoch':epoch,'control_token':admin,'source':'C6M_MULTI_COORDINATE_JOIN'})+'\n')
 signal.signal(signal.SIGINT,lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
 try:server.serve_forever(poll_interval=.04)
 except KeyboardInterrupt:pass
 finally:
  server.server_close();keyfile.write_text(js({'epoch':epoch,'expired_key_hex':key.hex(),'final_phase':sqlite3.connect(db).execute('SELECT phase FROM generation WHERE id=1').fetchone()[0],'not_remote_attestation':True})+'\n')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);run(p.parse_args())
