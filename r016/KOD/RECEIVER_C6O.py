"""P1 C6O: independent durable effect receiver (localhost). SQLite commit is the
linearization point. A simulated SIGKILL can occur before or AFTER the commit,
before any HTTP reply is written. Status lookup reads that same durable SQLite.

Trust boundary: signed local lease is validated with a shared, short-lived HMAC key.
The receiver checks generation, idempotency and integrity, not the whole P1 proof.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,os,signal,sqlite3,sys,time
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def sig(key,x):return hmac.new(key,js(x).encode(),hashlib.sha256).hexdigest()

def init(path):
 c=sqlite3.connect(path,timeout=10,isolation_level=None)
 c.executescript('''PRAGMA journal_mode=DELETE;
 CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS effects(op_id TEXT PRIMARY KEY,request_sha TEXT NOT NULL,identity TEXT NOT NULL,
  generation INTEGER NOT NULL,domain TEXT NOT NULL,label TEXT NOT NULL,coord TEXT NOT NULL,cert TEXT NOT NULL,
  receiver_seq INTEGER NOT NULL UNIQUE,receipt_sha TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS physical_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL,op_id TEXT,body TEXT NOT NULL);
 ''')
 if c.execute('SELECT value FROM metadata WHERE key=?',('generation',)).fetchone() is None:
  c.execute('INSERT INTO metadata VALUES(?,?)',('generation','1'))
 c.close()

def main():
 p=argparse.ArgumentParser()
 for a in ('db','key','admin-token','ready','trace'):p.add_argument('--'+a,required=True)
 args=p.parse_args();db=Path(args.db);db.parent.mkdir(parents=True,exist_ok=True)
 key=Path(args.key).read_bytes();admin=Path(args.admin_token).read_text().strip()
 assert len(key)==32 and len(admin)>=32
 init(db);trace=Path(args.trace)
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*unused):pass
  def reply(self,code,body):
   body_bytes=js(body).encode();self.send_response(code);self.send_header('Content-Type','application/json')
   self.send_header('Content-Length',str(len(body_bytes)));self.end_headers()
   try:self.wfile.write(body_bytes);self.wfile.flush()
   except (BrokenPipeError,ConnectionResetError):pass
  def do_POST(self):
   try:
    n=int(self.headers.get('Content-Length','0'))
    if not 0<n<=10000:raise ValueError('BAD_LENGTH')
    v=json.loads(self.rfile.read(n))
    if type(v)!=dict:raise ValueError('BAD_BODY')
    con=sqlite3.connect(db,timeout=20,isolation_level=None)
    try:
     if self.path=='/status':
      op=v['op_id'];ph=v['request_sha'];con.execute('BEGIN IMMEDIATE')
      row=con.execute('SELECT * FROM effects WHERE op_id=?',(op,)).fetchone()
      generation=int(con.execute('SELECT value FROM metadata WHERE key=?',('generation',)).fetchone()[0]);con.execute('COMMIT')
      if row is None:res={'status':'ABSENT','op_id':op,'request_sha':ph,'generation':generation}
      elif row[1]!=ph:res={'status':'CONFLICT','op_id':op,'request_sha':ph,'generation':generation}
      else:res={'status':'COMMITTED','op_id':op,'request_sha':ph,'generation':row[3],
                'domain':row[4],'label':row[5],'coord':json.loads(row[6]),'cert':row[7],
                'receiver_seq':row[8],'receipt_sha':row[9]}
      result={**res,'mac':sig(key,res)};self.reply(200,result)
     elif self.path=='/apply':
      payload=v['payload'];lease=v['lease'];fault=v.get('fault','NONE')
      if fault not in ('NONE','BEFORE','AFTER'):raise ValueError('BAD_FAULT')
      if type(payload)!=dict or set(payload)!={'op_id','domain','epoch','revision','generation','coord','label','cert','proof_sha','source_id'}:raise ValueError('BAD_PAYLOAD')
      assert type(payload['generation']) is int and payload['generation']>=1
      expected=sig(key,{'kind':'LEASE_C6O','payload':payload})
      if not hmac.compare_digest(lease,expected):raise ValueError('BAD_AUTHORIZATION')
      op=payload['op_id'];ph=sha(js(payload).encode())
      if fault=='BEFORE':
       # Real process kill occurs before transaction; no effect possible.
       os.kill(os.getpid(),signal.SIGKILL)
      con.execute('BEGIN IMMEDIATE')
      generation=int(con.execute('SELECT value FROM metadata WHERE key=?',('generation',)).fetchone()[0])
      row=con.execute('SELECT request_sha,receiver_seq,receipt_sha FROM effects WHERE op_id=?',(op,)).fetchone()
      if row:
       if row[0]!=ph:
        con.execute('COMMIT');res={'status':'CONFLICT','op_id':op,'request_sha':ph,'generation':generation}
       else:
        con.execute('COMMIT');res={'status':'COMMITTED','op_id':op,'request_sha':ph,'generation':payload['generation'],
         'domain':payload['domain'],'label':payload['label'],'coord':payload['coord'],'cert':payload['cert'],
         'receiver_seq':row[1],'receipt_sha':row[2],'idempotent_replay':True}
      elif generation!=payload['generation']:
       con.execute('COMMIT');res={'status':'FENCED','op_id':op,'request_sha':ph,'generation':generation}
      else:
       identity=sha(js({'op_id':op,'domain':payload['domain'],'cert':payload['cert'],'epoch':payload['epoch']}).encode())
       seq=con.execute('SELECT COALESCE(MAX(receiver_seq),0)+1 FROM effects').fetchone()[0]
       identity_body={'op_id':op,'request_sha':ph,'identity':identity,'generation':generation,
         'domain':payload['domain'],'label':payload['label'],'coord':payload['coord'],'cert':payload['cert'],'receiver_seq':seq}
       proof=sha(js(identity_body).encode())
       con.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',(op,ph,identity,generation,payload['domain'],
        payload['label'],js(payload['coord']),payload['cert'],seq,proof))
       con.execute('INSERT INTO physical_log(op,op_id,body) VALUES(?,?,?)',('COMMIT_EFFECT',op,js(identity_body)))
       con.execute('COMMIT')
       res={'status':'COMMITTED','op_id':op,'request_sha':ph,'generation':generation,
         'domain':payload['domain'],'label':payload['label'],'coord':payload['coord'],'cert':payload['cert'],
         'receiver_seq':seq,'receipt_sha':proof,'idempotent_replay':False}
       if fault=='AFTER':
        # Real kill after committed SQLite, before any HTTP response.
        os.kill(os.getpid(),signal.SIGKILL)
      self.reply(200,{**res,'mac':sig(key,res)})
     elif self.path=='/admin/bump':
      if not hmac.compare_digest(str(v.get('token','')),admin):raise ValueError('BAD_ADMIN')
      con.execute('BEGIN IMMEDIATE');old=int(con.execute('SELECT value FROM metadata WHERE key=?',('generation',)).fetchone()[0])
      con.execute('UPDATE metadata SET value=? WHERE key=?',(str(old+1),'generation'))
      con.execute('INSERT INTO physical_log(op,op_id,body) VALUES(?,?,?)',('GENERATION_BUMP',None,js({'old':old,'new':old+1})))
      con.execute('COMMIT');res={'status':'BUMPED','generation':old+1};self.reply(200,{**res,'mac':sig(key,res)})
     else:self.reply(404,{'status':'NO_ENDPOINT'})
     with trace.open('a',encoding='utf-8') as t:
      t.write(js({'endpoint':self.path,'request':v,'response':locals().get('res',{}),'pid':os.getpid()})+'\n');t.flush();os.fsync(t.fileno())
    except BaseException:
     if con.in_transaction:con.execute('ROLLBACK')
     raise
    finally:con.close()
   except (ValueError,KeyError,AssertionError,TypeError,sqlite3.Error) as ex:
    self.reply(422,{'status':'ERROR','reason':str(ex)[:150]})
 service=HTTPServer(('127.0.0.1',0),Handler)
 ready={'url':f'http://127.0.0.1:{service.server_address[1]}','pid':os.getpid(),'generation':int(sqlite3.connect(db).execute('SELECT value FROM metadata WHERE key=?',('generation',)).fetchone()[0])}
 Path(args.ready).write_text(js(ready)+'\n')
 signal.signal(signal.SIGINT,lambda s,f: (_ for _ in ()).throw(KeyboardInterrupt()))
 try:service.serve_forever()
 except KeyboardInterrupt:pass
 finally:service.server_close()
if __name__=='__main__':main()
