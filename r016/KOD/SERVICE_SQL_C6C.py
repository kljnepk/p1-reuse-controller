"""C6C physical SQL origin for an independent inventory/fulfilment workflow.
Localhost only, single-threaded service. SQL computes the authoritative outcome.
Not a claim of remote attestation. No imports from C6C learner.
"""
import argparse, hashlib, hmac, json, os, sqlite3, signal
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

AX=('stock','reserved','locked','requested')
def wire(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(wire(x).encode()).hexdigest()
def valid(x):
 if type(x)!=dict or set(x)!=set(AX) or any(type(x[k]) is not int for k in AX):raise ValueError('INPUT_SCHEMA')
 if not (10<=x['stock']<=16 and 1<=x['reserved']<=4 and 0<=x['locked']<=8 and 4<=x['requested']<=9):raise ValueError('G1_RANGE')
 if x['reserved']+x['locked']>x['stock']:raise ValueError('STOCK_CONSISTENCY')
 return x

def main():
 a=argparse.ArgumentParser();a.add_argument('--db',required=True);a.add_argument('--ready',required=True);a.add_argument('--trace',required=True);a.add_argument('--key-out',required=True)
 args=a.parse_args();db=Path(args.db);db.parent.mkdir(parents=True,exist_ok=True)
 c=sqlite3.connect(db);c.executescript('''PRAGMA journal_mode=WAL;
 CREATE TABLE origin_calls(id INTEGER PRIMARY KEY AUTOINCREMENT,request_id TEXT UNIQUE NOT NULL,stock INTEGER,reserved INTEGER,locked INTEGER,requested INTEGER,decision TEXT,prepared_sha TEXT);
 CREATE TABLE operational_inventory(request_id TEXT PRIMARY KEY,stock INTEGER,reserved INTEGER,locked INTEGER);
 ''');c.commit();c.close()
 key=os.urandom(32);epoch=hashlib.sha256(key).hexdigest();trace=Path(args.trace)
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def do_POST(self):
   try:
    if self.path not in ('/normalize','/prepare','/origin'):raise ValueError('PATH')
    count=int(self.headers.get('Content-Length','0'))
    if not 0<count<10000:raise ValueError('SIZE')
    request=json.loads(self.rfile.read(count));request_id=request['id'];q=valid(request['q'])
    if self.path=='/normalize':result={'q':q,'normal_sha':digest(q)}
    elif self.path=='/prepare':
     if request['normal_sha']!=digest(q):raise ValueError('BAD_NORMAL')
     prepared={'stock':q['stock'],'reserved':q['reserved'],'locked':q['locked']}
     result={'prepared':prepared,'prepared_sha':digest(prepared)}
    else:
     prepared=request['prepared'];expected={'stock':q['stock'],'reserved':q['reserved'],'locked':q['locked']}
     if prepared!=expected or request['prepared_sha']!=digest(expected):raise ValueError('PREPARED_NOT_CURRENT')
     con=sqlite3.connect(db);con.execute('BEGIN IMMEDIATE')
     try:
      con.execute('INSERT INTO operational_inventory VALUES(?,?,?,?)',(request_id,q['stock'],q['reserved'],q['locked']))
      # Authoritative physical SQL against a persistent, transactionally written inventory.
      val=con.execute('''SELECT CASE WHEN (i.stock - i.reserved - i.locked) >= ? THEN 'ALLOW' ELSE 'DENY' END FROM operational_inventory AS i WHERE request_id=?''',(q['requested'],request_id)).fetchone()[0]
      con.execute('INSERT INTO origin_calls(request_id,stock,reserved,locked,requested,decision,prepared_sha) VALUES(?,?,?,?,?,?,?)',(
       request_id,*[q[k] for k in AX],val,request['prepared_sha']))
      sqlid=con.execute('SELECT id FROM origin_calls WHERE request_id=?',(request_id,)).fetchone()[0]
      con.commit()
     finally:con.close()
     plain={'label':val,'request_id':request_id,'sql_row_id':sqlid,'prepared_sha':request['prepared_sha'],'epoch':epoch}
     mac=hmac.new(key,wire(plain).encode(),hashlib.sha256).hexdigest()
     result={**plain,'mac':mac}
    with trace.open('a',encoding='utf8') as f:
     f.write(wire({'endpoint':self.path,'request':request,'response':result,'epoch':epoch})+'\n');f.flush();os.fsync(f.fileno())
    body=wire(result).encode();self.send_response(200)
   except Exception as ex:
    body=wire({'error':str(ex)}).encode();self.send_response(422)
   self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 httpd=HTTPServer(('127.0.0.1',0),Handler)
 Path(args.ready).write_text(wire({'url':'http://127.0.0.1:'+str(httpd.server_address[1]),'epoch':epoch,'pid':os.getpid()})+'\n')
 signal.signal(signal.SIGINT, lambda signum,frame: (_ for _ in ()).throw(KeyboardInterrupt()))
 try:httpd.serve_forever()
 except KeyboardInterrupt:pass
 finally:
  Path(args.key_out).write_text(wire({'expired_key_hex':key.hex(),'epoch':epoch,'not_live_capability':True})+'\n')
  httpd.server_close()
if __name__=='__main__':main()
