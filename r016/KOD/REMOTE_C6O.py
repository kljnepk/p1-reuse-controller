"""P1 C6O durable outbox reconciliation. Extends C6L's real l_outbox and the
C6D P1 issue/certificate ledger. UNKNOWN remote I/O never causes blind retry.
Status lookup against the receiver's persisted SQLite ledger is authoritative
only within the bounded, pinned, trusted localhost threat model.
"""
from __future__ import annotations
import hashlib,hmac,http.client as httpclient,json,sqlite3,sys,os,signal,subprocess,time
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event,txn

def sha(b):return hashlib.sha256(b).hexdigest()
def sign(key,body):return hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
def ck(v,why):require(v,'O_'+why)

def http(url,route,data):
 u=urlsplit(url);ck(u.scheme=='http' and u.hostname=='127.0.0.1','LOOPBACK_ONLY')
 conn=httpclient.HTTPConnection('127.0.0.1',u.port,timeout=8)
 try:
  conn.request('POST',route,js(data).encode(),{'Content-Type':'application/json'})
  response=conn.getresponse();raw=response.read()
  ck(response.status==200,'REMOTE_STATUS_'+str(response.status)+'_'+raw.decode(errors='replace')[:100])
  return json.loads(raw)
 finally:conn.close()

def durable_schema(c):
 c.executescript('''
 CREATE TABLE o_ops(id TEXT PRIMARY KEY,domain TEXT NOT NULL,request_sha TEXT NOT NULL,
  status TEXT NOT NULL,remote_generation INTEGER NOT NULL,epoch TEXT NOT NULL,cert TEXT NOT NULL,
  acknowledged_response TEXT,unknown_count INTEGER NOT NULL DEFAULT 0,
  verified_absent INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE o_recovery(id INTEGER PRIMARY KEY AUTOINCREMENT,op_id TEXT NOT NULL,
  action TEXT NOT NULL,body TEXT NOT NULL);
 ''')

def record(c,id,action,body):
 c.execute('INSERT INTO o_recovery(op_id,action,body) VALUES(?,?,?)',(id,action,js(body)))
 domain=c.execute('SELECT domain FROM o_ops WHERE id=?',(id,)).fetchone()[0]
 event(c,domain,'O_'+action,{'id':id,**body})

def payload_for(k,id,generation):
 row=k.c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
 ck(row is not None and row['status']=='PENDING','ISSUE_MISSING_OR_NOT_PENDING')
 cert=k.c.execute('SELECT * FROM certificates WHERE id=?',(row['certificate'],)).fetchone()
 ck(cert and cert['status']=='ACTIVE' and cert['domain']==row['domain'] and cert['epoch']==row['epoch']
    and cert['revision']==row['revision'],'ISSUE_CERT_NOT_ACTIVE')
 return {'op_id':id,'domain':row['domain'],'epoch':row['epoch'],'revision':row['revision'],
  'generation':generation,'coord':json.loads(row['coord']),'label':row['label'],
  'cert':row['certificate'],'proof_sha':dg(json.loads(cert['proof'])),'source_id':cert['source']}

def enqueue(k,id,generation):
 c=k.c;body=payload_for(k,id,generation);ph=sha(js(body).encode())
 def f():
  ck(c.execute('SELECT 1 FROM l_outbox WHERE id=?',(id,)).fetchone() is None,'OUTBOX_DUPLICATE')
  c.execute('INSERT INTO l_outbox VALUES(?,?,?,?,?,?,?)',(
   id,id,'INTENT',js(body),None,body['revision'],body['source_id']))
  c.execute('INSERT INTO o_ops(id,domain,request_sha,status,remote_generation,epoch,cert) VALUES(?,?,?,?,?,?,?)',(
   id,body['domain'],ph,'INTENT',generation,body['epoch'],body['cert']))
  record(c,id,'PREPARED',{'generation':generation,'request_sha':ph,'certificate':body['cert']})
 txn(c,f)
 return body

def raw_key(path):
 b=Path(path).read_bytes();ck(len(b)==32,'AUTH_KEY_SIZE');return b

def validate(response,key,op,ph):
 ck(isinstance(response,dict),'REPLY_NOT_DICT')
 mac=response.get('mac');unsigned={k:v for k,v in response.items() if k!='mac'}
 ck(isinstance(mac,str) and hmac.compare_digest(mac,sign(key,unsigned)),'REMOTE_REPLY_BAD_SIGNATURE')
 ck(unsigned.get('op_id')==op and unsigned.get('request_sha')==ph,'REMOTE_REPLY_WRONG_ID')
 ck(unsigned.get('status') in ('COMMITTED','ABSENT','CONFLICT','FENCED'),'REMOTE_REPLY_UNKNOWN_STATUS')
 return {**unsigned,'mac':mac}

def ack(k,id,remote,key):
 c=k.c;op=c.execute('SELECT * FROM o_ops WHERE id=?',(id,)).fetchone()
 ck(op and op['request_sha']==remote['request_sha'] and remote['status']=='COMMITTED','ACK_WRONG_COMMIT')
 payload=json.loads(c.execute('SELECT payload FROM l_outbox WHERE id=?',(id,)).fetchone()[0])
 ck(remote['generation']==payload['generation'] and remote['label']==payload['label'] and
  remote['domain']==payload['domain'] and remote['coord']==payload['coord'] and remote['cert']==payload['cert'],
  'ACK_COMMIT_NOT_FOR_ISSUE')
 receipt_body={'op_id':id,'request_sha':op['request_sha'],
   'identity':sha(js({'op_id':id,'domain':payload['domain'],'cert':payload['cert'],'epoch':payload['epoch']}).encode()),
   'generation':payload['generation'],'domain':payload['domain'],'label':payload['label'],
   'coord':payload['coord'],'cert':payload['cert'],'receiver_seq':remote['receiver_seq']}
 ck(sha(js(receipt_body).encode())==remote['receipt_sha'],'ACK_PHYSICAL_RECEIPT_HASH')
 def f():
  curr=c.execute('SELECT state FROM l_outbox WHERE id=?',(id,)).fetchone()[0]
  if curr=='ACKED':
   ck(c.execute('SELECT count(*) FROM receiver WHERE id=?',(id,)).fetchone()[0]==1,'ACK_MIRROR_MISSING')
   return 'RECONCILED'
  ck(curr=='REMOTE','ACK_NOT_UNCERTAIN')
  row=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
  ck(row['status']=='PENDING' and row['domain']==payload['domain'] and row['epoch']==payload['epoch'],
   'ACK_ISSUE_CHANGED')
  c.execute('INSERT INTO receiver(id,domain,label,receipt_sha) VALUES(?,?,?,?)',
   (id,payload['domain'],payload['label'],remote['receipt_sha']))
  c.execute('UPDATE issues SET status=? WHERE id=?',('ACKED',id))
  c.execute('UPDATE l_outbox SET state=?,response=? WHERE id=?',('ACKED',js(remote),id))
  c.execute('UPDATE o_ops SET status=?,acknowledged_response=? WHERE id=?',('ACKED',js(remote),id))
  record(c,id,'ACK_REMOTE_COMMIT',{'receipt_sha':remote['receipt_sha'],'receiver_seq':remote['receiver_seq']})
  return 'ACKED'
 return txn(c,f)

def persist_sent(k,id):
 c=k.c
 def f():
  row=c.execute('SELECT state,payload FROM l_outbox WHERE id=?',(id,)).fetchone()
  ck(row and row['state']=='INTENT','SEND_NOT_INTENT')
  c.execute('UPDATE l_outbox SET state=? WHERE id=?',('REMOTE',id))
  c.execute('UPDATE o_ops SET status=?,verified_absent=0 WHERE id=?',('REMOTE',id))
  record(c,id,'REMOTE_MAY_HAVE_RUN',{'request_sha':sha(row['payload'].encode())})
 txn(c,f)

def attempt(k,url,keypath,id,fault='NONE',kill_controller_after_reply=False):
 c=k.c;row=c.execute('SELECT state,payload FROM l_outbox WHERE id=?',(id,)).fetchone()
 ck(row and row['state']=='INTENT','ATTEMPT_REQUIRES_INTENT')
 payload=json.loads(row['payload']);key=raw_key(keypath)
 persist_sent(k,id)
 try:
  result=http(url,'/apply',{'payload':payload,'lease':sign(key,{'kind':'LEASE_C6O','payload':payload}),'fault':fault})
 except (OSError,TimeoutError,httpclient.HTTPException) as ex:
  def f():
   c.execute('UPDATE o_ops SET unknown_count=unknown_count+1 WHERE id=?',(id,))
   record(c,id,'TRANSPORT_UNKNOWN',{'fault':fault,'type':type(ex).__name__,'no_automatic_repeat':True})
  txn(c,f)
  return 'UNKNOWN'
 if kill_controller_after_reply:
  # Only the crash supervisor can request this test-only boundary; success has
  # returned from the service, but no local ACK has been written.
  os.kill(os.getpid(),signal.SIGKILL)
 ph=sha(js(payload).encode());response=validate(result,key,id,ph)
 if response['status']=='COMMITTED':return ack(k,id,response,key)
 if response['status']=='FENCED':
  def f():
   c.execute('UPDATE l_outbox SET state=? WHERE id=?',('CANCELLED',id))
   c.execute('UPDATE issues SET status=? WHERE id=?',('CANCELLED',id))
   c.execute('UPDATE o_ops SET status=? WHERE id=?',('FENCED',id))
   record(c,id,'RECEIVER_GENERATION_FENCED',{'generation':response['generation'],'signed_reply':result})
  txn(c,f)
  return 'FENCED'
 ck(False,'APPLY_UNEXPECTED_'+response['status'])

def reconcile(k,url,keypath,id):
 c=k.c;row=c.execute('SELECT state,payload FROM l_outbox WHERE id=?',(id,)).fetchone()
 ck(row is not None,'RECONCILE_NO_OUTBOX')
 if row['state']=='ACKED':return 'ALREADY_ACKED'
 ck(row['state']=='REMOTE','RECONCILE_REQUIRES_REMOTE')
 payload=json.loads(row['payload']);ph=sha(js(payload).encode());key=raw_key(keypath)
 try:reply=http(url,'/status',{'op_id':id,'request_sha':ph})
 except (OSError,TimeoutError,httpclient.HTTPException) as ex:
  def f():
   c.execute('UPDATE o_ops SET unknown_count=unknown_count+1 WHERE id=?',(id,))
   record(c,id,'STATUS_UNAVAILABLE',{'type':type(ex).__name__,'must_fail_closed':True})
  txn(c,f)
  return 'UNKNOWN'
 unsigned=validate(reply,key,id,ph)
 if unsigned['status']=='COMMITTED':return ack(k,id,unsigned,key)
 if unsigned['status']=='ABSENT':
  def f():
   c.execute('UPDATE o_ops SET verified_absent=1 WHERE id=?',(id,))
   record(c,id,'RECEIVER_VERIFIED_ABSENT',{'generation':unsigned['generation'],'request_sha':ph,'signed_reply':reply})
  txn(c,f)
  return 'VERIFIED_ABSENT'
 ck(False,'STATUS_CONFLICT_OR_INVALID_'+unsigned['status'])

def replay_if_absent(k,url,keypath,id):
 c=k.c;r=c.execute('SELECT verified_absent,status,remote_generation FROM o_ops WHERE id=?',(id,)).fetchone()
 ck(r and r['verified_absent']==1 and r['status']=='REMOTE','NO_VERIFIED_ABSENCE')
 # A signed ABSENT result only authorizes retrying the same idempotency key,
 # never creating a new operation ID. Receiver's durable uniqueness still fences.
 def f():
  c.execute('UPDATE l_outbox SET state=? WHERE id=?',('INTENT',id))
  c.execute('UPDATE o_ops SET status=?,verified_absent=0 WHERE id=?',('INTENT',id))
  record(c,id,'SAME_KEY_RETRY_AUTHORIZED',{'same_op_id':id})
 txn(c,f)
 return attempt(k,url,keypath,id)

def recover_uncertain(k,url,keypath,allow_signed_absent_retry=False):
 """Controller recovery loop: scan persisted REMOTE outbox automatically.
 No scenario-specific ids or expected labels. The provider must explicitly
 guarantee durable status+same-key idempotency before enabling ABSENT replay.
 """
 ck(type(allow_signed_absent_retry) is bool,'RECOVERY_POLICY_BOOLEAN')
 ids=[r['id'] for r in k.c.execute("SELECT id FROM l_outbox WHERE state='REMOTE' ORDER BY rowid")]
 results={}
 for id in ids:
  status=reconcile(k,url,keypath,id)
  if status=='VERIFIED_ABSENT' and allow_signed_absent_retry:
   payload=json.loads(k.c.execute('SELECT payload FROM l_outbox WHERE id=?',(id,)).fetchone()[0])
   # Never resurrect a pre-change lease even if the previous generation has no effect.
   body=k.c.execute('SELECT body FROM o_recovery WHERE op_id=? AND action=? ORDER BY id DESC LIMIT 1',
      (id,'RECEIVER_VERIFIED_ABSENT')).fetchone()
   ck(body and json.loads(body['body'])['generation']==payload['generation'],'SIGNED_ABSENCE_FENCES_LEASE')
   status=replay_if_absent(k,url,keypath,id)
  results[id]=status
 return results
