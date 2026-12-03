"""C6D shared causal P1 decision kernel. NO graph/SQL/policy imports.
Per-domain adapters supply physical paid observations and independent scope proofs.
The same immutable-state event/SQLite/revision/issuance functions apply to both.
This is a bounded laboratory reference kernel, not a remote attestation system.
"""
import hashlib,json,sqlite3
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def require(x,reason):
 if not x:raise AssertionError('KERNEL_C6D_'+reason)
def conn(path):
 c=sqlite3.connect(str(path),timeout=20,isolation_level=None)
 c.row_factory=sqlite3.Row;c.execute('PRAGMA busy_timeout=20000');return c

def init(c):
 c.executescript('''
 PRAGMA journal_mode=DELETE;
 CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,domain TEXT NOT NULL,op TEXT NOT NULL,payload TEXT NOT NULL,prev TEXT NOT NULL,digest TEXT NOT NULL);
 CREATE TABLE epochs(domain TEXT PRIMARY KEY,epoch TEXT NOT NULL,source_sha TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE paid(id TEXT PRIMARY KEY,domain TEXT NOT NULL,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,mode TEXT NOT NULL,receipt_sha TEXT NOT NULL,receipt TEXT NOT NULL);
 CREATE TABLE diagnostic(domain TEXT PRIMARY KEY,wrong_label TEXT NOT NULL,actual TEXT NOT NULL,wrong_event INTEGER,physical_e2_event INTEGER,production INTEGER NOT NULL);
 CREATE TABLE family(domain TEXT NOT NULL,revision INTEGER NOT NULL,parent INTEGER,models TEXT NOT NULL,evidence TEXT NOT NULL,status TEXT NOT NULL,PRIMARY KEY(domain,revision));
 CREATE TABLE certificates(id TEXT PRIMARY KEY,domain TEXT NOT NULL,revision INTEGER NOT NULL,epoch TEXT NOT NULL,label TEXT NOT NULL,box TEXT NOT NULL,proof TEXT NOT NULL,source TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE issues(id TEXT PRIMARY KEY,domain TEXT NOT NULL,revision INTEGER NOT NULL,epoch TEXT NOT NULL,coord TEXT NOT NULL,label TEXT NOT NULL,certificate TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE receiver(id TEXT PRIMARY KEY,domain TEXT NOT NULL,label TEXT NOT NULL,receipt_sha TEXT NOT NULL);
 CREATE TABLE checkpoints(id TEXT PRIMARY KEY,domain TEXT NOT NULL,source TEXT NOT NULL,stage INTEGER NOT NULL,epoch TEXT NOT NULL,details TEXT NOT NULL);
 ''')

def event(c,domain,op,payload):
 row=c.execute('SELECT digest FROM events ORDER BY seq DESC LIMIT 1').fetchone();prev=row[0] if row else '0'*64
 body={'domain':domain,'op':op,'payload':payload,'prev':prev};v=dg(body)
 c.execute('INSERT INTO events(domain,op,payload,prev,digest) VALUES(?,?,?,?,?)',(domain,op,js(payload),prev,v))
 return c.execute('SELECT last_insert_rowid()').fetchone()[0]

def txn(c,fn):
 c.execute('BEGIN IMMEDIATE')
 try:
  v=fn();c.commit();return v
 except BaseException:c.rollback();raise

class Kernel:
 def __init__(self,db):self.db=Path(db);self.c=conn(db);init(self.c)
 def close(self):self.c.close()
 def epoch(self,d,epoch,source_sha):
  require(not self.c.execute('SELECT 1 FROM epochs WHERE domain=?',(d,)).fetchone(),'DUPLICATE_DOMAIN')
  self.c.execute('INSERT INTO epochs VALUES(?,?,?,?)',(d,epoch,source_sha,'ACTIVE'))
  event(self.c,d,'EPOCH_BOUND',{'epoch':epoch,'source_sha':source_sha})
 def paid(self,adapter,id,point,mode='FULL',source=None):
  d=adapter.domain
  er=self.c.execute('SELECT epoch,status FROM epochs WHERE domain=?',(d,)).fetchone()
  require(er and er['status']=='ACTIVE','PAID_EPOCH_OFF')
  epoch=er['epoch']
  label,receipt=adapter.physical(id,point,mode,source)
  require(label in ('ALLOW','DENY') and receipt['epoch']==epoch and receipt['label']==label and receipt['coord']==point,'PHYSICAL_EVIDENCE')
  h=dg(receipt)
  self.c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?,?,?)',(id,d,epoch,js(point),label,mode,h,js(receipt)))
  event(self.c,d,'PAID',{'id':id,'coord':point,'label':label,'mode':mode,'receipt_sha':h})
  return label
 def diagnostic(self,domain,e1_label,e2_label):
  require(e1_label!=e2_label,'NO_CAUSAL_DELTA')
  r=self.c.execute('SELECT seq FROM events WHERE domain=? AND op=? ORDER BY seq LIMIT 1',(domain,'DIAGNOSTIC_WRONG_CONSUMED')).fetchone()
  require(r is not None,'WRONG_NOT_CONSUMED')
  e2=next((e for e in self.c.execute('SELECT seq,payload FROM events WHERE domain=? AND op=?',(domain,'PAID')) if json.loads(e['payload']).get('id')==domain+':E2'),None)
  require(e2 and r['seq']<e2['seq'],'DIAGNOSTIC_ORDER')
  self.c.execute('INSERT INTO diagnostic VALUES(?,?,?,?,?,?)',(domain,e1_label,e2_label,r['seq'],e2['seq'],0))
  event(self.c,domain,'DIAGNOSTIC_DELTA',{'wrong':e1_label,'actual':e2_label})
 def consume_wrong(self,domain,label):
  return event(self.c,domain,'DIAGNOSTIC_WRONG_CONSUMED',{'label':label,'production':False})
 def checkpoint(self,d,id,source,stage,epoch,details):
  require(stage in (1,2,3),'BAD_CP')
  self.c.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?,?)',(id,d,source,stage,epoch,js(details)))
  event(self.c,d,'CP_SOURCE',{'id':id,'stage':stage,'source':source,'details_sha':dg(details)})
 def publish(self,adapter,revision,models,evidence,parent=None):
  d=adapter.domain;require(models and type(models) is list,'EMPTY_OR_INVALID_H')
  require(len({dg(h) for h in models})==len(models),'DUPLICATE_H')
  refs=[]
  for i in evidence:
   r=self.c.execute('SELECT domain,label,coord FROM paid WHERE id=?',(i,)).fetchone()
   require(r and r['domain']==d,'H_EVIDENCE_NOT_PAID');refs.append((json.loads(r['coord']),r['label']))
  require(all(adapter.predict(h,q)==y for h in models for q,y in refs),'H_INCONSISTENT')
  def fn():
   er=self.c.execute('SELECT status FROM epochs WHERE domain=?',(d,)).fetchone()
   require(er and er['status']=='ACTIVE','PUBLISH_EPOCH_OFF')
   old=self.c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision DESC LIMIT 1',(d,)).fetchone()
   if parent is None:require(old is None and revision==1,'BAD_ROOT')
   else:require(old and old['revision']==parent and old['status']=='ACTIVE' and revision==parent+1,'STALE_FAMILY_CAS')
   if parent is not None:
    self.c.execute("UPDATE family SET status='OFF' WHERE domain=? AND revision=?",(d,parent))
    self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain=? AND revision=? AND status='ACTIVE'",(d,parent))
    self.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain=? AND revision=? AND status='PENDING'",(d,parent))
   self.c.execute('INSERT INTO family VALUES(?,?,?,?,?,?)',(d,revision,parent,js(models),js(evidence),'ACTIVE'))
   event(self.c,d,'FAMILY_PUBLISHED',{'rev':revision,'parent':parent,'models_sha':dg(models),'count':len(models),'evidence':evidence})
  txn(self.c,fn)
 def certify(self,adapter,revision,box,label,source_id):
  d=adapter.domain
  er=self.c.execute('SELECT status FROM epochs WHERE domain=?',(d,)).fetchone()
  require(er and er['status']=='ACTIVE','CERT_EPOCH_OFF')
  row=self.c.execute('SELECT models,status FROM family WHERE domain=? AND revision=?',(d,revision)).fetchone()
  require(row and row['status']=='ACTIVE','CERT_STALE_FAMILY');models=json.loads(row['models'])
  require(all(adapter.consensus(models,p)==label for p in adapter.box_points(box)),'CERT_H_DISAGREEMENT')
  src=self.c.execute('SELECT coord,label,receipt_sha,epoch FROM paid WHERE domain=? AND id=?',(d,source_id)).fetchone()
  require(src and src['label']==label and adapter.contains(json.loads(src['coord']),box),'CERT_NO_PHYSICAL_ANCHOR')
  ep=self.c.execute('SELECT epoch FROM epochs WHERE domain=?',(d,)).fetchone()[0]
  proof=adapter.make_proof(box,label,ep,revision,dg(models),src['receipt_sha'])
  require(adapter.verify_proof(proof,box,label,ep,revision,dg(models),src['receipt_sha']),'CERT_PROOF_INVALID')
  cid='C6D:'+d+':'+str(revision)+':'+label
  self.c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?,?,?,?)',(cid,d,revision,ep,label,js(box),js(proof),source_id,'ACTIVE'))
  event(self.c,d,'CERTIFIED',{'id':cid,'revision':revision,'label':label,'proof_sha':dg(proof)})
  return cid
 def issue(self,adapter,id,coord,revision,cert):
  d=adapter.domain;ep=self.c.execute('SELECT epoch FROM epochs WHERE domain=?',(d,)).fetchone()[0]
  f=self.c.execute('SELECT models,status FROM family WHERE domain=? AND revision=?',(d,revision)).fetchone()
  require(f and f['status']=='ACTIVE','ISSUE_FAMILY_OFF')
  h=json.loads(f['models']);row=self.c.execute('SELECT * FROM certificates WHERE id=? AND domain=?',(cert,d)).fetchone()
  require(row and row['status']=='ACTIVE' and row['epoch']==ep and row['revision']==revision,'ISSUE_CERT_STALE')
  proof=json.loads(row['proof']);box=json.loads(row['box']);require(adapter.contains(coord,box),'ISSUE_OUTSIDE_PROOF')
  require(adapter.verify_proof(proof,box,row['label'],ep,revision,dg(h),self.c.execute('SELECT receipt_sha FROM paid WHERE id=?',(row['source'],)).fetchone()[0]),'ISSUE_BAD_PROOF')
  require(adapter.consensus(h,coord)==row['label'],'ISSUE_H_NOT_UNANIMOUS')
  require(not self.c.execute('SELECT 1 FROM paid WHERE domain=? AND coord=?',(d,js(coord))).fetchone(),'ISSUE_NOT_SEMANTIC_NEW')
  def fn():
   require(self.c.execute('SELECT status FROM family WHERE domain=? AND revision=?',(d,revision)).fetchone()[0]=='ACTIVE','ISSUE_CAS_CHANGED')
   require(self.c.execute('SELECT status FROM certificates WHERE id=?',(cert,)).fetchone()[0]=='ACTIVE','ISSUE_CERT_CHANGED')
   require(self.c.execute('SELECT status FROM epochs WHERE domain=?',(d,)).fetchone()[0]=='ACTIVE','ISSUE_EPOCH_CHANGED')
   self.c.execute('INSERT INTO issues VALUES(?,?,?,?,?,?,?,?)',(id,d,revision,ep,js(coord),row['label'],cert,'PENDING'))
   event(self.c,d,'ISSUE_PENDING',{'id':id,'coord':coord,'rev':revision,'cert':cert,'label':row['label']})
  txn(self.c,fn)
 def deliver(self,id):
  def fn():
   r=self.c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();require(r is not None,'DELIVER_MISSING')
   if r['status']=='ACKED':return 'RECONCILED'
   require(r['status']=='PENDING','DELIVER_CANCELLED')
   require(self.c.execute('SELECT status FROM family WHERE domain=? AND revision=?',(r['domain'],r['revision'])).fetchone()[0]=='ACTIVE','DELIVER_FAMILY_STALE')
   require(self.c.execute('SELECT status FROM certificates WHERE id=?',(r['certificate'],)).fetchone()[0]=='ACTIVE','DELIVER_CERT_STALE')
   require(self.c.execute('SELECT status FROM epochs WHERE domain=?',(r['domain'],)).fetchone()[0]=='ACTIVE','DELIVER_EPOCH_OFF')
   receipt=dg({'id':id,'domain':r['domain'],'revision':r['revision'],'epoch':r['epoch'],'label':r['label'],'coord':json.loads(r['coord']),'cert':r['certificate']})
   self.c.execute('INSERT INTO receiver VALUES(?,?,?,?)',(id,r['domain'],r['label'],receipt))
   self.c.execute("UPDATE issues SET status='ACKED' WHERE id=?",(id,))
   event(self.c,r['domain'],'DURABLE_ACK',{'id':id,'receipt_sha':receipt})
   return 'CREATED'
  return txn(self.c,fn)
 def post(self,adapter,id):
  row=self.c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();require(row and row['status']=='ACKED','POST_NOT_DELIVERED')
  label=self.paid(adapter,id+':POST',json.loads(row['coord']),'POST')
  require(label==row['label'],'POST_ORIGIN_MISMATCH')
  event(self.c,adapter.domain,'POST_CONFIRMED',{'id':id,'physical_id':id+':POST','match':True})
 def shutdown(self):
  for r in self.c.execute('SELECT domain FROM epochs').fetchall():
   self.c.execute("UPDATE epochs SET status='OFF' WHERE domain=?",(r['domain'],))
   event(self.c,r['domain'],'FINAL_OFF',{'domain':r['domain']})
  for d in [r['domain'] for r in self.c.execute('SELECT domain FROM epochs')]:
   self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain=? AND status='ACTIVE'",(d,))
