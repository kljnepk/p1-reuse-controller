"""Unsent intent cancellation and immutable dispatch binding, one controller owner.
No policy imports. Only a physically observed contradiction permits quarantine.
"""
import json
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import DurableGuard,get

def schema(c):
 c.executescript('''
 CREATE TABLE IF NOT EXISTS u_cancelled(id TEXT PRIMARY KEY,request_id TEXT NOT NULL,revision INTEGER NOT NULL,payload_sha TEXT NOT NULL,physical_id TEXT NOT NULL,event_seq INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS u_dispatch(id TEXT PRIMARY KEY,payload_sha TEXT NOT NULL,revision INTEGER NOT NULL,event_seq INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS u_checks(id TEXT PRIMARY KEY,job TEXT NOT NULL,coord TEXT NOT NULL,expected TEXT NOT NULL,actual TEXT NOT NULL,before_h TEXT NOT NULL,after_h TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS u_terminal(job TEXT PRIMARY KEY,body TEXT NOT NULL,event_seq INTEGER NOT NULL);
 ''')

class LifecycleGuard(DurableGuard):
 def quarantine(self,reason):
  c=self.k.c
  def apply():
   monitor=c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
   require(monitor and monitor['state']=='MISMATCH','U_QUARANTINE_REQUIRES_PHYSICAL_MISMATCH')
   paid=c.execute('SELECT * FROM paid WHERE id=?',(monitor['physical_id'],)).fetchone()
   require(paid and paid['receipt_sha']==monitor['receipt_sha'] and paid['label']==monitor['actual']!=monitor['expected'],'U_QUARANTINE_EVIDENCE')
   require(not c.execute("SELECT 1 FROM l_outbox WHERE state IN ('SENDING','REMOTE')").fetchone(),'U_RECONCILE_UNCERTAIN_BEFORE_QUARANTINE')
   pending=list(c.execute("SELECT * FROM issues WHERE domain='JOINT' AND status='PENDING'"))
   intents=list(c.execute("SELECT * FROM l_outbox WHERE state='INTENT'"))
   require({r['id'] for r in pending}=={r['id'] for r in intents},'U_PENDING_INTENT_BIJECTION')
   require(not any(c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(r['id'],)).fetchone() for r in intents),'U_CANCEL_ONLY_NEVER_DISPATCHED')
   revoked=[r['id'] for r in c.execute("SELECT id FROM certificates WHERE domain='JOINT' AND status='ACTIVE'")]
   c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
   seq=event(c,'JOINT','U_BRANCH_REVOKED',{'ticket':self.current,'physical_id':paid['id'],'reason':reason,'revoked':revoked,'cancelled':[r['id'] for r in intents]})
   for row in intents:
    c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',(row['id'],row['request_id'],row['revision'],dg(json.loads(row['payload'])),paid['id'],seq))
    c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(row['id'],))
    c.execute("UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(row['id'],))
    c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['request_id'],))
   c.execute("UPDATE blind_monitor SET state='QUARANTINED' WHERE ticket=?",(self.current,))
   event(c,'JOINT','C6L_LOCAL_QUARANTINE',{'ticket':self.current,'physical_id':paid['id'],'certs':len(revoked),'pending':len(intents),'reason':reason})
   return len(revoked),len(intents)
  return apply() if c.in_transaction else txn(c,apply)

def dispatch_binding(c,ident,adapter):
 """Validate an unsent durable payload against current authority, not caller data."""
 row=c.execute('SELECT * FROM l_outbox WHERE id=?',(ident,)).fetchone()
 require(row and row['state']=='INTENT','U_DISPATCH_NOT_UNSENT')
 issue=c.execute('SELECT * FROM issues WHERE id=?',(ident,)).fetchone()
 require(issue and issue['status']=='PENDING','U_DISPATCH_ISSUE_NOT_PENDING')
 require(not c.execute('SELECT 1 FROM u_cancelled WHERE id=?',(ident,)).fetchone(),'U_DISPATCH_CANCELLED_HISTORY')
 require(not c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(ident,)).fetchone(),'U_DISPATCH_ALREADY_STARTED')
 cert=c.execute('SELECT * FROM certificates WHERE id=?',(issue['certificate'],)).fetchone()
 family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(issue['revision'],)).fetchone()
 epoch=c.execute("SELECT * FROM epochs WHERE domain='JOINT'").fetchone()
 require(cert and cert['status']=='ACTIVE' and family and family['status']=='ACTIVE' and epoch and epoch['status']=='ACTIVE','U_DISPATCH_AUTHORITY_OFF')
 require(get(c,'mode')=='READY' and get(c,'revision')==row['revision']==issue['revision']==cert['revision'],'U_DISPATCH_REVISION')
 require(issue['epoch']==cert['epoch']==epoch['epoch']==adapter.epoch,'U_DISPATCH_EPOCH')
 models=json.loads(family['models']);require(models,'U_DISPATCH_EMPTY_H')
 source=c.execute('SELECT * FROM paid WHERE id=?',(cert['source'],)).fetchone()
 payload=json.loads(row['payload']);q=json.loads(issue['coord']);proof=json.loads(cert['proof'])
 require(source and row['source_id']==source['id'] and source['coord']!=issue['coord'],'U_DISPATCH_SOURCE')
 require(set(payload)=={'id','coord','label','cert_sha','source_sha','lease'} and payload['id']==ident and payload['coord']==q and payload['label']==issue['label']==cert['label']==source['label'] and payload['cert_sha']==dg(proof) and payload['source_sha']==source['receipt_sha'],'U_DISPATCH_PAYLOAD')
 require(payload['lease']['epoch']==epoch['epoch'] and payload['lease']['phase']==proof['phase'],'U_DISPATCH_GENERATION')
 box=json.loads(cert['box'])
 require(adapter.contains(q,box) and adapter.consensus(models,q)==payload['label'] and adapter.verify_proof(proof,box,payload['label'],epoch['epoch'],row['revision'],dg(models),source['receipt_sha']),'U_DISPATCH_PROOF')
 return row,payload
