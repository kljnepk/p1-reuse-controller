"""Physical generation fencing even when the canary's label still agrees."""
import json
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import get,put

def schema(c):
 c.executescript('''CREATE TABLE IF NOT EXISTS x_implementation(id INTEGER PRIMARY KEY CHECK(id=1),source_sha TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS x_context_fences(request_id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL);''')

def fence_context(c,request_id,cert_id):
 def apply():
  request=c.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone();rev=get(c,'revision');cert=c.execute('SELECT * FROM certificates WHERE id=?',(cert_id,)).fetchone();family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()
  require(get(c,'mode')=='READY' and request and request['state']=='READY' and cert and cert['status']=='ACTIVE' and cert['revision']==rev and family and family['status']=='ACTIVE','X_CONTEXT_AUTHORITY')
  ticket=request_id+':MON:'+str(request['attempt']);monitor=c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
  require(monitor and monitor['state']=='PASS' and monitor['domain']=='JOINT' and monitor['revision']==rev,'X_CONTEXT_REAL_MATCHING_MONITOR')
  paid=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(monitor['physical_id'],)).fetchone();lease=get(c,'latest_lease');proof=json.loads(cert['proof']);epoch=c.execute("SELECT epoch,status FROM epochs WHERE domain='JOINT'").fetchone()
  require(paid and paid['mode']=='GUARD_CANARY' and paid['receipt_sha']==monitor['receipt_sha']==dg(json.loads(paid['receipt'])) and paid['label']==monitor['actual']==monitor['expected'],'X_CONTEXT_PAID_BIND')
  observed=c.execute('SELECT * FROM events WHERE seq=?',(monitor['observation_event'],)).fetchone()
  require(observed and observed['op']=='PAID' and json.loads(observed['payload'])['id']==paid['id'] and monitor['observation_event']>monitor['armed_event'],'X_CONTEXT_FRESH_OBSERVATION')
  actual=json.loads(paid['receipt'])['join_receipt']
  require(epoch and epoch['status']=='ACTIVE' and actual['lease']==lease and actual['phase']==lease['phase'] and actual['epoch']==lease['epoch']==paid['epoch']==proof['epoch']==epoch['epoch'],'X_CONTEXT_LEASE_BIND')
  require(type(lease['phase']) is int and type(proof['phase']) is int and lease['phase']!=proof['phase'],'X_CONTEXT_DIFFERENT_GENERATION')
  require(not c.execute("SELECT 1 FROM l_outbox WHERE state IN ('SENDING','REMOTE')").fetchone(),'X_CONTEXT_RECONCILE_FIRST')
  intents=list(c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid"));issues=list(c.execute("SELECT * FROM issues WHERE domain='JOINT' AND status='PENDING' ORDER BY rowid"))
  require({r['id'] for r in intents}=={r['id'] for r in issues} and all(r['revision']==rev for r in intents+issues),'X_CONTEXT_PENDING_BIND')
  require(not any(c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(r['id'],)).fetchone() for r in intents),'X_CONTEXT_NEVER_SENT')
  revoked=[r['id'] for r in c.execute("SELECT id FROM certificates WHERE domain='JOINT' AND status='ACTIVE' ORDER BY id")]
  body={'request_id':request_id,'ticket':ticket,'physical_id':paid['id'],'physical_sha':paid['receipt_sha'],'old_revision':rev,'old_phase':proof['phase'],'new_phase':lease['phase'],'same_label':paid['label'],'revoked':revoked,'cancelled':[r['id'] for r in intents],'mode':'SAFE_FALLBACK','reason':'PHYSICAL_CONTEXT_OUTSIDE_CERTIFICATE'}
  c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'");c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=?",(rev,))
  seq=event(c,'JOINT','X_CONTEXT_FENCED',body)
  for r in intents:
   c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',(r['id'],r['request_id'],rev,dg(json.loads(r['payload'])),paid['id'],seq));c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(r['id'],));c.execute("UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(r['id'],));c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(r['request_id'],))
  c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(request_id,));put(c,'mode','SAFE_FALLBACK')
  c.execute('INSERT INTO x_context_fences VALUES(?,?,?,?)',(request_id,js(body),dg(body),seq));return body
 return txn(c,apply)
