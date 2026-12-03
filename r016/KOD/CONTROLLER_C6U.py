"""C6T extension: batch preparation, post-check priority, durable dispatch fencing.
Learner still receives observations only. The public validation grid has no labels.
"""
import argparse,fcntl,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6T import Controller as Parent
from RUNTIME_C6U import LifecycleGuard,schema,dispatch_binding
from RUNTIME_C6L import get,put,record
from KERNEL_C6D import require,js,dg,event,txn
from LANGUAGE_C6T import fit,agreement

class Controller(Parent):
 def __init__(self,code,work,fault=None):
  self.owner=(Path(work)/'CONTROLLER_C6U.lock').open('a+b')
  try:fcntl.flock(self.owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:self.owner.close();raise RuntimeError('STOP_C6U_CONTROLLER_ALREADY_OWNED')
  try:
   super().__init__(code,work,fault)
   schema(self.c);self.k.guard=LifecycleGuard(self.k)
  except BaseException:self.owner.close();raise
 def close(self):
  try:super().close()
  finally:self.owner.close()
 def trigger_repair(self,*args,**kwargs):
  # Quarantine, cancellation, repair creation and mode transition are one commit.
  txn(self.c,lambda:super(Controller,self).trigger_repair(*args,**kwargs))
  self.pause('QUARANTINE_DURABLE',{'job':get(self.c,'job'),'cancelled':self.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]})
 def send_outbox(self,row):
  require(row is not None,'U_SEND_MISSING')
  current=self.c.execute('SELECT * FROM l_outbox WHERE id=?',(row['id'],)).fetchone()
  if current['state']=='INTENT':
   self.k.guard.require_fresh(current['id'])
   def start():
    fresh,payload=dispatch_binding(self.c,current['id'],self.j)
    seq=event(self.c,'JOINT','U_SEND_STARTED',{'id':fresh['id'],'payload_sha':dg(payload),'revision':fresh['revision']})
    self.c.execute('INSERT INTO u_dispatch VALUES(?,?,?,?)',(fresh['id'],dg(payload),fresh['revision'],seq))
    self.c.execute("UPDATE l_outbox SET state='SENDING' WHERE id=?",(fresh['id'],))
   txn(self.c,start)
   self.pause('SEND_STARTED_DURABLE',{'id':current['id']})
  else:
   require(current['state']=='SENDING','U_NO_SEND_CANCELLED_OR_FINAL')
   binding=self.c.execute('SELECT * FROM u_dispatch WHERE id=?',(current['id'],)).fetchone()
   require(binding and binding['payload_sha']==dg(json.loads(current['payload'])) and binding['revision']==current['revision'],'U_RECONCILE_PAYLOAD_CONFLICT')
   require(not self.c.execute('SELECT 1 FROM u_cancelled WHERE id=?',(current['id'],)).fetchone(),'U_RECONCILE_CANCELLED')
   event(self.c,'JOINT','U_RECONCILE_STARTED',{'id':current['id'],'payload_sha':binding['payload_sha']})
  super().send_outbox(current)
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data'])
  if row['stage']=='VALIDATE':
   # Check the entire public representative grid even when H is a singleton.
   # No private policy/phase is used to select inputs or expected predictions.
   domain=self.points(data['source']['coord'] if data.get('source') else data['reference'],True)
   done={r['coord'] for r in self.c.execute('SELECT coord FROM u_checks WHERE job=?',(job,))}
   q=next((q for q in domain if js(q) not in done),None)
   if q is not None:
    models=data['models'];expected=agreement(models,q)
    require(expected in ('ALLOW','DENY'),'U_GRID_REQUIRES_CONSENSUS')
    ident=job+':U_CHECK:'+str(len(done));actual=self.paid(ident,q,'PROSPECTIVE_GRID_VALIDATION')
    after=fit(models,[(q,actual)]);data['evidence'].append(ident);data['models']=after
    def finish():
     self.c.execute('INSERT INTO u_checks VALUES(?,?,?,?,?,?,?)',(ident,job,js(q),expected,actual,js(models),js(after)))
     event(self.c,'JOINT','U_VALIDATION_OBSERVED',{'id':ident,'job':job,'expected':expected,'actual':actual,'before_h_sha':dg(models),'after_h_sha':dg(after)})
     stage='VALIDATE' if actual==expected else ('REFINE' if after else 'OFF')
     if actual!=expected:data['validations']={}
     self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(stage,js(data),job))
    txn(self.c,finish);return
  super().repair_step()
  row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data'])
  if row['stage']=='OFF_FINAL' and data.get('expanded') and not data['models'] and not self.c.execute('SELECT 1 FROM u_terminal WHERE job=?',(job,)).fetchone():
   def stop():
    require(get(self.c,'mode')=='SAFE_FALLBACK','U_EMPTY_NOT_FALLBACK')
    require(not self.c.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(),'U_EMPTY_CERT_STILL_ACTIVE')
    require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(),'U_EMPTY_PENDING')
    body={'job':job,'old_revision':data['old_revision'],'evidence':data['evidence'],'models':[],'reason':data['off_reason'],'mode':'SAFE_FALLBACK'}
    seq=event(self.c,'JOINT','U_TERMINAL_EMPTY',body)
    self.c.execute('INSERT INTO u_terminal VALUES(?,?,?)',(job,js(body),seq))
   txn(self.c,stop)
   self.pause('EMPTY_DURABLE',{'job':job})
 def drain(self,max_steps=1500):
  self.init()
  for _ in range(max_steps):
   # A possibly committed operation is reconciled before any revocation.
   sending=self.c.execute("SELECT * FROM l_outbox WHERE state='SENDING' ORDER BY rowid LIMIT 1").fetchone()
   if sending:self.send_outbox(sending);continue
   if get(self.c,'mode')=='REPAIR':self.repair_step();continue
   post=self.c.execute("SELECT * FROM l_inbox WHERE state='POST' ORDER BY rowid LIMIT 1").fetchone()
   if post:self.request_step(post);continue
   # Prepare all admitted requests into genuine unsent durable intents.
   ready=self.c.execute("SELECT * FROM l_inbox WHERE state IN ('NEW','READY') ORDER BY rowid LIMIT 1").fetchone()
   if ready:self.request_step(ready);continue
   out=self.c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid LIMIT 1").fetchone()
   if out:self.send_outbox(out);continue
   row=self.c.execute("SELECT * FROM l_inbox WHERE state NOT IN ('DONE','REJECTED') ORDER BY rowid LIMIT 1").fetchone()
   if row:self.request_step(row);continue
   print(js({'status':'C6U_IDLE','revision':get(self.c,'revision'),'mode':get(self.c,'mode'),'cancelled':self.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]}),flush=True);return
  require(False,'U_STEP_BUDGET')

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 p.add_argument('--fault',choices=['ACK_BEFORE_POST','QUARANTINE_DURABLE','EMPTY_DURABLE','REMOTE_COMMIT','SEND_STARTED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
