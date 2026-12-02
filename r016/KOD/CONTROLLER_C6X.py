"""C6W lifecycle with context fencing tied to a matching physical observation."""
import argparse,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6W import Controller as Parent
from CONTROLLER_C6T import Controller as ActiveDiscovery
from CONTROLLER_C6U import Controller as CompleteValidation
from CONTROLLER_C6L import Controller as PhysicalRouting
from LANGUAGE_C6T import agreement
from CONTROLLER_C6L import generation_compatible
from RUNTIME_C6L import get
from RUNTIME_C6X import schema,fence_context
from KERNEL_C6D import require,js,event,txn

class Controller(Parent):
 def init(self):
  schema(self.c);source=hashlib.sha256((self.code/'CONTROLLER_C6X.py').read_bytes()).hexdigest();r=self.c.execute('SELECT source_sha FROM x_implementation WHERE id=1').fetchone()
  if r:require(r[0]==source,'X_CONTROLLER_BUILD_CHANGED')
  else:
   def bind():
    self.c.execute('INSERT INTO x_implementation VALUES(1,?)',(source,));event(self.c,'JOINT','X_IMPLEMENTATION_BOUND',{'source_sha':source})
   txn(self.c,bind)
  super().init()
 def repair_step(self):
  row=self.c.execute('SELECT stage,data FROM l_repairs WHERE id=?',(get(self.c,'job'),)).fetchone();data=json.loads(row['data'])
  # A constructed replacement language is paid-tested before first publication.
  # Existing unexpanded families retain the persisted CONSENSUS policy.
  if self.query_policy=='CONSENSUS' and data.get('expanded'):
   if row['stage']=='REFINE':return ActiveDiscovery.repair_step(self)
   if row['stage']=='VALIDATE':return CompleteValidation.repair_step(self)
  return super().repair_step()
 def request_step(self,row):
  if row['state']=='FALLBACK' and get(self.c,'mode')=='READY':
   family=self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(get(self.c,'revision'),)).fetchone()
   models=json.loads(family['models']) if family else []
   if len(models)>1 and agreement(models,json.loads(row['coord'])) is not None:
    return PhysicalRouting.request_step(self,row)
  if row['state']=='READY':
   q=json.loads(row['coord']);rev=get(self.c,'revision');cert=next((r for r in self.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=? AND status='ACTIVE' ORDER BY label",(rev,)) if self.j.contains(q,json.loads(r['box']))),None)
   if cert and not self.c.execute("SELECT 1 FROM paid WHERE domain='JOINT' AND coord=?",(row['coord'],)).fetchone() and not generation_compatible(get(self.c,'latest_lease'),json.loads(cert['proof']),self.j.epoch):
    self.pause('CONTEXT_BEFORE_FENCE',{'request_id':row['id']})
    body=fence_context(self.c,row['id'],cert['id']);self.pause('CONTEXT_FENCE_DURABLE',body);return
  super().request_step(row)
  if row['state']=='READY':
   out=self.c.execute("SELECT id FROM l_outbox WHERE request_id=? AND state='INTENT'",(row['id'],)).fetchone()
   if out:self.pause('INTENT_DURABLE',{'request_id':row['id'],'effect_id':out['id']})

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['CONTEXT_BEFORE_FENCE','CONTEXT_FENCE_DURABLE','INTENT_DURABLE','SUBSET_DURABLE','ACTIVE_QUERY_DURABLE','LANGUAGE_EXPANDED_DURABLE','CHECKPOINT_STOP_DURABLE','PENDING_DISAGREEMENT','DISPUTE_PAID_DURABLE','CLARIFICATION_DURABLE','ACK_BEFORE_POST','QUARANTINE_DURABLE','EMPTY_DURABLE','REMOTE_COMMIT','SEND_STARTED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
