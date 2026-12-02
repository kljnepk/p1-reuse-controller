"""C6V controller with final original-checkpoint revalidation and durable STOP."""
import argparse,json,hashlib,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6V import Controller as Parent
from CHECKPOINTS_C6W import schema,RecheckedBridge
from SOURCE_C6R import validate
from RUNTIME_C6L import get
from KERNEL_C6D import require,js,dg,event,txn

class Controller(Parent):
 def init(self):
  schema(self.c);source=hashlib.sha256((self.code/'CONTROLLER_C6W.py').read_bytes()).hexdigest()
  row=self.c.execute('SELECT source_sha FROM w_implementation WHERE id=1').fetchone()
  if row:require(row[0]==source,'W_CONTROLLER_BUILD_CHANGED')
  else:
   def bind():
    self.c.execute('INSERT INTO w_implementation VALUES(1,?)',(source,));event(self.c,'JOINT','W_IMPLEMENTATION_BOUND',{'source_sha':source})
   txn(self.c,bind)
  super().init()
 def bridge(self,data):
  bound=validate(self.c)
  if data['tag']!=bound['bridge']['tag']:return super().bridge(data)
  require(data==bound['bridge'],'W_ORIGINAL_BRIDGE_CHANGED')
  b=RecheckedBridge(self.j,self.g,self.s,self.code,self.work,data['tag']);b.src=data['src'];b.entries=list(data['entries']);b.bind(self.c,bound);return b
 def repair_step(self):
  super().repair_step();job=get(self.c,'job');r=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone()
  if not r:return
  d=json.loads(r['data'])
  if r['stage']!='OFF_FINAL' or d.get('off_reason')!='NO_LEGAL_ORIGINAL_E1_CHECKPOINT':return
  if self.c.execute('SELECT 1 FROM w_checkpoint_stops WHERE job=?',(job,)).fetchone():return
  a=self.c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(d['refused_trial'],)).fetchone();attempt=json.loads(a['body'])
  counts={'graph_wire':len(self.g.http.events),'sql_origins':len(self.s.records),'join_origins':len(self.j.records)}
  require(a['state']=='REFUSED' and attempt['before']==counts,'W_STOP_BEFORE_IO')
  require(get(self.c,'mode')=='SAFE_FALLBACK' and not self.c.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(),'W_STOP_REUSE_DISABLED')
  body={'job':job,'trial':a['id'],'source_id':d['source']['id'],'binding_sha':dg(validate(self.c)),'attempt_sha':a['digest'],'before':counts,'after':counts,'mode':'SAFE_FALLBACK','reason':d['off_reason']}
  def save():
   seq=event(self.c,'JOINT','W_CHECKPOINT_STOP_DURABLE',body);self.c.execute('INSERT INTO w_checkpoint_stops VALUES(?,?,?,?)',(job,js(body),dg(body),seq))
  txn(self.c,save);self.pause('CHECKPOINT_STOP_DURABLE',body)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['SUBSET_DURABLE','ACTIVE_QUERY_DURABLE','LANGUAGE_EXPANDED_DURABLE','CHECKPOINT_STOP_DURABLE','PENDING_DISAGREEMENT','DISPUTE_PAID_DURABLE','CLARIFICATION_DURABLE','ACK_BEFORE_POST','QUARANTINE_DURABLE','EMPTY_DURABLE','REMOTE_COMMIT','SEND_STARTED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
