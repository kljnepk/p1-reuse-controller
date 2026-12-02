"""C6R extension: latest legal retained checkpoint or durable safe fallback."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6R import Controller as Parent
from SOURCE_C6R import validate
from CHECKPOINTS_C6S import initialize,NoLegalCheckpoint
from BRIDGE_C6S import RetainedBridge
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import get,put

class Controller(Parent):
 def init(self):
  super().init();initialize(self.c,validate(self.c))
 def bridge(self,data):
  b=validate(self.c)
  if data['tag']!=b['bridge']['tag']:return super().bridge(data)
  require(data==b['bridge'],'S_ORIGINAL_BRIDGE_CHANGED')
  bridge=RetainedBridge(self.j,self.g,self.s,self.code,self.work,data['tag'])
  bridge.src=data['src'];bridge.entries=list(data['entries']);bridge.bind(self.c,b)
  return bridge
 def paid(self,ident,q,mode='FULL',bridge=None):
  if isinstance(bridge,RetainedBridge) and mode=='DELTA_SUBSET' and not self.c.execute('SELECT 1 FROM paid WHERE id=?',(ident,)).fetchone():
   bridge.preflight(ident,q)
  return super().paid(ident,q,mode,bridge)
 def repair_step(self):
  try:return super().repair_step()
  except NoLegalCheckpoint as exc:
   job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data'])
   attempt=self.c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(exc.ident,)).fetchone();body=json.loads(attempt['body'])
   after={'graph_wire':len(self.g.http.events),'sql_origins':len(self.s.records),'join_origins':len(self.j.records)}
   require(attempt['state']=='REFUSED' and after==body['before'] and
    not self.c.execute('SELECT 1 FROM l_io WHERE id=?',(exc.ident,)).fetchone(),'S_REFUSAL_MUST_PRECEDE_IO')
   data['off_reason']='NO_LEGAL_ORIGINAL_E1_CHECKPOINT';data['refused_trial']=exc.ident
   def stop():
    self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=?",(data['old_revision'],))
    self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
    self.c.execute("UPDATE l_repairs SET stage='OFF_FINAL',data=? WHERE id=?",(js(data),job))
    self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',('DONE' if data.get('resume_state')=='DONE' else 'FALLBACK',data['request']))
    put(self.c,'mode','SAFE_FALLBACK')
    event(self.c,'JOINT','S_REPAIR_STOPPED_NO_CHECKPOINT',{'job':job,'trial':exc.ident,'before':body['before'],'after':after,'mode':'SAFE_FALLBACK','reason':data['off_reason']})
   txn(self.c,stop)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['SUBSET_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain(max_steps=900)
 finally:c.close()
