"""P1 patent 1(a-i) integration inside *the same* C6M controller.
Real downstream Y1 is consumed by isolated durable receiver BEFORE paid Y2.
Controller observes Y1 != Y2, then inherited P1 engine derives Delta,
selects E1 checkpoints, pays subset probes, creates H, locally repairs K1
and routes later Ychild/origin. No truth/policy injected into learner.
"""
from __future__ import annotations
import argparse,json,os,sqlite3,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6M import Controller as DurableController
from RUNTIME_C6L import get,put,record
from KERNEL_C6D import require,js,dg,event
from GRAMMAR_C6G import diff,agreement,old_models,fit
from CONSUMER_C6P import consume

TARGET='C6P:E2'
SOURCE='C6L:INITIAL:E1'

class Controller(DurableController):
 def init(self):
  self.c.execute('''CREATE TABLE IF NOT EXISTS p1_k1 (
      id TEXT PRIMARY KEY,e1_id TEXT NOT NULL,e1_receipt TEXT NOT NULL,
      e1_state TEXT NOT NULL,y1 TEXT NOT NULL,g1 TEXT NOT NULL,status TEXT NOT NULL)''')
  self.c.execute('''CREATE TABLE IF NOT EXISTS p1_y1_consumption (
      id TEXT PRIMARY KEY,source TEXT NOT NULL,coord TEXT NOT NULL,
      y1 TEXT NOT NULL,consumer_sha TEXT,receipt TEXT,reference_id TEXT,
      y2 TEXT,stage TEXT NOT NULL)''')
  # The original K1/G1 was an *unverified*, overly broad reuse class.
  # It is deliberately not blessed by the later C6M proof certifier. That
  # would be dishonest: a false G1 cannot pass scope certification.
  if not get(self.c,'initialized'):
   contract=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
   e1=contract['e1'];neg=contract['seed_negative']
   yn=self.paid('C6L:INITIAL:NEG',neg,'INITIAL')
   y1,bridge=self.snapshot(SOURCE,e1,'C6P:INITIAL_SOURCE')
   models=fit(old_models(),[(neg,yn),(e1,y1)])
   require(models and y1=='ALLOW','C6P_INITIAL_UNSAFE_G1_CAN_BE_TESTED')
   self.j.bind_signed(self.k,SOURCE)
   self.k.publish(self.j,1,models,['C6L:INITIAL:NEG',SOURCE])
   put(self.c,'reference',e1);put(self.c,'canary',contract['initial_monitor'])
   put(self.c,'revision',1);put(self.c,'mode','READY');put(self.c,'initialized',True)
   put(self.c,'initial_bridge',bridge)
   record(self.c,'C6P_INITIAL_UNVERIFIED_G1',{'e1':SOURCE,'Y1':y1,'safe_scope_proof':False,'models':len(models),'reason':'SOURCE_ASFILED_G1_TO_BE_FALSIFIED'})
  if not self.c.execute('SELECT 1 FROM p1_k1 WHERE id=?',('K1:SOURCE',)).fetchone():
   src=self.c.execute('SELECT coord,label,receipt_sha FROM paid WHERE id=? AND domain=?',(SOURCE,'JOINT')).fetchone()
   require(src and src['label']=='ALLOW','C6P_E1_PHYSICAL_SOURCE_MISSING')
   contract={'parent_components_must_be_qualified':True,
       'bridge_difference':23,'vip':True,
       'source_trace_id':SOURCE,'requires_specific_parent_epoch':True}
   self.c.execute('INSERT INTO p1_k1 VALUES(?,?,?,?,?,?,?)',(
       'K1:SOURCE',SOURCE,src['receipt_sha'],src['coord'],src['label'],js(contract),'ACTIVE'))
   event(self.c,'JOINT','C6P_K1_CLASS_BOUND',{'id':'K1:SOURCE','e1':SOURCE,'source_receipt_sha':src['receipt_sha'],'g1':contract})

 def _fresh_monitor(self,row):
  if row['id']!=TARGET:return super()._fresh_monitor(row)
  q=json.loads(row['coord'])
  existing=self.c.execute('SELECT stage FROM p1_y1_consumption WHERE id=?',(row['id'],)).fetchone()
  if existing and existing['stage']=='REPAIR_STARTED':
   return super()._fresh_monitor(row)
  k1=self.c.execute('SELECT * FROM p1_k1 WHERE id=?',('K1:SOURCE',)).fetchone()
  require(k1 and k1['status']=='ACTIVE','C6P_K1_NOT_ACTIVE')
  e1=json.loads(k1['e1_state']);old=self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(get(self.c,'revision'),)).fetchone()
  models=json.loads(old[0])
  require(self.j.valid(q) and self.j.component_unanimity(q) and diff(q)==23 and
      agreement(models,q)==k1['y1'] and q!=e1,'C6P_G1_ORIGINAL_EXECUTABLE_CONDITION')
  usage=self.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(row['id'],)).fetchone()
  if usage is None:
   self.c.execute('INSERT INTO p1_y1_consumption(id,source,coord,y1,stage) VALUES(?,?,?,?,?)',
       (row['id'],SOURCE,js(q),k1['y1'],'INTENT'))
   record(self.c,'C6P_Y1_REUSE_INTENT',{'e1':SOURCE,'e2':row['id'],'y1':k1['y1'],'not_yet_y2':True})
  else:
   require(usage['source']==SOURCE and usage['coord']==js(q),'C6P_CONSUMPTION_CONFLICT')
  # Real isolated durable application effect: no JOIN origin is called in this step.
  before=self.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
  result=consume(self.work/'C6P_DOWNSTREAM.sqlite',row['id'],SOURCE,k1['e1_receipt'],q,k1['y1'])
  require(result['status'] in ('COMMITTED','RECONCILED'),'C6P_DOWNSTREAM_NOT_COMMITTED')
  require(self.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]==before,'C6P_ORIGIN_CALLED_DURING_Y1')
  usage=self.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(row['id'],)).fetchone()
  if usage['stage']=='INTENT':
   self.c.execute('UPDATE p1_y1_consumption SET consumer_sha=?,receipt=?,stage=? WHERE id=?',
       (result['sha256'],js(result),'CONSUMED_Y1',row['id']))
   event(self.c,'JOINT','C6P_REAL_DOWNSTREAM_Y1_CONSUMED',{'id':row['id'],'source':SOURCE,
      'y1':k1['y1'],'consumer_sha':result['sha256'],'paid_join_before':before,'paid_join_after':before})
  elif usage['stage'] in ('REFERENCE_PAID','REPAIR_STARTED'):
   return super()._fresh_monitor(row)
  else:require(usage['stage']=='CONSUMED_Y1','C6P_UNEXPECTED_STAGE')
  rev=get(self.c,'revision');ticket=row['id']+':C6P_ORIGINAL_E2';p_id=ticket+':PAID'
  if not self.c.execute('SELECT 1 FROM l_diagnostic WHERE id=?',(ticket,)).fetchone():
   self.c.execute('INSERT INTO l_diagnostic VALUES(?,?,?,?,?)',(ticket,k1['y1'],js(q),None,0))
   event(self.c,'JOINT','C6P_REFERENCE_DIAGNOSTIC_RECORDED',{'ticket':ticket,'prior_Y1':k1['y1'],'reference_not_yet_observed':True})
  self.k.guard.arm(ticket,rev,k1['y1'],'PRODUCTION_Y1_REFERENCE_Y2_AFTER_DURABLE_CONSUMPTION')
  actual=self.paid(p_id,q,'REFERENCE_E2_AFTER_Y1')
  status=self.k.guard.observe(p_id)
  self.c.execute('UPDATE l_diagnostic SET actual=? WHERE id=?',(actual,ticket))
  self.c.execute('UPDATE p1_y1_consumption SET reference_id=?,y2=?,stage=? WHERE id=?',(
      p_id,actual,'REFERENCE_PAID',row['id']))
  require(actual!=k1['y1'] and status=='MISMATCH','C6P_REFERENCE_MUST_EXPOSE_OLD_G1_ERROR')
  self.c.execute("UPDATE p1_k1 SET status='OFF' WHERE id='K1:SOURCE'")
  record(self.c,'C6P_DIFFERENCE_CONFIRMED',{'e1':SOURCE,'e2':row['id'],'y1':k1['y1'],'y2':actual,
       'same_contract_epoch':self.j.epoch,'old_g1_satisfied':True})
  self.trigger_repair(row['id'],ticket,q,actual,k1['y1'],p_id,'NEW')
  self.c.execute('UPDATE p1_y1_consumption SET stage=? WHERE id=?',('REPAIR_STARTED',row['id']))
  return False

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();x=Controller(a.code,a.work)
 try:x.drain(max_steps=700)
 finally:x.close()
if __name__=='__main__':main()
