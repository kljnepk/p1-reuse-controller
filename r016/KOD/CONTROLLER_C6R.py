"""C6Q extension: original pre-E2 checkpoint identity and ID-independent E2.
The bounded GRAPH/SQL profile, finite H, physical trials and multi-H remain.
Original initial G1 is unverified and may produce a sandboxed wrong effect.
Match/mismatch is determined by the physical answer, never the request ID.
"""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6Q import Controller as Parent
from CONTROLLER_C6M import Controller as BaseMonitor
from CONTROLLER_C6L import Controller as BaseRouting
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import get,put,record
from GRAMMAR_C6G import old_models,fit,agreement,diff
from CONSUMER_C6P import consume
from SOURCE_C6R import schema,validate,require_job
from BRIDGE_C6R import OriginalBridge

class Controller(Parent):
 def bridge(self,data):
  b=validate(self.c)
  if data['tag']==b['bridge']['tag']:
   require(data==b['bridge'],'R_ORIGINAL_BRIDGE_CHANGED')
   result=OriginalBridge(self.j,self.g,self.s,self.code,self.work,data['tag'])
   result.src=data['src'];result.entries=list(data['entries']);return result
  return super().bridge(data)

 def init(self):
  schema(self.c)
  if get(self.c,'initialized'):
   validate(self.c);return
  contract=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
  source=contract['source_id'];require(type(source) is str and bool(source),'R_SOURCE_ID')
  e1=contract['e1'];negative=contract['seed_negative']
  yn=self.paid(source+':seed',negative,'INITIAL')
  y1,bridge=self.snapshot(source,e1,'E1:'+dg(source)[:20])
  models=fit(old_models(),[(negative,yn),(e1,y1)])
  require(models and y1 in ('ALLOW','DENY'),'R_INITIAL_MODELS')
  self.j.bind_signed(self.k,source)
  self.k.publish(self.j,1,models,[source+':seed',source])
  src=self.c.execute('SELECT * FROM paid WHERE id=?',(source,)).fetchone()
  g1={'parent_components_must_be_qualified':True,'bridge_difference':diff(e1),
      'vip':True,'source_trace_id':source,'requires_specific_parent_epoch':True}
  self.c.execute('INSERT INTO p1_k1 VALUES(?,?,?,?,?,?,?)',('K1:SOURCE',source,src['receipt_sha'],js(e1),y1,js(g1),'ACTIVE'))
  seq=next(r['seq'] for r in self.c.execute("SELECT seq,payload FROM events WHERE op='PAID' AND domain='JOINT'") if json.loads(r['payload'])['id']==source)
  bound={'source_id':source,'receipt_sha':src['receipt_sha'],'coord':e1,'y1':y1,
         'bridge':bridge,'source_event':seq}
  self.c.execute('INSERT INTO r_original_e1 VALUES(?,?,?)',(source,js(bound),dg(bound)))
  event(self.c,'JOINT','R_ORIGINAL_E1_SEALED',{'source_id':source,'binding_sha':dg(bound),'source_event':seq})
  for key,value in [('reference',e1),('canary',contract['initial_monitor']),('revision',1),
                    ('mode','READY'),('initial_bridge',bridge),('initialized',True)]:put(self.c,key,value)
  validate(self.c)

 def _fresh_monitor(self,row):
  k1=self.c.execute("SELECT * FROM p1_k1 WHERE id='K1:SOURCE'").fetchone()
  if get(self.c,'revision')!=1 or k1['status']!='ACTIVE':
   return BaseMonitor._fresh_monitor(self,row)
  b=validate(self.c);q=json.loads(row['coord']);rid=row['id']
  models=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=1").fetchone()[0])
  g1=json.loads(k1['g1'])
  if not (self.j.valid(q) and self.j.component_unanimity(q) and diff(q)==g1['bridge_difference'] and agreement(models,q)==b['y1']):
   self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(rid,))
   event(self.c,'JOINT','R_G1_NOT_MET',{'id':rid,'source':b['source_id']});return False
  u=self.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(rid,)).fetchone()
  if u is None:
   self.c.execute('INSERT INTO p1_y1_consumption(id,source,coord,y1,stage) VALUES(?,?,?,?,?)',(rid,b['source_id'],js(q),b['y1'],'INTENT'))
   event(self.c,'JOINT','R_Y1_INTENT',{'id':rid,'source':b['source_id'],'binding_sha':dg(b)})
  else:require(u['source']==b['source_id'] and u['coord']==js(q),'R_REQUEST_BIND')
  u=self.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(rid,)).fetchone()
  if u['stage']=='INTENT':
   before=self.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
   receipt=consume(self.work/'C6R_DOWNSTREAM.sqlite',rid,b['source_id'],b['receipt_sha'],q,b['y1'])
   after=self.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
   require(before==after,'R_ORIGIN_DURING_REUSE')
   self.c.execute("UPDATE p1_y1_consumption SET consumer_sha=?,receipt=?,stage='CONSUMED_Y1' WHERE id=?",(receipt['sha256'],js(receipt),rid))
   event(self.c,'JOINT','R_Y1_CONSUMED',{'id':rid,'source':b['source_id'],'consumer_sha':receipt['sha256'],'paid_before':before,'paid_after':after,'binding_sha':dg(b)})
  ticket=rid+':REFERENCE';pid=ticket+':PAID'
  mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
  if mon is None:self.k.guard.arm(ticket,1,b['y1'],'ORIGINAL_Y1_CONSUMED_BEFORE_REFERENCE')
  else:self.k.guard.current=ticket
  actual=self.paid(pid,q,'REFERENCE_E2_AFTER_Y1')
  mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
  if mon['state']=='AWAITING':status=self.k.guard.observe(pid)
  else:status=mon['state']
  self.c.execute('UPDATE p1_y1_consumption SET reference_id=?,y2=? WHERE id=?',(pid,actual,rid))
  if actual==b['y1']:
   require(status=='PASS','R_MATCH_MONITOR')
   def matched():
    self.c.execute("UPDATE p1_y1_consumption SET stage='MATCHED' WHERE id=?",(rid,))
    self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",(js({'mode':'ORIGINAL_Y1_MATCHED','label':actual,'source':b['source_id']}),rid))
    event(self.c,'JOINT','R_REFERENCE_MATCHED',{'id':rid,'physical_id':pid,'source':b['source_id'],'binding_sha':dg(b)})
   txn(self.c,matched);return True
  require(status=='MISMATCH','R_MISMATCH_MONITOR')
  self.c.execute("UPDATE p1_k1 SET status='OFF' WHERE id='K1:SOURCE'")
  event(self.c,'JOINT','R_REFERENCE_MISMATCH',{'id':rid,'physical_id':pid,'source':b['source_id'],'binding_sha':dg(b)})
  self.trigger_repair(rid,ticket,q,actual,b['y1'],pid,'NEW')
  self.c.execute("UPDATE p1_y1_consumption SET stage='REPAIR_STARTED' WHERE id=?",(rid,))
  return False

 def request_step(self,row):
  # An out-of-G1 request before repair is an ordinary fallback, not a dispute
  # in a published, repaired multi-H family.
  if get(self.c,'revision')==1 and row['state']=='FALLBACK':
   return BaseRouting.request_step(self,row)
  return super().request_step(row)

 def repair_step(self):
  job=get(self.c,'job');r=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone()
  data=json.loads(r['data'])
  if data['old_revision']==1:
   b=require_job(self.c,data)
   if r['stage']=='SOURCE':
    require(b['y1']!=data['e2_label'],'R_ORIGINAL_CONTRAST_REQUIRED')
    # Reuse the preserved pre-E2 states, without another physical source run.
    data['source']={'id':b['source_id'],'coord':b['coord'],'label':b['y1'],'bridge':b['bridge']}
    data['evidence'].append(b['source_id']);data['source_trials']=0
    self.c.execute("UPDATE l_repairs SET stage='BUILD',data=? WHERE id=?",(js(data),job))
    event(self.c,'JOINT','R_REPAIR_BOUND_TO_ORIGINAL_E1',{'job':job,'source_id':b['source_id'],'binding_sha':dg(b),'new_source_calls':0})
    return
  return super().repair_step()

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 p.add_argument('--fault',choices=['SUBSET_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain(max_steps=900)
 finally:c.close()
if __name__=='__main__':main()
