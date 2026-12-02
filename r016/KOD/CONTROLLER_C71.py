"""Continuous schema-native consensus lifecycle; prior C70 remains a profile."""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_SCHEMA_C70 import Controller as Parent
from CONTROLLER_C6L import Controller as Routing,generation_compatible
from RUNTIME_C71 import Adapter,lifecycle_schema,policy,plan_dispute,clarify
from RUNTIME_C6X import schema as context_schema,fence_context
from RUNTIME_C6L import get,put,record
from KERNEL_C6D import require,js,dg,sha,event,txn

class Controller(Parent):
 def __init__(self,code,work,fault=None):
  super().__init__(code,work,fault)
  try:
   lifecycle_schema(self.c);context_schema(self.c)
   self.c.executescript('CREATE TABLE IF NOT EXISTS c71_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c71_boots(pid INTEGER PRIMARY KEY,state TEXT,source_sha TEXT);')
   names=('CONTROLLER_C71.py','RUNTIME_C71.py','SERVICE_C71.py','CONTROLLER_SCHEMA_C70.py','SCHEMA_C70.py','RELATIONS_C6Z.py','RUNTIME_C6U.py','RUNTIME_C6X.py')
   binding={n:sha((self.code/n).read_bytes()) for n in names};old=self.c.execute('SELECT * FROM c71_binding').fetchone()
   if old:require(old['body']==js(binding) and old['digest']==dg(binding),'71_RESTART_CODE')
   else:self.c.execute('INSERT INTO c71_binding VALUES(1,?,?)',(js(binding),dg(binding)));event(self.c,'JOINT','71_CODE_BOUND',binding)
   self.query_policy=policy(self.c,self.spec['hypothesis_mode']);require(self.query_policy=='CONSENSUS','71_DECLARED_CONSENSUS')
   self.j=Adapter(self.code,self.work,self.k,self.spec);self.sc=self.j.schema
   parent_guard=self.profile_guard
   def guard(frame,what,arg):
    parent_guard(frame,what,arg)
    if what=='call' and Path(frame.f_code.co_filename).name=='SERVICE_C71.py':raise RuntimeError('STOP_C71_PRIVATE_WORKER_CODE_CALL')
   self.profile_guard=guard;sys.setprofile(guard)
   self.c.execute('INSERT INTO c71_boots VALUES(?,?,?)',(os.getpid(),'OPEN',binding['CONTROLLER_C71.py']))
  except BaseException:
   self.guard_active=False;sys.setprofile(None);self.k.close();self.owner.close();raise
 def close(self):
  self.c.execute("UPDATE c71_boots SET state='CLOSED' WHERE pid=?",(os.getpid(),));super().close()
 def _fresh_monitor(self,row):
  rid=row['id'];rev=get(self.c,'revision');q=get(self.c,'canary');n=row['attempt']+1;ticket=rid+':MON:'+str(n)
  self.c.execute('UPDATE l_inbox SET attempt=? WHERE id=?',(n,rid))
  models=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0]);expected=self.sc.consensus(models,q);require(expected in ('ALLOW','DENY'),'71_MONITOR_CONSENSUS')
  self.k.guard.arm(ticket,rev,expected,'CONTROLLER_CHOSEN_MONITOR')
  y=self.paid(ticket+':PAID',q,'GUARD_CANARY');status=self.k.guard.observe(ticket+':PAID')
  if status=='MISMATCH':self.trigger_repair(rid,ticket,q,y,expected,ticket+':PAID','NEW');return False
  put(self.c,'latest_lease',self.j.lease_from_paid(self.k,ticket+':PAID'));self.c.execute("UPDATE l_inbox SET state='READY' WHERE id=?",(rid,));return True
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data']);stage=row['stage']
  def save(next_stage):
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(next_stage,js(data),job));event(self.c,'JOINT','71_REPAIR_STEP',{'job':job,'from':stage,'to':next_stage,'h_sha':dg(data['models'])})
  if stage=='SOURCE' and data['old_revision']>1:
   family=self.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(data['old_revision'],)).fetchone();before=json.loads(family['models']);data['source']=self.j.original();data['evidence']=list(dict.fromkeys(json.loads(family['evidence'])+data['evidence']))
   data['models']=[h for h in before if all(self.sc.hypothesis(h,q)==y for q,y in self.obs(data['evidence']))];data['model_counts']=[len(before),len(data['models'])];data['delta_fields']=self.sc.delta(data['source']['coord'],data['e2']);data['total_nonempty']=0;data['subset_budget_exhaustive']=False;data['later_elimination']=True
   event(self.c,'JOINT','71_LATE_EVIDENCE_FILTER',{'job':job,'before':before,'after':data['models'],'physical_id':data['e2_id'],'original_source_sha':dg(data['source'])})
   if not data['models']:data['off_reason']='EMPTY_SURVIVING_H_AFTER_LATE_OBSERVATION'
   save('VALIDATE' if data['models'] else 'OFF');return
  if stage=='REFINE':
   require(data['models'],'71_NONEMPTY_CONSENSUS');save('VALIDATE');return
  if stage=='VALIDATE':
   hs=data['models'];require(hs,'71_NO_VACUOUS_VALIDATION');done={r[0] for r in self.c.execute('SELECT coord FROM u_checks WHERE job=?',(job,))};points=self.points(data['source']['coord'],True)
   q=next((q for q in points if self.sc.consensus(hs,q) is not None and js(q) not in done),None)
   if q is not None:
    expected=self.sc.consensus(hs,q);ident=job+'/GRID/'+str(len(done));y=self.paid(ident,q,'PROSPECTIVE_GRID_VALIDATION');after=[h for h in hs if self.sc.hypothesis(h,q)==y]
    def commit():
     self.c.execute('INSERT INTO u_checks VALUES(?,?,?,?,?,?,?)',(ident,job,js(q),expected,y,js(hs),js(after)));data['evidence'].append(ident);data['models']=after
     if y!=expected:data['validations']={}
     if not after:data['off_reason']='EMPTY_SURVIVING_H_DURING_VALIDATION'
     save('VALIDATE' if after else 'OFF')
    txn(self.c,commit);return
   # The inherited anchor/publication/certification steps use the same schema.
   wanted=next((y for y in ('ALLOW','DENY') if y not in data['validations']),None)
   if wanted:
    q=next((q for q in points if self.sc.consensus(hs,q)==wanted),None)
    if q is None:data['off_reason']='NO_TWO_LABEL_VALIDATION_ANCHORS';save('OFF');return
    ident=job+'/VALIDATE/'+wanted;y=self.paid(ident,q,'PROSPECTIVE_VALIDATION');require(y==wanted,'71_FRESH_ANCHOR');data['evidence'].append(ident);data['validations'][wanted]={'id':ident,'coord':q};save('VALIDATE');return
   save('PUBLISH');return
  super().repair_step()
  if stage=='OFF':
   require(get(self.c,'mode')=='SAFE_FALLBACK' and not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(),'71_TERMINAL_NO_PENDING')
   if data['resume_state']=='DONE':self.c.execute("UPDATE l_inbox SET state='DONE' WHERE id=?",(data['request'],))
   if not self.c.execute('SELECT 1 FROM u_terminal WHERE job=?',(job,)).fetchone():
    body={'job':job,'reason':data['off_reason'],'models':data['models'],'original_source_sha':dg(self.j.original())};seq=event(self.c,'JOINT','71_TERMINAL_EMPTY',body);self.c.execute('INSERT INTO u_terminal VALUES(?,?,?)',(job,js(body),seq))
   self.pause('EMPTY_DURABLE',{'job':job})
 def request_step(self,row):
  if row['state']=='FALLBACK' and get(self.c,'mode')=='READY' and get(self.c,'revision')>1:
   family=self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(get(self.c,'revision'),)).fetchone();hs=json.loads(family[0]) if family else []
   if len(hs)>1 and self.sc.consensus(hs,json.loads(row['coord'])) is None:
    plan_dispute(self.c,row['id'],self.sc);self.pause('PENDING_DISAGREEMENT',{'id':row['id']})
    Routing.request_step(self,row);self.pause('DISPUTE_PAID_DURABLE',{'id':row['id']});job=clarify(self.c,row['id'],row['id']+':FALLBACK',self.sc);self.pause('CLARIFICATION_DURABLE',{'job':job});return
  if row['state']=='READY':
   q=json.loads(row['coord']);cert=next((c for c in self.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(get(self.c,'revision'),)) if self.j.contains(q,json.loads(c['box']))),None)
   if cert and not generation_compatible(get(self.c,'latest_lease'),json.loads(cert['proof']),self.j.epoch):
    self.pause('CONTEXT_BEFORE_FENCE',{'request_id':row['id'],'certificate':cert['id']})
    body=fence_context(self.c,row['id'],cert['id']);self.pause('CONTEXT_FENCE_DURABLE',body);return
  super().request_step(row)
 def drain(self,max_steps=2000):
  self.init()
  for _ in range(max_steps):
   sending=self.c.execute("SELECT * FROM l_outbox WHERE state='SENDING' ORDER BY rowid LIMIT 1").fetchone()
   if sending:self.send_outbox(sending);continue
   observed=self.c.execute("SELECT v.* FROM v_disputes v JOIN l_inbox i ON i.id=v.request_id WHERE v.state='PLANNED' AND i.state='DONE' ORDER BY v.rowid LIMIT 1").fetchone()
   if observed:
    job=clarify(self.c,observed['request_id'],observed['paid_id'],self.sc);self.pause('CLARIFICATION_DURABLE',{'job':job});continue
   if get(self.c,'mode')=='REPAIR':self.repair_step();continue
   for states in [('POST',),('NEW','READY'),('FALLBACK',)]:
    row=self.c.execute('SELECT * FROM l_inbox WHERE state IN ('+','.join('?' for _ in states)+') ORDER BY rowid LIMIT 1',states).fetchone()
    if row:self.request_step(row);break
   else:
    out=self.c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid LIMIT 1").fetchone()
    if out:self.pause('BATCH_READY',{'pending':self.c.execute("SELECT count(*) FROM l_outbox WHERE state='INTENT'").fetchone()[0]});self.send_outbox(out);continue
    require(not self.c.execute("SELECT 1 FROM l_inbox WHERE state NOT IN ('DONE','REJECTED')").fetchone(),'71_UNFINISHED_REQUEST');print(js({'status':'C71_IDLE','revision':get(self.c,'revision'),'mode':get(self.c,'mode')}),flush=True);return
  require(False,'71_STEP_BUDGET')

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');a=p.parse_args();spec=json.loads((Path(a.work)/'PUBLIC_CONTRACT.json').read_text())
 if spec.get('profile')=='SCHEMA_LIFECYCLE_C71':cls=Controller
 elif spec.get('profile')=='SCHEMA_NATIVE_C70':cls=Parent
 else:
  from CONTROLLER_C6Z import Controller as cls
 c=cls(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
if __name__=='__main__':main()
