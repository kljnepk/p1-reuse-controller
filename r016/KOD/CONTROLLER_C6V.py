"""One C6U-derived controller, persistent ACTIVE or CONSENSUS query policy.
Consensus authorizes only unanimous predictions tied to a concrete stored result.
"""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6U import Controller as Parent
from CONTROLLER_C6T import Controller as BeforeGrid
from CONTROLLER_C6L import Controller as PhysicalRouting
from RUNTIME_C6V import schema,policy,clarify,plan_dispute
from RUNTIME_C6L import get
from KERNEL_C6D import require,js,dg,event,txn
from LANGUAGE_C6T import fit,agreement

class Controller(Parent):
 def init(self):
  schema(self.c)
  self.query_policy=policy(self.c,json.loads((self.work/'PUBLIC_CONTRACT.json').read_text()).get('hypothesis_mode','ACTIVE'))
  super().init()
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data'])
  if self.query_policy=='CONSENSUS' and row['stage']=='REFINE' and len(data['models'])>1:
   require(not data['remaining'],'V_CONSENSUS_AFTER_SUBSETS_ONLY')
   require(all(agreement([h],q)==y for h in data['models'] for q,y in self.obs(data['evidence'])),'V_CONSENSUS_EVIDENCE')
   def select():
    self.c.execute("UPDATE l_repairs SET stage='VALIDATE' WHERE id=?",(job,))
    event(self.c,'JOINT','V_CONSENSUS_SELECTED',{'job':job,'count':len(data['models']),'h_sha':dg(data['models']),'subset_count':self.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(job,)).fetchone()[0]})
   txn(self.c,select);return
  if self.query_policy=='CONSENSUS' and row['stage']=='VALIDATE':
   domain=self.points(data['source']['coord'] if data.get('source') else data['reference'],True)
   models=data['models'];require(models,'V_NO_VACUOUS_CONSENSUS')
   admissible=[q for q in domain if agreement(models,q) is not None]
   done={r['coord'] for r in self.c.execute('SELECT coord FROM u_checks WHERE job=?',(job,))}
   q=next((q for q in admissible if js(q) not in done),None)
   if q is None:return BeforeGrid.repair_step(self)
   expected=agreement(models,q);ident=job+':U_CHECK:'+str(len(done));actual=self.paid(ident,q,'PROSPECTIVE_GRID_VALIDATION');after=fit(models,[(q,actual)])
   data['evidence'].append(ident);data['models']=after
   def observed():
    self.c.execute('INSERT INTO u_checks VALUES(?,?,?,?,?,?,?)',(ident,job,js(q),expected,actual,js(models),js(after)))
    event(self.c,'JOINT','U_VALIDATION_OBSERVED',{'id':ident,'job':job,'expected':expected,'actual':actual,'before_h_sha':dg(models),'after_h_sha':dg(after)})
    stage='VALIDATE' if actual==expected else ('REFINE' if after else 'OFF')
    if actual!=expected:data['validations']={}
    self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(stage,js(data),job))
   txn(self.c,observed);return
  return super().repair_step()
 def request_step(self,row):
  if row['state']=='FALLBACK' and get(self.c,'mode')=='READY' and get(self.c,'revision')>1:
   fam=self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(get(self.c,'revision'),)).fetchone()
   models=json.loads(fam['models']) if fam else []
   if len(models)>1 and agreement(models,json.loads(row['coord'])) is None:
    self.pause('PENDING_DISAGREEMENT',{'id':row['id'],'pending':[r['id'] for r in self.c.execute("SELECT id FROM l_outbox WHERE state='INTENT' ORDER BY rowid")]})
    plan_dispute(self.c,row['id'])
    PhysicalRouting.request_step(self,row)
    self.pause('DISPUTE_PAID_DURABLE',{'id':row['id'],'paid_id':row['id']+':FALLBACK'})
    job=clarify(self.c,row['id'],row['id']+':FALLBACK')
    self.pause('CLARIFICATION_DURABLE',{'job':job,'paid_id':row['id']+':FALLBACK','cancelled':self.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]});return
  return super().request_step(row)
 def drain(self,max_steps=1500):
  self.init()
  for _ in range(max_steps):
   sending=self.c.execute("SELECT * FROM l_outbox WHERE state='SENDING' ORDER BY rowid LIMIT 1").fetchone()
   if sending:self.send_outbox(sending);continue
   observed=self.c.execute("SELECT v.* FROM v_disputes v JOIN l_inbox i ON i.id=v.request_id WHERE v.state='PLANNED' AND i.state='DONE' ORDER BY v.rowid LIMIT 1").fetchone()
   if observed:
    job=clarify(self.c,observed['request_id'],observed['paid_id'])
    self.pause('CLARIFICATION_DURABLE',{'job':job,'paid_id':observed['paid_id'],'cancelled':self.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]});continue
   if get(self.c,'mode')=='REPAIR':self.repair_step();continue
   post=self.c.execute("SELECT * FROM l_inbox WHERE state='POST' ORDER BY rowid LIMIT 1").fetchone()
   if post:self.request_step(post);continue
   ready=self.c.execute("SELECT * FROM l_inbox WHERE state IN ('NEW','READY') ORDER BY rowid LIMIT 1").fetchone()
   if ready:self.request_step(ready);continue
   fallback=self.c.execute("SELECT * FROM l_inbox WHERE state='FALLBACK' ORDER BY rowid LIMIT 1").fetchone()
   if fallback:self.request_step(fallback);continue
   out=self.c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid LIMIT 1").fetchone()
   if out:self.send_outbox(out);continue
   row=self.c.execute("SELECT * FROM l_inbox WHERE state NOT IN ('DONE','REJECTED') ORDER BY rowid LIMIT 1").fetchone()
   if row:self.request_step(row);continue
   print(js({'status':'C6V_IDLE','policy':self.query_policy,'revision':get(self.c,'revision'),'mode':get(self.c,'mode')}),flush=True);return
  require(False,'V_STEP_BUDGET')

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['PENDING_DISAGREEMENT','DISPUTE_PAID_DURABLE','CLARIFICATION_DURABLE','ACK_BEFORE_POST','QUARANTINE_DURABLE','EMPTY_DURABLE','REMOTE_COMMIT','SEND_STARTED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
