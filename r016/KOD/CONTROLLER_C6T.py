"""Active paid discrimination through retained original-E1 checkpoints.
Extends C6S; retains C6M's observation-derived finite language extension.
No policy, target coefficient, answer or expected winning H is an input.
"""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6S import Controller as Parent
from LANGUAGE_C6T import choose,fit,predict,expand
from CONTROLLER_C6L import subsets
from CONTROLLER_C6M import require_certain_io
from RUNTIME_C6T import attach,DurableKernel
from NET_GUARD_C6G import enable as connection_guard
import os
from SOURCE_C6R import require_job
from CHECKPOINTS_C6S import NoLegalCheckpoint
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import get,put,record

class Controller(Parent):
 def __init__(self,code,work,fault=None):
  self.code=Path(code);self.work=Path(work);self.k=DurableKernel(self.work/'MACHINE.sqlite');self.c=self.k.c
  require_certain_io(self.c)
  transport=self.work/'TRANSPORT'/('PID_'+str(os.getpid()));transport.mkdir(parents=True,exist_ok=False);connection_guard(transport)
  self.g,self.s,self.j=attach(code,work,self.k);self.fault=fault
  require_certain_io(self.c)
  self.c.execute('INSERT INTO l_boots(pid,state_sha) VALUES(?,?)',(os.getpid(),dg([list(r) for r in self.c.execute('SELECT key,value FROM l_state ORDER BY key')])))
  record(self.c,'CONTROLLER_ATTACHED',{'pid':os.getpid(),'graph_epoch':self.g.epoch,'sql_epoch':self.s.epoch,'join_epoch':self.j.epoch,'implementation':'C6M_EXTENDS_C6L'})
 def init(self):
  super().init()
  self.c.execute('''CREATE TABLE IF NOT EXISTS t_queries(
   id TEXT PRIMARY KEY,job TEXT NOT NULL,coord TEXT NOT NULL,before_h TEXT NOT NULL,
   evidence_before TEXT NOT NULL,state TEXT NOT NULL,label TEXT,after_h TEXT,record TEXT)''')
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone()
  early=json.loads(row['data'])
  if row['stage']=='OFF' and not early.get('models') and early.get('source') and not early.get('expanded'):
   if early['old_revision']==1:require_job(self.c,early)
   old=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(early['old_revision'],)).fetchone()[0])
   self.mark(job,'LEGACY_H_EMPTY',{'evidence':early['evidence'],'delta_fields':early['delta_fields'],'prior_revision':early['old_revision'],'survivors':0})
   budget=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
   new,derivation=expand(self.obs(early['evidence']),old,early['delta_fields'],max_terms=budget.get('max_linear_terms',3),coefficients=tuple(budget.get('linear_coefficients',[-2,-1,1,2])),max_work=budget.get('linear_search_budget',20000000))
   early.update(expanded=True,legacy_empty_evidence=list(early['evidence']),models=new,expanded_initial_models=new,expanded_derivation=derivation,expanded_h_counts=[len(new)],expanded_probes=0,validations={})
   self.c.execute('INSERT INTO m_languages VALUES(?,?,?,?,?,?,?)',(job,'FINITE_PRIMITIVE_INTEGER_LINEAR',js(derivation['fields']),js(derivation),js(new),'CANDIDATE' if new else 'EMPTY',js(early['evidence'])))
   self.mark(job,'LANGUAGE_CONSTRUCTED',{'candidate_count':len(new),'fields':derivation['fields'],'models_sha':dg(new),'evidence':early['evidence']})
   done={r[0] for r in self.c.execute('SELECT mask FROM l_subsets WHERE job=?',(job,))}
   early['remaining']=[mask for mask in subsets(early['delta_fields']) if js(mask) not in done]
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',('SUBSETS' if new else 'OFF',js(early),job))
   self.pause('LANGUAGE_EXPANDED_DURABLE',{'job':job,'models_sha':dg(new),'models':len(new)})
   return
  if row['stage']!='REFINE':return super().repair_step()
  data=json.loads(row['data'])
  if data['old_revision']==1:require_job(self.c,data)
  models=data['models'];observations=self.obs(data['evidence'])
  require(models and not data['remaining'],'T_REFINE_REQUIRES_COMPLETED_SUBSETS')
  point=choose(models,observations,self.points(data['source']['coord']))
  if point is None:
   self.c.execute("UPDATE l_repairs SET stage='VALIDATE' WHERE id=?",(job,))
   event(self.c,'JOINT','T_NO_MORE_DISAGREEMENT',{'job':job,'h_sha':dg(models),'count':len(models)})
   return
  idx=data.get('t_queries',0);require(idx<32,'T_ACTIVE_QUERY_BUDGET')
  ident=job+':ACTIVE:'+str(idx)
  require(len({predict(h,point) for h in models})==2 and point!=data['source']['coord'],'T_QUERY_NOT_DISCRIMINATING')
  existing=self.c.execute('SELECT * FROM t_queries WHERE id=?',(ident,)).fetchone()
  if existing:
   require(existing['state']=='PLANNED' and existing['coord']==js(point) and existing['before_h']==js(models) and existing['evidence_before']==js(data['evidence']),'T_QUERY_PLAN_CONFLICT')
  else:
   self.c.execute('INSERT INTO t_queries VALUES(?,?,?,?,?,?,NULL,NULL,NULL)',(ident,job,js(point),js(models),js(data['evidence']),'PLANNED'))
   event(self.c,'JOINT','T_QUERY_PLANNED',{'id':ident,'job':job,'coord':point,'h_sha':dg(models),'evidence':data['evidence'],'predictions':[predict(h,point) for h in models],'subset_count':self.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(job,)).fetchone()[0]})
  bridge=self.bridge(data['source']['bridge'])
  try:answer=self.paid(ident,point,'DELTA_SUBSET',bridge)
  except NoLegalCheckpoint:
   attempt=self.c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(ident,)).fetchone();body=json.loads(attempt['body'])
   after={'graph_wire':len(self.g.http.events),'sql_origins':len(self.s.records),'join_origins':len(self.j.records)}
   require(after==body['before'] and not self.c.execute('SELECT 1 FROM l_io WHERE id=?',(ident,)).fetchone(),'T_REFUSAL_BEFORE_IO')
   data['off_reason']='NO_LEGAL_ORIGINAL_E1_CHECKPOINT';data['refused_trial']=ident
   def stop():
    self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=?",(data['old_revision'],))
    self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
    self.c.execute("UPDATE l_repairs SET stage='OFF_FINAL',data=? WHERE id=?",(js(data),job))
    self.c.execute("UPDATE t_queries SET state='REFUSED' WHERE id=?",(ident,))
    self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',('DONE' if data.get('resume_state')=='DONE' else 'FALLBACK',data['request']))
    put(self.c,'mode','SAFE_FALLBACK');event(self.c,'JOINT','T_ACTIVE_REFUSED',{'id':ident,'before':body['before'],'after':after})
   txn(self.c,stop);return
  survivors=fit(models,[(point,answer)])
  require(len(survivors)<len(models),'T_ANSWER_DID_NOT_ELIMINATE')
  saved=get(self.c,'last_bridge');require(saved and saved['entries'] and saved['entries'][-1]['id']==ident,'T_PAID_CHECKPOINT_RECORD')
  trial=saved['entries'][-1];data['evidence'].append(ident);data['models']=survivors;data['t_queries']=idx+1
  if data.get('expanded'):data['expanded_h_counts'].append(len(survivors))
  else:data['model_counts'].append(len(survivors))
  def commit():
   self.c.execute("UPDATE t_queries SET state='DONE',label=?,after_h=?,record=? WHERE id=?",(answer,js(survivors),js(trial),ident))
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',('REFINE' if survivors else 'OFF',js(data),job))
   event(self.c,'JOINT','T_QUERY_RESOLVED',{'id':ident,'answer':answer,'before_h_sha':dg(models),'after_h_sha':dg(survivors),'before_count':len(models),'after_count':len(survivors),'record_sha':dg(trial)})
  txn(self.c,commit)
  self.pause('ACTIVE_QUERY_DURABLE',{'id':ident,'before_count':len(models),'after_count':len(survivors)})

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['ACTIVE_QUERY_DURABLE','LANGUAGE_EXPANDED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain(max_steps=1000)
 finally:c.close()
