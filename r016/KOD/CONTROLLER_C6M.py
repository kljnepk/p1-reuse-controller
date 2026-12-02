"""C6L persistent Controller extended in-place through subclassed repair hooks.
Unchanged inherited methods: init, physical paid journal, snapshot/replay, outbox,
ACK/reconciliation, issue selection, lease check, fallback and drain.
New capability: an actually empty H can trigger a recorded finite vocabulary
extension; an unrepresentable problem remains OFF without forged authority.
"""
from __future__ import annotations
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6L import Controller as PriorController,delta,intervene,subsets,region,require_certain_io
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import DurableKernel,get,put,record
from RUNTIME_C6M import attach
from LANGUAGE_C6M import expand,fit,choose,agreement,declared_points,dependencies,key
from NET_GUARD_C6G import enable as connection_guard

def scoped_region(adapter,models,anchor,label):
 # Extension must contain the actual source point even when a validation
 # picks a previously unused boundary coordinate (e.g. stock=16).
 box={'graph':{f:[anchor['graph'][f],anchor['graph'][f]] for f in ('balance','credit','amount')},
      'sql':{f:[anchor['sql'][f],anchor['sql'][f]] for f in ('stock','reserved','locked','requested')}}
 box['graph']['vip']=True
 require(adapter._active_parent(box),'C6M_ANCHOR_OUTSIDE_PARENT_SCOPE')
 for d,f,lo,hi in [('graph','balance',68,69),('sql','stock',14,15),('sql','reserved',1,2),('graph','credit',28,29),('sql','locked',0,1)]:
  p=json.loads(js(box));p[d][f]=[min(lo,anchor[d][f]),max(hi,anchor[d][f])]
  if adapter._active_parent(p) and adapter.contains(anchor,p) and all(adapter.consensus(models,q)==label for q in adapter.box_points(p)):box=p
 require(adapter.contains(anchor,box),'C6M_SOURCE_MUST_REMAIN_IN_CHILD')
 return box

class Controller(PriorController):
 def __init__(self,code,work,fault=None):
  self.code=Path(code);self.work=Path(work);self.k=DurableKernel(self.work/'MACHINE.sqlite');self.c=self.k.c
  require_certain_io(self.c)
  transport=self.work/'TRANSPORT'/('PID_'+str(os.getpid()));transport.mkdir(parents=True,exist_ok=False);connection_guard(transport)
  self.g,self.s,self.j=attach(code,work,self.k);self.fault=fault
  require_certain_io(self.c)
  self.c.execute('INSERT INTO l_boots(pid,state_sha) VALUES(?,?)',(os.getpid(),dg([list(r) for r in self.c.execute('SELECT key,value FROM l_state ORDER BY key')])))
  record(self.c,'CONTROLLER_ATTACHED',{'pid':os.getpid(),'graph_epoch':self.g.epoch,'sql_epoch':self.s.epoch,'join_epoch':self.j.epoch,'implementation':'C6M_EXTENDS_C6L'})
 def ack(self,id,payload,reply):
  super().ack(id,payload,reply)
  self.pause('ACK_BEFORE_POST',{'id':id,'remote_receipt_sha':dg(reply)})
 def boxes(self):
  return {d:json.loads(self.c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{parent}:2:ALLOW',)).fetchone()[0]) for d,parent in [('graph','GRAPH'),('sql','SQL')]}
 def points(self,reference=None,representatives=False):
  return list(declared_points(self.boxes(),reference or get(self.c,'reference'),representatives))
 def mark(self,job,kind,body):
  self.c.execute('INSERT INTO m_transitions(job,kind,body) VALUES(?,?,?)',(job,kind,js(body)))
  event(self.c,'JOINT','C6M_'+kind,{'job':job,**body})
 def _fresh_monitor(self,row):
  rid=row['id'];rev=get(self.c,'revision');q=get(self.c,'canary');n=row['attempt']+1
  ticket=rid+':MON:'+str(n);self.c.execute('UPDATE l_inbox SET attempt=? WHERE id=?',(n,rid))
  models=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0])
  expected=agreement(models,q);require(expected in ('ALLOW','DENY'),'C6M_MONITOR_AMBIGUOUS')
  self.c.execute('INSERT INTO l_diagnostic VALUES(?,?,?,?,?)',(ticket,expected,js(q),None,0))
  event(self.c,'JOINT','C6L_DIAGNOSTIC_CONSUMED',{'ticket':ticket,'expected':expected,'q':q,'production':False})
  self.k.guard.arm(ticket,rev,expected,'CONTROLLER_CHOSEN_MONITOR')
  y=self.paid(ticket+':PAID',q,'GUARD_CANARY');status=self.k.guard.observe(ticket+':PAID')
  self.c.execute('UPDATE l_diagnostic SET actual=? WHERE id=?',(y,ticket))
  if status=='MISMATCH':
   self.trigger_repair(rid,ticket,q,y,expected,ticket+':PAID','NEW');return False
  put(self.c,'latest_lease',self.j.lease_from_paid(self.k,ticket+':PAID'))
  self.c.execute("UPDATE l_inbox SET state='READY' WHERE id=?",(rid,));return True
 def repair_step(self):
  job=get(self.c,'job');r=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone()
  stage=r['stage'];data=json.loads(r['data']);evidence=data['evidence']
  def save(next_stage):
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(next_stage,js(data),job))
   record(self.c,'REPAIR_STEP',{'job':job,'from':stage,'to':next_stage,'evidence_count':len(evidence),'implementation':'C6M_HOOK'})
  if stage=='SOURCE':
   # Search inside currently declared parent classes, without asking old H
   # to approve a source; otherwise a new relation can never be discovered.
   trial=data['source_trials'];used={key(p) for p,y in self.obs(evidence)}
   if trial==0:q=data['reference']
   else:q=next((p for p in self.points(data['reference'],True) if key(p) not in used),None)
   if q is None or trial>=64:
    data['off_reason']='NO_PHYSICAL_CONTRAST_WITHIN_CURRENT_SOURCE_SCOPE';save('OFF');return
   id=job+':SOURCE:'+str(trial);y,bs=self.snapshot(id,q,job+':SRC:'+str(trial))
   evidence.append(id);data['source_trials']+=1
   if y==data['e2_label']:save('SOURCE');return
   data['source']={'id':id,'coord':q,'label':y,'bridge':bs};save('BUILD');return
  if stage=='OFF':
   if not data.get('models') and data.get('source') and not data.get('expanded'):
    # Do not resurrect a falsified family. A new grammar is a separate record.
    oldrev=data['old_revision'];old=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(oldrev,)).fetchone()[0])
    self.mark(job,'LEGACY_H_EMPTY',{'evidence':evidence,'delta_fields':data['delta_fields'],'prior_revision':oldrev,'survivors':0})
    new,derivation=expand(self.obs(evidence),old,data['delta_fields'])
    data['expanded']=True;data['legacy_empty_evidence']=list(evidence);data['models']=new
    data['expanded_initial_models']=new;data['expanded_derivation']=derivation;data['expanded_h_counts']=[len(new)]
    data['expanded_probes']=0;data['validations']={}
    self.c.execute('INSERT INTO m_languages VALUES(?,?,?,?,?,?,?)',(job,'C6L_OLD_PLUS_C6G_FINITE',js(derivation['fields']),js(derivation),js(new),'CANDIDATE' if new else 'EMPTY',js(evidence)))
    self.mark(job,'LANGUAGE_CONSTRUCTED',{'candidate_count':len(new),'fields':derivation['fields'],'models_sha':dg(new),'evidence':evidence})
    # Subsets already attempted by the inherited engine are never recharged.
    allm=subsets(data['delta_fields']);done={r[0] for r in self.c.execute('SELECT mask FROM l_subsets WHERE job=?',(job,))}
    data['remaining']=[m for m in allm if js(m) not in done]
    save('SUBSETS' if new else 'OFF');self.pause('LANGUAGE_EXPANDED_DURABLE',{'job':job,'models_sha':dg(new),'models':len(new)});return
   if not data.get('models') and data.get('expanded'):
    # A proved language failure is data, never permission to re-use a result.
    self.c.execute("UPDATE m_languages SET state='EXHAUSTED' WHERE job=?",(job,))
    data['off_reason']='DECLARED_LINEAR_VOCABULARY_EXHAUSTED'
    self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=?",(data['old_revision'],))
    self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
    self.mark(job,'LANGUAGE_EXHAUSTED',{'evidence':evidence,'zero_models':True,'no_reactivation':True})
    save('OFF')
   return super().repair_step()
  if not data.get('expanded'):return super().repair_step()
  if stage=='SUBSETS':
   if not data['remaining']:save('REFINE');return
   ranks=[]
   for mask in data['remaining']:
    q=intervene(data['source']['coord'],data['e2'],mask);yes=sum(agreement([h],q)=='ALLOW' for h in data['models']);no=len(data['models'])-yes
    ranks.append((-min(yes,no),-yes*no,len(mask),tuple(mask),q))
   chosen=min(ranks);mask=list(chosen[3]);q=chosen[4]
   suffix=''.join('1' if f in mask else '0' for f in data['delta_fields']);id=job+':DELTA:'+suffix
   b=self.bridge(data['source']['bridge']);y=self.paid(id,q,'DELTA_SUBSET',b)
   self.c.execute('INSERT INTO l_subsets VALUES(?,?,?,?,?)',(job,js(mask),id,js(q),js(b.entries[-1])))
   evidence.append(id);data['remaining'].remove(mask);before=len(data['models']);data['models']=fit(data['models'],[(q,y)])
   if len(data['models'])!=before:data['expanded_h_counts'].append(len(data['models']))
   save('SUBSETS' if data['models'] else 'OFF');return
  if stage=='REFINE':
   q=choose(data['models'],self.obs(evidence),self.points(data['source']['coord']))
   if q is None:save('VALIDATE');return
   if data['expanded_probes']>=32:data['off_reason']='ADAPTIVE_BUDGET';save('OFF');return
   id=job+':M_ADAPT:'+str(data['expanded_probes']);data['expanded_probes']+=1
   b=self.bridge(data['source']['bridge']);y=self.paid(id,q,'DELTA_SUBSET',b) if q!=data['source']['coord'] else self.paid(id,q,'FULL')
   evidence.append(id);before=len(data['models']);data['models']=fit(data['models'],[(q,y)])
   if len(data['models'])!=before:data['expanded_h_counts'].append(len(data['models']))
   save('REFINE' if data['models'] else 'OFF');return
  if stage=='VALIDATE':
   desired=next((label for label in ('ALLOW','DENY') if label not in data['validations']),None)
   if desired is None:save('PUBLISH');return
   seen={key(p) for p,y in self.obs(evidence)}
   candidates=[q for q in self.points(data['source']['coord']) if agreement(data['models'],q)==desired]
   q=next((q for q in candidates if key(q) not in seen),candidates[0] if candidates else None)
   if q is None:data['off_reason']='NO_VALIDATION_POINT';save('OFF');return
   id=job+':M_VALIDATE:'+desired;actual=self.paid(id,q,'PROSPECTIVE_VALIDATION');evidence.append(id)
   if actual!=desired:
    data['models']=fit(data['models'],[(q,actual)]);data['expanded_h_counts'].append(len(data['models']));data['validations']={};save('REFINE' if data['models'] else 'OFF');return
   data['validations'][desired]={'id':id,'coord':q};save('VALIDATE');return
  if stage=='PUBLISH':
   generations={json.loads(self.c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone()[0])['join_receipt']['phase'] for id in evidence}
   require(len(generations)==1,'C6M_GENERATION_CHANGED_DURING_REPAIR')
   rev=data['old_revision']+1;already=self.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()
   if already:require(already['models']==js(data['models']) and already['evidence']==js(evidence),'C6M_REOPEN_PUBLISH_CONFLICT')
   else:self.k.publish(self.j,rev,data['models'],evidence,parent=data['old_revision'])
   data['revision']=rev;save('CERTIFY');return
  if stage=='CERTIFY':
   self.j.bind_signed(self.k,data['validations']['ALLOW']['id'])
   for label in ('ALLOW','DENY'):
    src=data['validations'][label];box=scoped_region(self.j,data['models'],src['coord'],label)
    cid='C6D:JOINT:'+str(data['revision'])+':'+label
    if not self.c.execute('SELECT 1 FROM certificates WHERE id=?',(cid,)).fetchone():self.k.certify(self.j,data['revision'],box,label,src['id'])
   put(self.c,'reference',data['validations']['ALLOW']['coord'])
   q=next(q for q in self.points(data['validations']['ALLOW']['coord']) if agreement(data['models'],q)=='ALLOW')
   put(self.c,'canary',q);put(self.c,'revision',data['revision']);put(self.c,'mode','READY')
   self.c.execute("UPDATE l_inbox SET state=? WHERE id=?",(data.get('resume_state','NEW'),data['request']))
   self.c.execute("UPDATE m_languages SET state='RECOVERED' WHERE job=?",(job,))
   self.mark(job,'CAPABILITY_REGAINED',{'revision':data['revision'],'h_count':len(data['models']),'language':'LINEAR_THREE_FIELD','legacy_failure_preserved':True})
   save('DONE');return
  require(False,'C6M_UNKNOWN_EXPANDED_STAGE_'+stage)

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['SUBSET_DURABLE','REMOTE_COMMIT','LANGUAGE_EXPANDED_DURABLE','ACK_BEFORE_POST'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain(max_steps=600)
 finally:c.close()
if __name__=='__main__':main()
