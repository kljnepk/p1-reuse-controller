"""Persistent P1 controller; decisions depend on observations, not harness phase.
AS_FILED bounded reference integration: E1 checkpoints, actual diagnostic use,
automatic Delta/subsets, H, validation, local repair, source Ychild and origin.
"""
from __future__ import annotations
import argparse,itertools,json,os,time,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event,txn
from GRAMMAR_C6G import old_models,fit,synth,agreement,choose,domain as probe_domain,key as pointkey
from RUNTIME_C6L import DurableKernel,EpisodeBridge,ProofJoin,attach,get,put,record,save_runtime
from NET_GUARD_C6G import enable as connection_guard

FIELDS=(('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved'))

def delta(a,b):return [d+'.'+f for d,f in FIELDS if a[d][f]!=b[d][f]]
def intervene(source,target,mask):
 q=json.loads(js(source))
 for name in mask:
  d,f=name.split('.');q[d][f]=target[d][f]
 return q

def subsets(fields,limit=15):
 allm=[list(m) for n in range(1,len(fields)+1) for m in itertools.combinations(fields,n)]
 return allm if len(allm)<=limit else allm[:limit]

def select_subset(models,source,target,masks):
 candidates=[]
 for m in masks:
  q=intervene(source,target,m);yes=sum(agreement([h],q)=='ALLOW' for h in models);no=len(models)-yes
  candidates.append((-min(yes,no),-yes*no,len(m),tuple(m),q))
 chosen=min(candidates)
 return list(chosen[3]),chosen[4]

def region(adapter,models,anchor,label):
 # Search a declared finite rectangle within the parents' currently certified domain.
 b={'graph':{k:[anchor['graph'][k]]*2 for k in ('balance','credit','amount')},
    'sql':{k:[anchor['sql'][k]]*2 for k in ('stock','reserved','locked','requested')}}
 b['graph']['vip']=True
 for d,k,lo,hi in [('graph','balance',68,69),('sql','stock',14,15),('sql','reserved',1,2),('graph','credit',28,29),('sql','locked',0,1)]:
  proposed=json.loads(js(b));proposed[d][k]=[lo,hi]
  if adapter._active_parent(proposed) and all(adapter.consensus(models,p)==label for p in adapter.box_points(proposed)):
   b=proposed
 require(adapter._active_parent(b),'C6L_NO_SCOPED_PROOF_REGION')
 return b

def anchor_candidates():
 for credit in (28,29):
  for locked in (0,1):
   yield {'graph':{'balance':68,'credit':credit,'amount':28,'vip':True},'sql':{'stock':14,'reserved':1,'locked':locked,'requested':5}}

def generation_compatible(lease,proof,epoch):
 return (type(lease) is dict and type(proof) is dict and
  lease.get('epoch')==proof.get('epoch')==epoch and
  type(lease.get('phase')) is int and type(proof.get('phase')) is int and
  lease['phase']==proof['phase'])

def require_certain_io(c):
 uncertain=c.execute("SELECT id FROM l_io WHERE state='STARTED'").fetchall()
 require(not uncertain,'C6L_UNCERTAIN_PAID_ACTION_NO_AUTOMATIC_REPLAY')

class Controller:
 def __init__(self,code,work,fault=None):
  self.code=Path(code);self.work=Path(work);self.k=DurableKernel(self.work/'MACHINE.sqlite');self.c=self.k.c
  require_certain_io(self.c)
  transport=self.work/'TRANSPORT'/('PID_'+str(os.getpid()));transport.mkdir(parents=True,exist_ok=False)
  connection_guard(transport)
  self.g,self.s,self.j=attach(code,work,self.k);self.fault=fault
  require_certain_io(self.c)
  # Restart must not reinitialize authority or epochs.
  self.c.execute('INSERT INTO l_boots(pid,state_sha) VALUES(?,?)',(os.getpid(),dg([list(r) for r in self.c.execute('SELECT key,value FROM l_state ORDER BY key')])))
  record(self.c,'CONTROLLER_ATTACHED',{'pid':os.getpid(),'graph_epoch':self.g.epoch,'sql_epoch':self.s.epoch,'join_epoch':self.j.epoch})
 def close(self):self.k.close()
 def pause(self,where,body):
  if self.fault==where:
   p=self.work/('FAULT_'+where+'.json')
   prefix=[list(r) for r in self.c.execute('SELECT * FROM events ORDER BY seq')]
   temp=p.with_name(p.name+'.new')
   with temp.open('x') as f:f.write(js({'pid':os.getpid(),'where':where,'events_count':len(prefix),'events_digest':dg(prefix),**body})+'\n');f.flush();os.fsync(f.fileno())
   os.replace(temp,p)
   while True:time.sleep(.1)
 def paid(self,id,q,mode='FULL',bridge=None):
  existing=self.c.execute('SELECT * FROM paid WHERE id=?',(id,)).fetchone()
  if existing:
   require(existing['coord']==js(q),'C6L_PAID_ID_CONFLICT');return existing['label']
  require(not self.c.execute('SELECT 1 FROM l_io WHERE id=?',(id,)).fetchone(),'C6L_INDETERMINATE_ORIGIN')
  self.c.execute('INSERT INTO l_io VALUES(?,?,?)',(id,'STARTED',mode))
  a=bridge if bridge else self.j
  label=self.k.paid(a,id,q,mode,'C6H:JOIN:E1' if mode=='DELTA_SUBSET' else None)
  save_runtime(self.work,self.g,self.s,self.j)
  if bridge:
   put(self.c,'last_bridge',{'tag':bridge.tag,'src':bridge.src,'entries':bridge.entries})
  self.c.execute("UPDATE l_io SET state='RECORDED' WHERE id=?",(id,))
  return label
 def obs(self,ids):
  rows=[self.c.execute("SELECT coord,label FROM paid WHERE id=? AND domain='JOINT'",(i,)).fetchone() for i in ids]
  require(all(rows),'C6L_PAID_EVIDENCE_MISSING');return [(json.loads(r['coord']),r['label']) for r in rows]
 def bridge(self,data):
  b=EpisodeBridge(self.j,self.g,self.s,self.code,self.work,data['tag']);b.src=data['src'];b.entries=data['entries'];return b
 def snapshot(self,id,q,tag):
  b=EpisodeBridge(self.j,self.g,self.s,self.code,self.work,tag)
  y=self.paid(id,q,'C6L_SOURCE',b)
  return y,get(self.c,'last_bridge')
 def init(self):
  if get(self.c,'initialized'):return
  contract=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
  e1=contract['e1'];neg=contract['seed_negative']
  yn=self.paid('C6L:INITIAL:NEG',neg,'INITIAL')
  y1,bridge=self.snapshot('C6L:INITIAL:E1',e1,'C6L:INITIAL')
  models=fit(old_models(),[(neg,yn),(e1,y1)])
  require(models,'C6L_INITIAL_H_EMPTY');self.j.bind_signed(self.k,'C6L:INITIAL:E1')
  self.k.publish(self.j,1,models,['C6L:INITIAL:NEG','C6L:INITIAL:E1'])
  # Initial positive source is both E1 and a physically paid anchor.
  box=region(self.j,models,e1,y1);self.k.certify(self.j,1,box,y1,'C6L:INITIAL:E1')
  put(self.c,'reference',e1);put(self.c,'canary',contract['initial_monitor']);put(self.c,'revision',1)
  put(self.c,'mode','READY');put(self.c,'initialized',True);put(self.c,'initial_bridge',bridge)
  record(self.c,'INITIALIZED',{'H':len(models),'revision':1,'source':'C6L:INITIAL:E1'})
 def _fresh_monitor(self,row):
  rid=row['id'];rev=get(self.c,'revision');q=get(self.c,'canary');n=row['attempt']+1
  ticket=rid+':MON:'+str(n);self.c.execute('UPDATE l_inbox SET attempt=? WHERE id=?',(n,rid))
  models=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0])
  expected=agreement(models,q);require(expected in ('ALLOW','DENY'),'C6L_MONITOR_AMBIGUOUS')
  # Real isolated consumed result, before its later physical reference is known.
  self.c.execute('INSERT INTO l_diagnostic VALUES(?,?,?,?,?)',(ticket,expected,js(q),None,0))
  event(self.c,'JOINT','C6L_DIAGNOSTIC_CONSUMED',{'ticket':ticket,'expected':expected,'q':q,'production':False})
  self.k.guard.arm(ticket,rev,expected,'CONTROLLER_CHOSEN_MONITOR')
  y=self.paid(ticket+':PAID',q,'GUARD_CANARY');status=self.k.guard.observe(ticket+':PAID')
  self.c.execute('UPDATE l_diagnostic SET actual=? WHERE id=?',(y,ticket))
  if status=='MISMATCH':
   self.trigger_repair(rid,ticket,q,y,expected,ticket+':PAID','NEW')
   return False
  lease=self.j.lease_from_paid(self.k,ticket+':PAID')
  put(self.c,'latest_lease',lease)
  self.c.execute("UPDATE l_inbox SET state='READY' WHERE id=?",(rid,))
  return True
 def trigger_repair(self,rid,ticket,q,y,expected,physical_id,resume_state):
  self.k.guard.quarantine('OBSERVED_CONTRADICTION_NO_ADMIN_INPUT')
  job='REPAIR:'+str(self.c.execute('SELECT count(*) FROM l_repairs').fetchone()[0]+1)
  data={'tag':job,'request':rid,'resume_state':resume_state,'e2':q,'e2_id':physical_id,'e2_label':y,'old_revision':get(self.c,'revision'),
     'reference':get(self.c,'reference'),'source_trials':0,'evidence':[physical_id],
     'models':[],'model_counts':[],'source':None,'remaining':[],'validations':{},'probes':0}
  self.c.execute('INSERT INTO l_repairs VALUES(?,?,?)',(job,'SOURCE',js(data)))
  self.c.execute("UPDATE l_inbox SET state='WAIT_REPAIR' WHERE id=?",(rid,));put(self.c,'mode','REPAIR');put(self.c,'job',job)
  record(self.c,'REPAIR_TRIGGERED',{'job':job,'ticket':ticket,'observed':y,'expected':expected,'resume_state':resume_state})
 def repair_step(self):
  job=get(self.c,'job');r=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone()
  stage=r['stage'];data=json.loads(r['data']);evidence=data['evidence']
  def save(next_stage):
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(next_stage,js(data),job))
   record(self.c,'REPAIR_STEP',{'job':job,'from':stage,'to':next_stage,'evidence_count':len(data['evidence'])})
  if stage=='SOURCE':
   trial=data['source_trials'];q=data['reference'] if trial==0 else None
   if q is None:
    old=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(data['old_revision'],)).fetchone()[0])
    seen={js(p) for p,y in self.obs(evidence)}
    q=next((p for p in probe_domain() if js(p) not in seen and agreement(old,p)=='ALLOW'),None)
   if q is None or trial>=16:
    data['off_reason']='NO_CONTRAST_SOURCE';save('OFF');return
   id=job+':SOURCE:'+str(trial);y,bs=self.snapshot(id,q,job+':SRC:'+str(trial))
   evidence.append(id);data['source_trials']+=1
   if y==data['e2_label']:save('SOURCE');return
   data['source']={'id':id,'coord':q,'label':y,'bridge':bs};save('BUILD');return
  if stage=='BUILD':
   source=data['source'];obs=self.obs(evidence);models=fit(old_models(),obs)
   deriv={'method':'SOURCE_FINITE_H'}
   if not models:models,deriv=synth(obs)
   data['models']=models;data['derivation']=deriv;data['model_counts']=[len(models)]
   fields=delta(source['coord'],data['e2']);data['delta_fields']=fields;data['remaining']=subsets(fields)
   data['total_nonempty']=2**len(fields)-1;data['subset_budget_exhaustive']=len(data['remaining'])==data['total_nonempty']
   if not models:save('OFF');return
   save('SUBSETS');return
  if stage=='SUBSETS':
   models=data['models']
   if not data['remaining']:save('REFINE');return
   mask,q=select_subset(models,data['source']['coord'],data['e2'],data['remaining'])
   mid=''.join('1' if f in mask else '0' for f in data['delta_fields']);id=job+':DELTA:'+mid
   bridge=self.bridge(data['source']['bridge']);y=self.paid(id,q,'DELTA_SUBSET',bridge)
   item=bridge.entries[-1]
   self.c.execute('INSERT INTO l_subsets VALUES(?,?,?,?,?)',(job,js(mask),id,js(q),js(item)))
   evidence.append(id);data['remaining'].remove(mask);data['models']=fit(models,[(q,y)])
   if len(data['models'])!=len(models):data['model_counts'].append(len(data['models']))
   save('SUBSETS' if data['models'] else 'OFF')
   if self.c.execute('SELECT count(*) FROM l_subsets').fetchone()[0]==1:self.pause('SUBSET_DURABLE',{'job':job,'paid_id':id})
   return
  if stage=='REFINE':
   q=choose(data['models'],self.obs(evidence))
   if q is None:save('VALIDATE');return
   if data['probes']>=16:save('OFF');return
   id=job+':ADAPT:'+str(data['probes']);data['probes']+=1
   b=self.bridge(data['source']['bridge'])
   y=self.paid(id,q,'DELTA_SUBSET',b) if q!=data['source']['coord'] else self.paid(id,q,'FULL')
   evidence.append(id);before=len(data['models']);data['models']=fit(data['models'],[(q,y)])
   if len(data['models'])!=before:data['model_counts'].append(len(data['models']))
   save('REFINE' if data['models'] else 'OFF');return
  if stage=='VALIDATE':
   wanted=next((label for label in ('ALLOW','DENY') if label not in data['validations']),None)
   if wanted is None:save('PUBLISH');return
   # New validation is required even if the same coordinate was used by discovery.
   q=next((q for q in anchor_candidates() if agreement(data['models'],q)==wanted),None)
   if q is None:save('OFF');return
   id=job+':VALIDATE:'+wanted;actual=self.paid(id,q,'PROSPECTIVE_VALIDATION');evidence.append(id)
   if actual!=wanted:
    data['models']=fit(data['models'],[(q,actual)]);data['validations']={};save('REFINE' if data['models'] else 'OFF');return
   data['validations'][wanted]={'id':id,'coord':q};save('VALIDATE');return
  if stage=='PUBLISH':
   current_generation={json.loads(self.c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone()[0])['join_receipt']['phase'] for id in evidence}
   require(len(current_generation)==1,'C6L_GENERATION_CHANGED_DURING_REPAIR_STOP')
   rev=data['old_revision']+1;newrow=self.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()
   if not newrow:self.k.publish(self.j,rev,data['models'],evidence,parent=data['old_revision'])
   else:require(newrow['models']==js(data['models']) and newrow['evidence']==js(evidence),'C6L_RECOVERY_PUBLICATION_CONFLICT')
   data['revision']=rev;save('CERTIFY');return
  if stage=='CERTIFY':
   self.j.bind_signed(self.k,data['validations']['ALLOW']['id'])
   for lab in ('ALLOW','DENY'):
    source=data['validations'][lab];box=region(self.j,data['models'],source['coord'],lab)
    cid='C6D:JOINT:'+str(data['revision'])+':'+lab
    if not self.c.execute('SELECT 1 FROM certificates WHERE id=?',(cid,)).fetchone():
     self.k.certify(self.j,data['revision'],box,lab,source['id'])
   put(self.c,'reference',data['validations']['ALLOW']['coord'])
   canary=next(q for q in probe_domain() if agreement(data['models'],q)=='ALLOW')
   put(self.c,'canary',canary);put(self.c,'revision',data['revision']);put(self.c,'mode','READY')
   self.c.execute("UPDATE l_inbox SET state=? WHERE id=?",(data.get('resume_state','NEW'),data['request']));save('DONE');return
  if stage=='OFF':
   put(self.c,'mode','SAFE_FALLBACK');self.c.execute("UPDATE l_inbox SET state=? WHERE id=?",('DONE' if data.get('resume_state')=='DONE' else 'FALLBACK',data['request']))
   save('OFF_FINAL');return
  require(False,'C6L_UNKNOWN_REPAIR_STAGE_'+stage)
 def ack(self,id,payload,reply):
  r=self.c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
  oid=self.c.execute('SELECT request_id FROM l_outbox WHERE id=?',(id,)).fetchone()[0]
  require(r and reply['status']=='COMMITTED' and all(reply[k]==payload[k] for k in ('id','coord','label','cert_sha','source_sha')) and reply['lease_sha']==dg(payload['lease']),'C6L_REMOTE_RECEIPT_BIND')
  # This records a PAST physical remote effect, not a new authorization.
  def f():
   receipt=dg({'id':id,'domain':'JOINT','revision':r['revision'],'epoch':r['epoch'],'label':r['label'],'coord':json.loads(r['coord']),'cert':r['certificate']})
   existing=self.c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
   if existing:require(existing['receipt_sha']==receipt,'C6L_RECONCILE_CONFLICT')
   else:
    self.c.execute('INSERT INTO receiver VALUES(?,?,?,?)',(id,'JOINT',r['label'],receipt))
    event(self.c,'JOINT','DURABLE_ACK',{'id':id,'receipt_sha':receipt})
   self.c.execute("UPDATE issues SET status='ACKED' WHERE id=?",(id,))
   self.c.execute("UPDATE l_outbox SET state='ACKED',response=? WHERE id=?",(js(reply),id))
   self.c.execute("UPDATE l_inbox SET state='POST',result=? WHERE id=?",(js({'mode':'YCHILD_REUSE','label':r['label'],'effect_id':id}),oid))
   record(self.c,'ACK_RECONCILED' if reply.get('reconciled') else 'ACK_COMMITTED',{'id':id,'generation':reply['phase']})
  txn(self.c,f)
 def send_outbox(self,row):
  payload=json.loads(row['payload']);id=row['id']
  status,reply,_=self.j.remote_commit(payload['id'],payload['coord'],payload['label'],payload['cert_sha'],payload['source_sha'],payload['lease'])
  if status==200:
   self.pause('REMOTE_COMMIT',{'id':id,'remote_receipt_sha':dg(reply)})
   self.ack(id,payload,reply)
  else:
   require(status==409 and reply['status']=='DENIED_STALE_GENERATION','C6L_AMBIGUOUS_REMOTE_NO_RETRY')
   self.c.execute("UPDATE l_outbox SET state='DENIED',response=? WHERE id=?",(js(reply),id))
   self.c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(id,))
   self.c.execute("UPDATE l_inbox SET state='NEW' WHERE id=?",(row['request_id'],))
   record(self.c,'STALE_REMOTE_DENIAL',{'id':id,'reply':reply})
 def request_step(self,row):
  id=row['id'];q=json.loads(row['coord']);state=row['state']
  if state=='NEW':
   if not self.j.valid(q):
    self.c.execute("UPDATE l_inbox SET state='REJECTED',result=? WHERE id=?",(js({'reason':'SCHEMA_OR_G1'}),id));record(self.c,'REQUEST_REJECTED',{'id':id});return
   if get(self.c,'mode')=='SAFE_FALLBACK':self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(id,));return
   self._fresh_monitor(row);return
  if state=='READY':
   rev=get(self.c,'revision');available=list(self.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=? AND status='ACTIVE' ORDER BY label",(rev,)))
   cert=next((c for c in available if self.j.contains(q,json.loads(c['box']))),None)
   if cert is None or self.c.execute("SELECT 1 FROM paid WHERE domain='JOINT' AND coord=?",(js(q),)).fetchone():
    self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(id,));return
   lease=get(self.c,'latest_lease');proof=json.loads(cert['proof'])
   if not generation_compatible(lease,proof,self.j.epoch):
    # A canary may still agree after a generation change. Its new lease must
    # never be combined with a proof about the old contract.
    def fence():
     self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
     self.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND status='PENDING'")
     put(self.c,'mode','SAFE_FALLBACK')
     self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(id,))
     record(self.c,'PROOF_GENERATION_MISMATCH',{'id':id,'proof_generation':proof.get('phase'),'lease_generation':lease.get('phase')})
    txn(self.c,fence);return
   source=self.c.execute('SELECT * FROM paid WHERE id=?',(cert['source'],)).fetchone();require(source and source['coord']!=js(q),'C6L_SOURCE_RESULT_NOT_NOVEL')
   effect_id=id if not self.c.execute('SELECT 1 FROM issues WHERE id=?',(id,)).fetchone() else id+':RETRY:'+str(row['attempt'])
   self.k.cross_issue(self.j,effect_id,q,rev,cert['id'])
   payload={'id':effect_id,'coord':q,'label':source['label'],'cert_sha':dg(json.loads(cert['proof'])),'source_sha':source['receipt_sha'],'lease':get(self.c,'latest_lease')}
   self.c.execute('INSERT INTO l_outbox VALUES(?,?,?,?,?,?,?)',(effect_id,id,'INTENT',js(payload),None,rev,source['id']))
   self.c.execute("UPDATE l_inbox SET state='OUTBOX' WHERE id=?",(id,));record(self.c,'YCHILD_SELECTED',{'id':id,'source':source['id'],'source_sha':source['receipt_sha'],'certificate':cert['id']});return
  if state=='OUTBOX':self.send_outbox(self.c.execute("SELECT * FROM l_outbox WHERE request_id=? AND state='INTENT' ORDER BY rowid DESC LIMIT 1",(id,)).fetchone());return
  if state=='POST':
   expected=json.loads(row['result'])['label'];ticket=id+':POST_MONITOR'
   self.k.guard.arm(ticket,get(self.c,'revision'),expected,'POST_ACK_REVALIDATION')
   y=self.paid(id+':POST',q,'AFTER_DURABLE_EFFECT');status=self.k.guard.observe(id+':POST')
   record(self.c,'POST_RESULT',{'id':id,'label':y,'expected':expected,'match':y==expected})
   if status=='MISMATCH':
    # Historical ACK stays true; only future reuse is blocked, then repaired.
    self.trigger_repair(id,ticket,q,y,expected,id+':POST','DONE');return
   self.c.execute("UPDATE l_inbox SET state='DONE' WHERE id=?",(id,));return
  if state=='FALLBACK':
   y=self.paid(id+':FALLBACK',q,'PAID_FALLBACK')
   self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",(js({'mode':'PHYSICAL_FALLBACK','label':y,'physical_id':id+':FALLBACK'}),id))
   record(self.c,'FALLBACK_RETURNED',{'id':id,'label':y,'new_effect':False});return
  require(False,'C6L_REQUEST_STATE_'+state)
 def drain(self,max_steps=300):
  self.init()
  for _ in range(max_steps):
   out=self.c.execute("SELECT * FROM l_outbox WHERE state IN ('INTENT','REMOTE') ORDER BY rowid LIMIT 1").fetchone()
   if out:self.send_outbox(out);continue
   if get(self.c,'mode')=='REPAIR':self.repair_step();continue
   row=self.c.execute("SELECT * FROM l_inbox WHERE state NOT IN ('DONE','REJECTED') ORDER BY rowid LIMIT 1").fetchone()
   if not row:
    print(js({'status':'C6L_IDLE','pid':os.getpid(),'revision':get(self.c,'revision'),'repairs_completed':self.c.execute("SELECT count(*) FROM l_repairs WHERE stage='DONE'").fetchone()[0]}),flush=True);return
   self.request_step(row)
  require(False,'C6L_STEP_BUDGET_EXHAUSTED')

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['SUBSET_DURABLE','REMOTE_COMMIT'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
if __name__=='__main__':main()
