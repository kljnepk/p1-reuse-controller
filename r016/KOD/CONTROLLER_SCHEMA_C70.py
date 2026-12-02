"""Schema-native P1 repair, retaining the executed durable scheduling/delivery core.
Inherited unchanged: C6U drain and dispatch; C6M/C6L acknowledgement and postcheck;
DurableKernel, LifecycleGuard, physical-source receiver and finite C6Z synthesis.
No graph/sql field translation and no target policy input.
"""
import fcntl,itertools,json,os,sys
import VALIDATION_R011 as sampling
from pathlib import Path
from CONTROLLER_C6U import Controller as DurableController
from CONTROLLER_C6L import Controller as Routing
from CONTROLLER_C6Y import OracleCallGuard
from KERNEL_C6D import require,js,dg,sha,event,txn
from RUNTIME_C6L import DurableKernel,schema as ledger_schema,get,put,record
from RUNTIME_C6U import LifecycleGuard,schema as queue_schema
from RUNTIME_C70 import Adapter,ParentAuthority,NoCheckpoint
from RELATIONS_C6Z import synthesize,value,g1_ok
from CONSUMER_C6P import consume

class Controller(DurableController):
 def __init__(self,code,work,fault=None):
  self.code=Path(code).resolve();self.work=Path(work).resolve();self.fault=fault;self.owner=(self.work/'CONTROLLER_C6U.lock').open('a+b')
  try:fcntl.flock(self.owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:self.owner.close();raise RuntimeError('STOP_C6U_CONTROLLER_ALREADY_OWNED')
  self.guard_active=True;self.oracle_guard=OracleCallGuard()
  def audit_access(name,args):
   if self.guard_active and name in ('open','sqlite3.connect') and isinstance(args[0],(str,bytes,os.PathLike)):
    path=Path(os.fsdecode(args[0])).resolve()
    if self.work/'PRIVATE' in path.parents or path.name=='PHYSICAL.sqlite':raise RuntimeError('STOP_C70_PRIVATE_WORKER_DATA_READ')
  def guard(frame,what,arg):
   self.oracle_guard(frame,what,arg)
   if what=='call' and frame.f_code.co_filename.rsplit('/',1)[-1]=='SERVICE_C70.py':raise RuntimeError('STOP_C70_PRIVATE_WORKER_CODE_CALL')
  self.profile_guard=guard;sys.addaudithook(audit_access);sys.setprofile(guard)
  try:
   spec=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text());sampling.validate(spec['schema']);fresh=not (self.work/'MACHINE.sqlite').exists();self.k=DurableKernel(self.work/'MACHINE.sqlite',create=fresh);self.c=self.k.c
   if fresh:ledger_schema(self.c);queue_schema(self.c)
   self.c.executescript('CREATE TABLE IF NOT EXISTS c70_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c70_original(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c70_calls(id TEXT PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c70_replays(id TEXT PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c70_initial(id TEXT PRIMARY KEY,coord TEXT,stage TEXT,receipt TEXT,physical_id TEXT);CREATE TABLE IF NOT EXISTS c70_boots(pid INTEGER PRIMARY KEY,state TEXT,source_sha TEXT);')
   source_names=('CONTROLLER_C70.py','CONTROLLER_SCHEMA_C70.py','SCHEMA_C70.py','RUNTIME_C70.py','RELATIONS_C6Z.py','KERNEL_C6D.py','CONTROLLER_C6U.py','RUNTIME_C6U.py','UPGRADE_E1_R008.py','REPAIR_SCOPE_R009.py','UPGRADE_SCOPE_R009.py','AUTHORITY_R010.py','UPGRADE_R010.py','VALIDATION_R011.py','UPGRADE_R011.py')
   binding={'contract':spec,'source_sha256':{n:sha((self.code/n).read_bytes()) for n in source_names}};old=self.c.execute('SELECT * FROM c70_binding WHERE id=1').fetchone()
   def bind():
    if old:
     if old['body']!=js(binding) or old['digest']!=dg(binding):
      from UPGRADE_R011 import upgrade
      upgrade(self.c,self.code,old,binding,self.pause)
    else:self.c.execute('INSERT INTO c70_binding VALUES(1,?,?)',(js(binding),dg(binding)));event(self.c,'JOINT','70_SCHEMA_BOUND',{'digest':dg(binding)})
   txn(self.c,bind);self.spec=spec;self.j=Adapter(self.code,self.work,self.k,spec);self.sc=self.j.schema;self.k.guard=LifecycleGuard(self.k)
   self.c.execute('INSERT INTO c70_boots VALUES(?,?,?)',(os.getpid(),'OPEN',binding['source_sha256']['CONTROLLER_SCHEMA_C70.py']))
  except BaseException:
   self.guard_active=False;sys.setprofile(None);self.owner.close();raise
 def close(self):
  try:
   require(sys.getprofile() is self.profile_guard and self.oracle_guard.blocked_calls==0,'70_ORACLE_GUARD');self.c.execute("UPDATE c70_boots SET state='CLOSED' WHERE pid=?",(os.getpid(),))
  finally:self.guard_active=False;sys.setprofile(None);super().close()
 def paid(self,id,q,mode='FULL',bridge=None):
  old=self.c.execute('SELECT * FROM paid WHERE id=?',(id,)).fetchone()
  if old:require(old['coord']==js(q) and old['mode']==mode and old['receipt_sha']==dg(json.loads(old['receipt'])),'70_PAID_REPLAY_BIND');return old['label']
  self.j.prepare(id,q,mode)
  replay = mode in ('DELTA_SUBSET','ACTIVE_CHECKPOINT')
  if replay and self.fault=='R005_REPLAY_PLANNED':self.pause(self.fault,{'id':id,'mode':mode})
  def persist():
   label=self.k.paid(self.j,id,q,mode)
   if replay and self.fault=='R005_REPLAY_RECEIVED':self.pause(self.fault,{'id':id,'mode':mode})
   return label
  return txn(self.c,persist)
 def points(self,reference=None,representatives=False):return list(self.sc.points(reference or get(self.c,'reference'),representatives))
 def certificate_region(self,job,data,lab):
  return self.sc.region(data['validations'][lab]['coord'],data['models'],lab)
 def init(self):
  if get(self.c,'initialized'):self.j.original();return
  for role in ('A','B','TARGET'):
   domain='JOINT' if role=='TARGET' else 'PREP_'+role
   if not self.c.execute('SELECT 1 FROM epochs WHERE domain=?',(domain,)).fetchone():self.k.epoch(domain,self.j.ready[role]['epoch'],self.j.source_sha)
  ident=self.spec['source_id'];q=self.spec['e1']
  require(self.sc.valid(q) and g1_ok(q,self.sc.g1),'INITIAL_SOURCE_OUTSIDE_G1')
  label=self.paid(ident,q,'ORIGINAL_E1')
  require(label in ('ALLOW','DENY'),'INITIAL_SOURCE_LABEL')
  source=self.c.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone();receipt=json.loads(source['receipt']);body={'id':ident,'coord':q,'label':label,'receipt_sha':source['receipt_sha'],'checkpoints':receipt['join_receipt']['checkpoints']}
  for cp in body['checkpoints']:
   b=cp['body']
   if not self.c.execute('SELECT 1 FROM checkpoints WHERE id=?',(b['id'],)).fetchone():self.k.checkpoint('JOINT',b['id'],ident,b['stage'],self.j.epoch,cp)
  if not self.c.execute('SELECT 1 FROM c70_original').fetchone():
   txn(self.c,lambda:(self.c.execute('INSERT INTO c70_original VALUES(1,?,?)',(js(body),dg(body))),event(self.c,'JOINT','70_ORIGINAL_E1_SEALED',{'id':ident,'digest':dg(body)})))
  self.j.original();callbody=json.loads(self.c.execute('SELECT body FROM c70_calls WHERE id=?',(ident,)).fetchone()[0]);bounds={e['path']:[min(e['values']),max(e['values'])] for e in self.sc.entries}
  for role in ('A','B'):
   a=ParentAuthority(role,self.j);pid=ident+'/PARENT/'+role
   if not self.c.execute('SELECT 1 FROM paid WHERE id=?',(pid,)).fetchone():txn(self.c,lambda:self.k.paid(a,pid,q,'PREPARATION_ANCHOR',callbody['upstream'][role]))
   if not self.c.execute('SELECT 1 FROM family WHERE domain=?',(a.domain,)).fetchone():self.k.publish(a,1,[{'kind':'DECLARED_INPUT_SCHEMA','schema_sha':self.sc.digest}],[pid])
   if not self.c.execute('SELECT 1 FROM certificates WHERE domain=?',(a.domain,)).fetchone():self.k.certify(a,1,bounds,'ALLOW',pid)
  negative=self.spec['seed_negative'];yn=self.paid(ident+'/NEGATIVE',negative,'INITIAL_NEGATIVE');require(yn=='DENY' and not g1_ok(negative,self.sc.g1),'70_INITIAL_G1')
  if not self.c.execute("SELECT 1 FROM family WHERE domain='JOINT'").fetchone():
   model={'kind':'INITIAL_G1','g1':self.sc.g1}
   # Preserve the original serialization of an ALLOW source and its evidence.
   if label=='DENY':model['source_label']=label
   self.k.publish(self.j,1,[model],[ident,ident+'/NEGATIVE'])
  for key,val in [('reference',q),('canary',q),('revision',1),('mode','READY'),('initialized',True)]:put(self.c,key,val)
  event(self.c,'JOINT','70_INITIALIZED',{'source':ident,'g1_sha':dg(self.sc.g1)})
 def _fresh_monitor(self,row):
  ident=row['id'];q=get(self.c,'canary');rev=get(self.c,'revision');models=json.loads(self.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0]);expected=self.sc.consensus(models,q);require(expected in ('ALLOW','DENY'),'70_MONITOR_CONSENSUS');ticket=ident+'/MONITOR';mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
  if mon is None:self.k.guard.arm(ticket,rev,expected,'SCHEMA_NATIVE_CANARY')
  else:self.k.guard.current=ticket
  y=self.paid(ticket+'/PAID',q,'GUARD_CANARY');mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone();status=self.k.guard.observe(ticket+'/PAID') if mon['state']=='AWAITING' else mon['state']
  if status=='MISMATCH':self.trigger_repair(ident,ticket,q,y,expected,ticket+'/PAID','NEW');return False
  require(status=='PASS','70_MONITOR_STATE');put(self.c,'latest_lease',self.j.lease_from_paid(self.k,ticket+'/PAID'));self.c.execute("UPDATE l_inbox SET state='READY' WHERE id=?",(ident,));return True
 def request_step(self,row):
  if get(self.c,'revision')!=1 or get(self.c,'mode')!='READY' or row['state']!='NEW':return Routing.request_step(self,row)
  q=json.loads(row['coord']);ident=row['id'];original=self.j.original()
  if not self.sc.valid(q) or not g1_ok(q,self.sc.g1):self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(ident,));return
  old=self.c.execute('SELECT * FROM c70_initial WHERE id=?',(ident,)).fetchone()
  if old is None:self.c.execute('INSERT INTO c70_initial VALUES(?,?,?,?,?)',(ident,js(q),'INTENT',None,None))
  else:require(old['coord']==js(q),'70_INITIAL_REQUEST_BIND')
  old=self.c.execute('SELECT * FROM c70_initial WHERE id=?',(ident,)).fetchone()
  if old['stage']=='INTENT':
   result=consume(self.work/'INITIAL_DOWNSTREAM.sqlite',ident,original['id'],original['receipt_sha'],q,original['label'])
   txn(self.c,lambda:(self.c.execute("UPDATE c70_initial SET stage='CONSUMED',receipt=? WHERE id=?",(js(result),ident)),event(self.c,'JOINT','70_ORIGINAL_Y1_CONSUMED',{'id':ident,'source':original['id'],'receipt_sha':result['sha256']})))
  ticket=ident+'/REFERENCE';mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone()
  if mon is None:self.k.guard.arm(ticket,1,original['label'],'ORIGINAL_Y1_ALREADY_CONSUMED')
  else:self.k.guard.current=ticket
  pid=ticket+'/PAID';y=self.paid(pid,q,'REFERENCE_E2_AFTER_Y1');mon=self.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(ticket,)).fetchone();status=self.k.guard.observe(pid) if mon['state']=='AWAITING' else mon['state'];self.c.execute('UPDATE c70_initial SET physical_id=? WHERE id=?',(pid,ident))
  if y==original['label']:
   require(status=='PASS','70_MATCH_STATE');self.c.execute("UPDATE c70_initial SET stage='MATCHED' WHERE id=?",(ident,));self.c.execute("UPDATE l_inbox SET state='DONE',result=? WHERE id=?",(js({'mode':'ORIGINAL_Y1_MATCHED','label':y}),ident));return
  require(status=='MISMATCH','70_CONTRADICTION_STATE');self.trigger_repair(ident,ticket,q,y,original['label'],pid,'NEW');self.c.execute("UPDATE c70_initial SET stage='REPAIR_STARTED' WHERE id=?",(ident,))
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data']);stage=row['stage'];evidence=data['evidence']
  def save(next_stage):
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(next_stage,js(data),job));record(self.c,'70_REPAIR_STEP',{'job':job,'from':stage,'to':next_stage,'evidence':len(evidence)})
  def off(reason):data['off_reason']=reason;data['models']=[];save('OFF')
  if stage=='SOURCE':
   if data['old_revision']!=1:off('LATER_REVISION_REPAIR_OUTSIDE_CURRENT_SCHEMA_PROFILE');return
   source=self.j.original();require(source['label']!=data['e2_label'],'70_ORIGINAL_CONTRAST')
   data['source']=source;evidence.append(source['id']);fs=self.sc.delta(source['coord'],data['e2'])
   count=(1 << len(fs))-1
   if count>self.spec['max_subset_budget']:
    data.update(delta_fields=fs,total_nonempty=count,subset_budget_exhaustive=False,remaining=[],off_reason='SUBSET_BUDGET_EXCEEDED')
    save('OFF')
    return
   masks=[list(v) for n in range(1,len(fs)+1) for v in itertools.combinations(fs,n)];data.update(delta_fields=fs,remaining=masks,total_nonempty=len(masks),subset_budget_exhaustive=True);event(self.c,'JOINT','70_REPAIR_USES_ORIGINAL_E1',{'job':job,'source_sha':dg(source),'delta_fields':fs,'new_source_calls':0});save('SUBSETS');return
  if stage=='SUBSETS':
   if not data['remaining']:save('BUILD');return
   mask=data['remaining'][0];q=self.sc.patch(data['source']['coord'],{p:value(data['e2'],p) for p in mask});ident=job+'/SUBSET/'+str(self.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(job,)).fetchone()[0])
   try:y=self.paid(ident,q,'DELTA_SUBSET')
   except NoCheckpoint:off('NO_LEGAL_ORIGINAL_CHECKPOINT');return
   replay=json.loads(self.c.execute('SELECT body FROM c70_replays WHERE id=?',(ident,)).fetchone()[0]);self.c.execute('INSERT INTO l_subsets VALUES(?,?,?,?,?)',(job,js(mask),ident,js(q),js(replay)));evidence.append(ident);data['remaining'].pop(0);save('SUBSETS');self.pause('SUBSET_DURABLE',{'id':ident});return
  if stage=='BUILD':
   try:pairs,meta=synthesize(self.obs(evidence),data['delta_fields'],self.sc.g1,self.spec['max_linear_terms'],self.spec['linear_coefficients'],cap=self.spec['candidate_budget'],max_work=self.spec['linear_search_budget'])
   except ValueError as e:
    if str(e).endswith('BUDGET_EXHAUSTED'):off(str(e));return
    raise
   data['models']=[h for _,h in pairs];data['derivation']=meta;data['model_counts']=[len(pairs)];data['validations']={};event(self.c,'JOINT','70_LANGUAGE_FROM_PHYSICAL_CONTRASTS',{'job':job,'models_sha':dg(data['models']),'evidence':evidence,'count':len(pairs)});save('REFINE' if pairs else 'OFF');
   if not pairs:data['off_reason']='EMPTY_DECLARED_H';save('OFF')
   return
  if stage=='REFINE':
   hs=data['models'];seen={js(q) for q,_ in self.obs(evidence)};options=[]
   for q in self.points(data['source']['coord'],True):
    if js(q) in seen:continue
    yes=sum(self.sc.hypothesis(h,q)=='ALLOW' for h in hs);no=len(hs)-yes
    if yes and no:options.append((-min(yes,no),js(q),q))
   if not options:save('VALIDATE');return
   if data['probes']>=self.spec['max_adaptive_queries']:off('ACTIVE_QUERY_BUDGET_EXHAUSTED');return
   q=min(options)[2];ident=job+'/ACTIVE/'+str(data['probes'])
   try:y=self.paid(ident,q,'ACTIVE_CHECKPOINT')
   except NoCheckpoint:off('NO_LEGAL_ORIGINAL_CHECKPOINT');return
   data['probes']+=1;evidence.append(ident);data['models']=[h for h in hs if self.sc.hypothesis(h,q)==y];data['model_counts'].append(len(data['models']));save('REFINE' if data['models'] else 'OFF');return
  if stage=='VALIDATE':
   done={r[0] for r in self.c.execute('SELECT coord FROM u_checks WHERE job=?',(job,))};q=next((q for q in self.points(data['source']['coord'],True) if js(q) not in done),None)
   if q is not None:
    hs=data['models'];expected=self.sc.consensus(hs,q);require(expected in ('ALLOW','DENY'),'70_GRID_UNANIMITY');ident=job+'/GRID/'+str(len(done));y=self.paid(ident,q,'PROSPECTIVE_GRID_VALIDATION');after=[h for h in hs if self.sc.hypothesis(h,q)==y];self.c.execute('INSERT INTO u_checks VALUES(?,?,?,?,?,?,?)',(ident,job,js(q),expected,y,js(hs),js(after)));evidence.append(ident);data['models']=after
    if y!=expected:data['validations']={}
    save('VALIDATE' if y==expected else ('REFINE' if after else 'OFF'));return
   wanted=next((y for y in ('ALLOW','DENY') if y not in data['validations']),None)
   if wanted:
    q=next(q for q in self.points(data['source']['coord'],True) if self.sc.consensus(data['models'],q)==wanted);ident=job+'/VALIDATE/'+wanted;y=self.paid(ident,q,'PROSPECTIVE_VALIDATION');require(y==wanted,'70_FRESH_VALIDATION');evidence.append(ident);data['validations'][wanted]={'id':ident,'coord':q};save('VALIDATE');return
   save('PUBLISH');return
  if stage=='PUBLISH':
   revision=data['old_revision']+1
   if not self.c.execute("SELECT 1 FROM family WHERE domain='JOINT' AND revision=?",(revision,)).fetchone():self.k.publish(self.j,revision,data['models'],evidence,parent=data['old_revision'])
   data['revision']=revision;save('CERTIFY');return
  if stage=='CERTIFY':
   for lab in ('ALLOW','DENY'):
    anchor=data['validations'][lab];box=self.certificate_region(job,data,lab);cid='C6D:JOINT:'+str(data['revision'])+':'+lab
    if not self.c.execute('SELECT 1 FROM certificates WHERE id=?',(cid,)).fetchone():self.k.certify(self.j,data['revision'],box,lab,anchor['id'])
   put(self.c,'revision',data['revision']);put(self.c,'reference',data['validations']['ALLOW']['coord']);put(self.c,'canary',data['validations']['ALLOW']['coord']);put(self.c,'mode','READY');self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',(data['resume_state'],data['request']));save('DONE');event(self.c,'JOINT','70_SCHEMA_REPAIR_COMPLETED',{'job':job,'revision':data['revision']});return
  if stage=='OFF':
   self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'");self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'");put(self.c,'mode','SAFE_FALLBACK');self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(data['request'],));data.setdefault('off_reason','EMPTY_DECLARED_H');save('OFF_FINAL');event(self.c,'JOINT','70_SAFE_FALLBACK',{'job':job,'reason':data['off_reason']});return
  require(False,'70_REPAIR_STAGE_'+stage)
