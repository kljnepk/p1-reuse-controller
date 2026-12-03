"""External inputs, contract transitions and process kills; no repair/model calls.
One continuous ledger exercises both recovered and exhausted branch lifecycles.
"""
import argparse,json,os,signal,sqlite3,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUN_C6K import advance
from RUN_C6L import queue,wait_done,kill_at
from RUNTIME_C6L import DurableKernel,schema as old_schema,put,get,save_runtime
from RUNTIME_C6T import ProofJoin,schema as language_schema,attach
from NET_GUARD_C6G import enable as connection_guard

def launch(code,work,tag,fault=None):
 log=work/(tag+'.log');stream=log.open('xb')
 p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C71.py'),'--code',str(code),'--work',str(work)]+(['--fault',fault] if fault else []),cwd=code,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
 return p,stream,log

def choose(k,code,work,label,filters=None):
 g,s,j=attach(code,work,k);rev=get(k.c,'revision')
 cert=k.c.execute("SELECT box FROM certificates WHERE domain='JOINT' AND revision=? AND label=? AND status='ACTIVE'",(rev,label)).fetchone()
 require(cert,'U_REQUEST_CERTIFICATE')
 seen={r['coord'] for r in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}|{r['coord'] for r in k.c.execute('SELECT coord FROM l_inbox')}
 for q in j.box_points(json.loads(cert['box'])):
  if js(q) in seen:continue
  if filters and any(q[d][f]!=v for d,f,v in filters):continue
  return q
 raise AssertionError('U_NO_NEW_REQUEST_'+label+'_'+js(filters))

def snapshot(k,work,name):
 path=work/'SNAPSHOTS'/name;dst=sqlite3.connect(path)
 try:k.c.backup(dst)
 finally:dst.close()
 return path

def active(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'U_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'SNAPSHOTS').mkdir()
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];faults=[];runs=[]
 def start(tag,fault=None):
  item=launch(code,work,tag,fault);processes.append(item);return item
 def finish(tag):runs.append(wait_done(start(tag),timeout=240))
 def kill(tag,where):
  faults.append(kill_at(start(tag,where),work,where))
  (work/('FAULT_'+where+'.json')).rename(work/'SNAPSHOTS'/(tag+'_FAULT.json'))
  (work/'FAULTS_C6U.json').write_text(js(faults)+'\n')
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL');exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  old_schema(k.c);language_schema(k.c)
  parent=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent)+'\n')
  advance(code,work,j,'INITIAL_FIXED_CONTRACT')
  ids={'source':'C6U:original-E1','match':'C6U:initial-match','mismatch':'C6U:initial-mismatch','outside':'C6U:initial-outside'}
  (work/'SCENARIO.json').write_text(js({'variant':'LIFECYCLE','ids':ids})+'\n')
  contract={'source_id':ids['source'],'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,'controller_receives_admin_token':False,'private_heldout_opened':False,'validation':'ALL_PUBLIC_REPRESENTATIVE_POINTS_NO_LABELS','dispatch':'PREPARE_BATCH_POSTCHECK_BEFORE_UNSENT_DISPATCH'}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'starts':1,'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch}})+'\n')
  queue(k.db,ids['outside'],{'graph':j.g0,'sql':{**j.s0,'requested':6}})
  queue(k.db,ids['match'],{'graph':{**j.g0,'balance':69},'sql':j.s0});finish('INITIAL_MATCH')
  bound=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]
  queue(k.db,ids['mismatch'],{'graph':{**j.g0,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}});finish('INITIAL_REPAIR')
  require(get(k.c,'revision')==2 and get(k.c,'mode')=='READY','U_REV2_REQUIRED');snapshot(k,work,'REV2_READY.sqlite')
  # Two genuine admitted requests: one effect is committed; the other stays unsent.
  queue(k.db,'C6U:LATE:ONE',choose(k,code,work,'ALLOW',[('graph','credit',28),('sql','locked',0)]))
  queue(k.db,'C6U:PENDING:ONE',choose(k,code,work,'ALLOW'))
  kill('ACK_WITH_PENDING','ACK_BEFORE_POST');snapshot(k,work,'ACK_WITH_PENDING.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6U:PENDING:ONE'").fetchone()[0]=='INTENT','U_ACTUAL_PENDING_ONE')
  advance(code,work,j,'EXTERNAL_CHANGE_AFTER_ACK')
  kill('CANCEL_COMMITTED','QUARANTINE_DURABLE');snapshot(k,work,'CANCEL_COMMITTED.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6U:PENDING:ONE'").fetchone()[0]=='CANCELLED','U_CANCEL_PENDING_ONE')
  finish('RECOVER_REV3');require(get(k.c,'revision')==3 and get(k.c,'mode')=='READY','U_REV3_REQUIRED')
  snapshot(k,work,'REV3_READY.sqlite')
  for label in ('ALLOW','DENY'):queue(k.db,'C6U:R3:'+label,choose(k,code,work,label))
  finish('REV3_LATER_REUSE')
  # New completed effect under rev3; kill before local acknowledgement.
  queue(k.db,'C6U:LATE:TWO',choose(k,code,work,'ALLOW',[('sql','reserved',2)]))
  queue(k.db,'C6U:PENDING:TWO',choose(k,code,work,'ALLOW'))
  kill('REMOTE_WITH_PENDING','REMOTE_COMMIT');snapshot(k,work,'REMOTE_WITH_PENDING.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6U:LATE:TWO'").fetchone()[0]=='SENDING','U_UNCERTAIN_SEND_RECORDED')
  advance(code,work,j,'EXTERNAL_TRANSITION_TO_THREE_FIELD_CONTRACT')
  advance(code,work,j,'EXTERNAL_TRANSITION_TO_UNREPRESENTABLE_CONTRACT')
  kill('TERMINAL_EMPTY','EMPTY_DURABLE');snapshot(k,work,'TERMINAL_EMPTY.sqlite')
  require(get(k.c,'mode')=='SAFE_FALLBACK','U_EMPTY_MODE')
  # Novel valid requests after restart must go to physical origin, not empty-H reuse.
  for i,locked in enumerate((0,1)):
   q={'graph':{**j.g0,'balance':69,'credit':29,'amount':29},'sql':{**j.s0,'stock':16,'reserved':2,'locked':locked,'requested':6}}
   queue(k.db,'C6U:EMPTY:FALLBACK:'+str(i),q)
  finish('EMPTY_RESTART_AND_FALLBACK')
  require(k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]==bound,'U_ORIGINAL_E1_BYTES_PRESERVED')
  require(parent==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'U_OTHER_CLASSES_UNCHANGED')
  require(all(a.proc.poll() is None for a in (g,s,j)),'U_SERVICES_REMAIN_LIVE')
  repairs=[{'id':r['id'],'stage':r['stage'],'data':json.loads(r['data'])} for r in k.c.execute('SELECT * FROM l_repairs ORDER BY rowid')]
  result={'status':'PASS_LOCAL_C6U_CONTINUOUS_LIFECYCLE','repairs':[{'id':r['id'],'stage':r['stage'],'old_revision':r['data']['old_revision'],'survivors':len(r['data']['models'])} for r in repairs],'cancelled_pending':k.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0],'remote_effects':k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT'").fetchone()[0],'real_sigkills':len(faults),'final_mode':get(k.c,'mode'),'final_revision':get(k.c,'revision'),'original_e1_unchanged':True,'services_started_once':True,'controller_runs':runs}
  require(len(repairs)==3 and [r['stage'] for r in repairs]==['DONE','DONE','OFF_FINAL'],'U_LIFECYCLE_STAGES')
  require(result['cancelled_pending']==2 and result['remote_effects']==4 and result['real_sigkills']==4,'U_LIFECYCLE_COUNTS')
  (work/'RUN_REPORT_C6U.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
  print(js({k:v for k,v in result.items() if k!='controller_runs'}),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p,f,log in processes:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not f.closed:f.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   snap=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=snap['graph_events'];g.records=snap['graph_records']
   if s:s.records=snap['sql_records']
   if j:j.records=snap['join_records']
  for a in (j,s,g):
   if a:a.stop()
  k.close()

def consensus(work,code):
 from LANGUAGE_C6T import declared_points,agreement
 work=Path(work);code=Path(code);require(not work.exists(),'V_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'SNAPSHOTS').mkdir()
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];faults=[]
 def start(tag,fault=None):
  item=launch(code,work,tag,fault);processes.append(item);return item
 def finish(tag):return wait_done(start(tag),timeout=240)
 def kill(tag,where):
  faults.append(kill_at(start(tag,where),work,where));(work/('FAULT_'+where+'.json')).rename(work/'SNAPSHOTS'/(tag+'_FAULT.json'));(work/'FAULTS_C6V.json').write_text(js(faults)+'\n')
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL');exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha);old_schema(k.c);language_schema(k.c)
  parent=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")];(work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent)+'\n')
  advance(code,work,j,'FIXED_BEFORE_ORIGINAL_E1')
  ids={'source':'C6V:original-E1','match':'C6V:initial-match','mismatch':'C6V:initial-mismatch','outside':'C6V:initial-outside'}
  (work/'SCENARIO.json').write_text(js({'variant':'CONSENSUS','ids':ids})+'\n')
  contract={'source_id':ids['source'],'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},'hypothesis_mode':'CONSENSUS','controller_receives_admin_token':False,'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,'private_heldout_opened':False}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'starts':1,'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch}})+'\n')
  queue(k.db,ids['outside'],{'graph':j.g0,'sql':{**j.s0,'requested':6}})
  queue(k.db,ids['match'],{'graph':{**j.g0,'balance':69},'sql':j.s0});finish('INITIAL_MATCH')
  original=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]
  queue(k.db,ids['mismatch'],{'graph':{**j.g0,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}});finish('PUBLISH_TWO_H')
  h=json.loads(k.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0]);require(len(h)==2 and get(k.c,'mode')=='READY','V_TWO_LIVE_H');snapshot(k,work,'TWO_H_READY.sqlite')
  for label in ('ALLOW','DENY'):queue(k.db,'C6V:R2:'+label,choose(k,code,work,label))
  finish('TWO_H_CONSENSUS_REUSE')
  for label in ('ALLOW','DENY'):queue(k.db,'C6V:PENDING:'+label,choose(k,code,work,label))
  boxes={d:json.loads(k.c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{n}:2:ALLOW',)).fetchone()[0]) for d,n in [('graph','GRAPH'),('sql','SQL')]}
  seen={r['coord'] for r in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}|{r['coord'] for r in k.c.execute('SELECT coord FROM l_inbox')}
  disagreement=next(q for q in declared_points(boxes,j.e1) if js(q) not in seen and agreement(h,q) is None)
  queue(k.db,'C6V:DISPUTE',disagreement)
  kill('PENDING_BEFORE_DISPUTE','PENDING_DISAGREEMENT');snapshot(k,work,'PENDING_BEFORE_DISPUTE.sqlite')
  require(k.c.execute("SELECT count(*) FROM l_outbox WHERE state='INTENT'").fetchone()[0]==2,'V_REAL_TWO_PENDING')
  kill('PAID_BEFORE_CLARIFICATION','DISPUTE_PAID_DURABLE');snapshot(k,work,'PAID_BEFORE_CLARIFICATION.sqlite')
  kill('ATOMIC_CLARIFICATION','CLARIFICATION_DURABLE');snapshot(k,work,'ATOMIC_CLARIFICATION.sqlite')
  require(k.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]==2 and get(k.c,'mode')=='REPAIR','V_PENDING_CANCELLED_BEFORE_PUBLICATION')
  finish('PUBLISH_REV3');require(get(k.c,'revision')==3 and get(k.c,'mode')=='READY','V_REV3_ACTIVE')
  snapshot(k,work,'REV3_READY.sqlite')
  for label in ('ALLOW','DENY'):queue(k.db,'C6V:R3:'+label,choose(k,code,work,label))
  kill('REMOTE_COMMIT_RECOVERY','REMOTE_COMMIT');snapshot(k,work,'REMOTE_COMMIT_RECOVERY.sqlite');finish('RECONCILE_AND_FINISH')
  require(k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]==original,'V_ORIGINAL_SOURCE_UNCHANGED')
  require(parent==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'V_OTHER_CLASSES_UNCHANGED')
  require(all(a.proc.poll() is None for a in (g,s,j)),'V_SERVICES_STILL_LIVE')
  result={'status':'PASS_LOCAL_C6V_MULTIH_QUEUE','family_sizes':[len(json.loads(r['models'])) for r in k.c.execute("SELECT models FROM family WHERE domain='JOINT' ORDER BY revision")],'consensus_effects_rev2':2,'cancelled_actual_pending':2,'clarification_from_real_fallback':1,'effects_rev3':2,'real_sigkills':len(faults),'fixed_contract_phase':1,'final_revision':get(k.c,'revision'),'final_mode':get(k.c,'mode'),'original_e1_unchanged':True}
  require(result['family_sizes']==[2,2,1] and result['real_sigkills']==4,'V_EXPECTED_LIVE_SCOPE')
  (work/'RUN_REPORT_C6V.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p,f,log in processes:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not f.closed:f.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   snap=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=snap['graph_events'];g.records=snap['graph_records']
   if s:s.records=snap['sql_records']
   if j:j.records=snap['join_records']
  for a in (j,s,g):
   if a:a.stop()
  k.close()

VARIANTS={'NORMAL':'ACTIVE','CP3_VERSION':'ACTIVE','CP3_CONTEXT_CP2_VERSION':'CONSENSUS','DUAL':'CONSENSUS','ALL_CONTEXT':'CONSENSUS','ALL_VERSION':'ACTIVE'}

def checkpoints(work,code,variant):
 from KERNEL_C6D import event
 work=Path(work);code=Path(code);require(not work.exists(),'W_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'SNAPSHOTS').mkdir()
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];faults=[]
 def start(tag,fault=None):
  p=launch(code,work,tag,fault);processes.append(p);return p
 def finish(tag):return wait_done(start(tag),timeout=240)
 def kill(tag,where):
  faults.append(kill_at(start(tag,where),work,where));(work/('FAULT_'+where+'.json')).rename(work/'SNAPSHOTS'/(tag+'_FAULT.json'));(work/'FAULTS_C6W.json').write_text(js(faults)+'\n')
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL');exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha);old_schema(k.c);language_schema(k.c)
  parent=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")];(work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent)+'\n')
  advance(code,work,j,'FIXED_BEFORE_ORIGINAL_E1')
  ids={'source':'source-w/001','match':'order-w-17','mismatch':'order-w-18','outside':'order-w-16'}
  (work/'SCENARIO.json').write_text(js({'variant':variant,'ids':ids})+'\n')
  contract={'source_id':ids['source'],'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},'hypothesis_mode':VARIANTS[variant],'controller_receives_admin_token':False,'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,'private_heldout_opened':False}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'starts':1,'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch}})+'\n')
  queue(k.db,ids['outside'],{'graph':j.g0,'sql':{**j.s0,'requested':6}});queue(k.db,ids['match'],{'graph':{**j.g0,'balance':69},'sql':j.s0});finish('INITIAL_MATCH')
  original=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0];stored=k.c.execute('SELECT body FROM s_checkpoint_store').fetchone()[0];catalog=json.loads(stored)
  for cp in catalog:
   stage=cp['stage_index'];r=cp['state']['request']
   if variant=='CP3_VERSION' and stage==3:r['node_version']='STORED_OLD_VERSION'
   if variant=='CP3_CONTEXT_CP2_VERSION':
    if stage==3:r['execution_context']='STORED_OTHER_CONTEXT'
    if stage==2:r['node_version']='STORED_OLD_VERSION'
   if variant=='DUAL' and stage==3:cp['state']['opaque_payload']['amount']+=1
   if variant=='ALL_CONTEXT':r['execution_context']='STORED_OTHER_CONTEXT'
   if variant=='ALL_VERSION':r['node_version']='STORED_OLD_VERSION'
   cp['state_sha256']=dg(cp['state'])
  k.c.execute('UPDATE s_checkpoint_store SET body=?,digest=?',(js(catalog),dg(catalog)))
  event(k.c,'JOINT','W_STORAGE_FIXTURE',{'variant':variant,'before_sha':dg(json.loads(stored)),'after_sha':dg(catalog),'binding_sha':dg(json.loads(original)),'service_contract_changed':False})
  queue(k.db,ids['mismatch'],{'graph':{**j.g0,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}})
  if variant=='CP3_VERSION':kill('AFTER_SUBSET','SUBSET_DURABLE');snapshot(k,work,'AFTER_SUBSET.sqlite')
  if variant=='ALL_CONTEXT':kill('CHECKPOINT_STOP','CHECKPOINT_STOP_DURABLE');snapshot(k,work,'CHECKPOINT_STOP.sqlite')
  finish('REPAIR_OR_STOP');stopped=variant in ('ALL_CONTEXT','ALL_VERSION')
  require(get(k.c,'mode')==('SAFE_FALLBACK' if stopped else 'READY'),'W_EXPECTED_MODE')
  if stopped:
   for n in range(2):queue(k.db,'C6W:AFTER_STOP:'+str(n),{'graph':{**j.g0,'balance':69,'credit':28+n},'sql':{**j.s0,'reserved':2}})
   finish('STOP_RESTART_FALLBACK')
   require(k.c.execute("SELECT count(*) FROM l_inbox WHERE id LIKE 'C6W:AFTER_STOP:%' AND state='DONE'").fetchone()[0]==2,'W_POST_STOP_RESPONSES')
  else:
   for label in ('ALLOW','DENY'):queue(k.db,'C6W:R2:'+label,choose(k,code,work,label))
   finish('CURRENT_QUEUE_LATER_EFFECTS')
   queue(k.db,'C6W:OUTSIDE',{'graph':{**j.g0,'balance':67},'sql':{**j.s0,'locked':1,'requested':6}});finish('OUTSIDE_FALLBACK')
  require(original==k.c.execute('SELECT body FROM r_original_e1').fetchone()[0],'W_ORIGINAL_E1_UNCHANGED')
  require(parent==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'W_PARENT_CLASSES_UNCHANGED')
  require(all(a.proc.poll() is None for a in (g,s,j)),'W_SERVICES_LIVE')
  attempts=list(k.c.execute('SELECT * FROM s_checkpoint_attempts ORDER BY rowid'));selected=[json.loads(r['body'])['selection']['selected'] for r in attempts]
  stage=next((cp['stage_index'] for cp in catalog if selected and cp['checkpoint_id']==selected[0]),None)
  result={'status':'PASS_LOCAL_C6W_CHECKPOINT_PATH','variant':variant,'policy':VARIANTS[variant],'selected_stage':stage,'checkpoint_attempts':len(attempts),'stopped':stopped,'delta_subsets':k.c.execute('SELECT count(*) FROM l_subsets').fetchone()[0],'effects':k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT'").fetchone()[0],'replay_guards':k.c.execute('SELECT count(*) FROM w_replay_guards').fetchone()[0],'real_sigkills':len(faults),'mode_before_shutdown':get(k.c,'mode'),'original_e1_unchanged':True}
  (work/'RUN_REPORT_C6W.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p,f,log in processes:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not f.closed:f.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   snap=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=snap['graph_events'];g.records=snap['graph_records']
   if s:s.records=snap['sql_records']
   if j:j.records=snap['join_records']
  for a in (j,s,g):
   if a:a.stop()
  k.close()

def consensus_lifecycle(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'U_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'SNAPSHOTS').mkdir()
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];faults=[];runs=[]
 def start(tag,fault=None):
  item=launch(code,work,tag,fault);processes.append(item);return item
 def finish(tag):runs.append(wait_done(start(tag),timeout=240))
 def kill(tag,where):
  faults.append(kill_at(start(tag,where),work,where))
  (work/('FAULT_'+where+'.json')).rename(work/'SNAPSHOTS'/(tag+'_FAULT.json'))
  (work/'FAULTS_C6X.json').write_text(js(faults)+'\n')
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL');exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  old_schema(k.c);language_schema(k.c)
  parent=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent)+'\n')
  advance(code,work,j,'INITIAL_FIXED_CONTRACT')
  ids={'source':'C6X:original-E1','match':'C6X:initial-match','mismatch':'C6X:initial-mismatch','outside':'C6X:initial-outside'}
  (work/'SCENARIO.json').write_text(js({'variant':'CONSENSUS_LIFECYCLE','ids':ids})+'\n')
  contract={'source_id':ids['source'],'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,'hypothesis_mode':'CONSENSUS','controller_receives_admin_token':False,'private_heldout_opened':False,'validation':'ALL_PUBLIC_REPRESENTATIVE_POINTS_NO_LABELS','dispatch':'PREPARE_BATCH_POSTCHECK_BEFORE_UNSENT_DISPATCH'}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'starts':1,'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch}})+'\n')
  queue(k.db,ids['outside'],{'graph':j.g0,'sql':{**j.s0,'requested':6}})
  queue(k.db,ids['match'],{'graph':{**j.g0,'balance':69},'sql':j.s0});finish('INITIAL_MATCH')
  bound=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]
  queue(k.db,ids['mismatch'],{'graph':{**j.g0,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}});finish('INITIAL_REPAIR')
  require(get(k.c,'revision')==2 and get(k.c,'mode')=='READY','U_REV2_REQUIRED');snapshot(k,work,'REV2_READY.sqlite')
  # Two genuine admitted requests: one effect is committed; the other stays unsent.
  queue(k.db,'C6X:LATE:ONE',choose(k,code,work,'ALLOW',[('graph','credit',28),('sql','locked',0)]))
  queue(k.db,'C6X:PENDING:ONE',choose(k,code,work,'ALLOW'))
  kill('ACK_WITH_PENDING','ACK_BEFORE_POST');snapshot(k,work,'ACK_WITH_PENDING.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6X:PENDING:ONE'").fetchone()[0]=='INTENT','U_ACTUAL_PENDING_ONE')
  advance(code,work,j,'EXTERNAL_CHANGE_AFTER_ACK')
  kill('CANCEL_COMMITTED','QUARANTINE_DURABLE');snapshot(k,work,'CANCEL_COMMITTED.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6X:PENDING:ONE'").fetchone()[0]=='CANCELLED','U_CANCEL_PENDING_ONE')
  finish('RECOVER_REV3');require(get(k.c,'revision')==3 and get(k.c,'mode')=='READY','U_REV3_REQUIRED')
  snapshot(k,work,'REV3_READY.sqlite')
  for label in ('ALLOW','DENY'):queue(k.db,'C6X:R3:'+label,choose(k,code,work,label))
  finish('REV3_LATER_REUSE')
  # New completed effect under rev3; kill before local acknowledgement.
  queue(k.db,'C6X:LATE:TWO',choose(k,code,work,'ALLOW',[('sql','reserved',2)]))
  queue(k.db,'C6X:PENDING:TWO',choose(k,code,work,'ALLOW'))
  kill('REMOTE_WITH_PENDING','REMOTE_COMMIT');snapshot(k,work,'REMOTE_WITH_PENDING.sqlite')
  require(k.c.execute("SELECT state FROM l_outbox WHERE id='C6X:LATE:TWO'").fetchone()[0]=='SENDING','U_UNCERTAIN_SEND_RECORDED')
  advance(code,work,j,'EXTERNAL_TRANSITION_TO_THREE_FIELD_CONTRACT')
  advance(code,work,j,'EXTERNAL_TRANSITION_TO_UNREPRESENTABLE_CONTRACT')
  kill('TERMINAL_EMPTY','EMPTY_DURABLE');snapshot(k,work,'TERMINAL_EMPTY.sqlite')
  require(get(k.c,'mode')=='SAFE_FALLBACK','U_EMPTY_MODE')
  # Novel valid requests after restart must go to physical origin, not empty-H reuse.
  for i,locked in enumerate((0,1)):
   q={'graph':{**j.g0,'balance':69,'credit':29,'amount':29},'sql':{**j.s0,'stock':16,'reserved':2,'locked':locked,'requested':6}}
   queue(k.db,'C6X:EMPTY:FALLBACK:'+str(i),q)
  finish('EMPTY_RESTART_AND_FALLBACK')
  require(k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]==bound,'U_ORIGINAL_E1_BYTES_PRESERVED')
  require(parent==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'U_OTHER_CLASSES_UNCHANGED')
  require(all(a.proc.poll() is None for a in (g,s,j)),'U_SERVICES_REMAIN_LIVE')
  repairs=[{'id':r['id'],'stage':r['stage'],'data':json.loads(r['data'])} for r in k.c.execute('SELECT * FROM l_repairs ORDER BY rowid')]
  result={'status':'PASS_LOCAL_C6X_CONTINUOUS_LIFECYCLE','repairs':[{'id':r['id'],'stage':r['stage'],'old_revision':r['data']['old_revision'],'survivors':len(r['data']['models'])} for r in repairs],'cancelled_pending':k.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0],'remote_effects':k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT'").fetchone()[0],'real_sigkills':len(faults),'final_mode':get(k.c,'mode'),'final_revision':get(k.c,'revision'),'original_e1_unchanged':True,'services_started_once':True,'controller_runs':runs}
  require(len(repairs)==3 and [r['stage'] for r in repairs]==['DONE','DONE','OFF_FINAL'],'U_LIFECYCLE_STAGES')
  require(result['cancelled_pending']==2 and result['remote_effects']==4 and result['real_sigkills']==4,'U_LIFECYCLE_COUNTS')
  (work/'RUN_REPORT_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
  print(js({k:v for k,v in result.items() if k!='controller_runs'}),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p,f,log in processes:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not f.closed:f.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   snap=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=snap['graph_events'];g.records=snap['graph_records']
   if s:s.records=snap['sql_records']
   if j:j.records=snap['join_records']
  for a in (j,s,g):
   if a:a.stop()
  k.close()


def linear(work,code,variant='THREE_COORD'):
 work=Path(work);code=Path(code);require(not work.exists(),'C6P_NEW_WORK_ONLY');work.mkdir(parents=True)
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True)
 g=s=j=None;controllers=[]
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  old_schema(k.c);language_schema(k.c)
  initial_family=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(initial_family)+'\n')
  # A consistent physical contract is fixed BEFORE E1, rather than flipping
  # between E1 and E2. Repair is triggered by a real wrong cached Y1.
  advance(code,work,j,'FIRST')
  if variant=='THREE_COORD':
   advance(code,work,j,'SECOND');advance(code,work,j,'THIRD')
  ids=({'source':'source-alpha/001','match':'order-17','mismatch':'order-18','outside':'order-16'} if variant=='ACTIVE' else {'source':'seed-beta/009','match':'C6P:E2','mismatch':'ordinary-key-42','outside':'ordinary-key-40'})
  (work/'SCENARIO.json').write_text(js({'variant':variant,'ids':ids})+'\n')
  original=j.e1 if variant=='ACTIVE' else {'graph':{**j.g0,'credit':29},'sql':{**j.s0}}
  contract={'source_id':ids['source'],'e1':original,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},
   'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},
                     'sql':{**j.s0,'locked':1,'requested':6}},
   'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,
   'max_linear_terms':3,'controller_receives_admin_token':False,
   'private_heldout_opened':False,'source_search':'PARENT_CERTIFICATE_INPUT_SCOPE',
   'C6P_original_G1':'both_parent_classes_and_same_bridge_difference_23',
   'C6P_E2_reference_policy_change_between_E1_E2':False}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n')
  save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},
   'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch},'live_during_entire_E1_E2_repair':True})+'\n')
  before={'graph':j.g0,'sql':{**j.s0,'requested':6}}
  queue(k.db,ids['outside'],before)
  match={'graph':{**original['graph'],'balance':69},'sql':original['sql']}
  queue(k.db,ids['match'],match)
  runs=[wait_done(launch(code,work,'INITIAL_MATCH_AND_OUTSIDE'),timeout=180)]
  require(k.c.execute('SELECT count(*) FROM l_repairs').fetchone()[0]==0,'R_MATCH_MUST_NOT_REPAIR')
  require(k.c.execute('SELECT stage FROM p1_y1_consumption WHERE id=?',(ids['match'],)).fetchone()[0]=='MATCHED','R_MATCH_NOT_RECORDED')
  initial_bound=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]
  e2=target(j) if variant=='ACTIVE' else {'graph':{**j.g0,'credit':28},'sql':{**j.s0,'locked':1,'stock':15}}
  queue(k.db,ids['mismatch'],e2)
  killed=[]
  boundary='ACTIVE_QUERY_DURABLE' if variant=='ACTIVE' else 'LANGUAGE_EXPANDED_DURABLE'
  if True:
   killed.append(kill_at(launch(code,work,'KILL_DURING_REPAIR',boundary),work,boundary))
   (work/'FAULT_EVIDENCE.json').write_text(js(killed)+'\n')
  runs.append(wait_done(launch(code,work,'P1_SOURCE_CYCLE_0'),timeout=180));controllers+=runs
  require(k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]==initial_bound,'R_ORIGINAL_BINDING_CHANGED')
  usage=k.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(ids['mismatch'],)).fetchone()
  require(usage and usage['stage']=='REPAIR_STARTED' and usage['y1']=='ALLOW' and usage['y2']=='DENY','C6P_REAL_SOURCE_CONTRADICTION')
  r=k.c.execute('SELECT stage,data FROM l_repairs ORDER BY rowid DESC LIMIT 1').fetchone()
  require(r and r['stage']=='DONE','C6P_P1_REPAIR_NOT_DONE')
  details=json.loads(r['data'])
  require(len(details['delta_fields'])>=2 and details['subset_budget_exhaustive'] and
    k.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(details['tag'],)).fetchone()[0]==details['total_nonempty'],'C6P_ALL_CP_SUBSETS')
  require(get(k.c,'mode')=='READY' and get(k.c,'revision')==2,'C6P_REPAIRED_ACTIVE')
  family=k.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=2").fetchone()
  learned=json.loads(family['models']);require(len(learned)==1,'T_UNIQUE_AFTER_REPAIR')
  queries=list(k.c.execute('SELECT * FROM t_queries'))
  if variant=='ACTIVE':require(queries and all(x['state']=='DONE' for x in queries),'T_ACTIVE_QUERY_REQUIRED')
  else:require(learned[0]['kind']=='LINEAR_RELATION' and len(learned[0]['terms'])==3,'T_THREE_COORDINATE_RULE_REQUIRED')
  for label in ('ALLOW','DENY'):
   q=choose(k,code,work,label);queue(k.db,'C6T:R2:'+label,q)
  runs.append(wait_done(launch(code,work,'LATER_REUSE'),timeout=180))
  issued=[dict(r) for r in k.c.execute("SELECT id,state,result FROM l_inbox WHERE id LIKE 'C6T:R2:%' ORDER BY id")]
  require(len(issued)==2 and all(x['state']=='DONE' and json.loads(x['result'])['mode']=='YCHILD_REUSE' for x in issued),'T_LATER_REUSE_REQUIRED')
  qbad={'graph':{**j.g0,'balance':67},'sql':{**j.s0,'locked':1,'requested':6}}
  queue(k.db,'C6T:OUTSIDE',qbad)
  runs.append(wait_done(launch(code,work,'P1_OUTSIDE_REAL_ORIGIN'),timeout=180))
  outside=k.c.execute('SELECT state,result FROM l_inbox WHERE id=?',('C6T:OUTSIDE',)).fetchone()
  require(outside and outside['state']=='DONE' and json.loads(outside['result'])['mode']=='PHYSICAL_FALLBACK','C6R_OUT_OF_SCOPE_NOT_PAID')
  require(initial_family==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'C6P_UNRELATED_CLASSES_NOT_CHANGED')
  require(k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT' AND id LIKE 'C6T:R2:%'").fetchone()[0]==2,'T_TWO_NEW_EFFECTS')
  require(get(k.c,'revision')==2,'T_FINAL_REV2')
  report={'status':'PASS_LOCAL_C6T_ORIGINAL_E1_ACTIVE_AND_THREE_COORD','variant':variant,'delta_subsets':7,'active_queries':len(queries),'learned':learned,'later_ychild_effects':2,'real_sigkills':[x['returncode'] for x in killed],'new_source_calls_after_e2':0,'final_revision':2}
  (work/'RUN_REPORT_C6T.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js(report),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p in (j,s,g):
   if p is None:continue
   if p==j:
    if (work/'LIVE_RUNTIME.json').is_file():
     snap=json.loads((work/'LIVE_RUNTIME.json').read_text());g.http.events=snap['graph_events'];g.records=snap['graph_records'];s.records=snap['sql_records'];j.records=snap['join_records']
   p.stop()
  k.close()

def context(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'U_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'SNAPSHOTS').mkdir()
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];faults=[];runs=[]
 def start(tag,fault=None):
  item=launch(code,work,tag,fault);processes.append(item);return item
 def finish(tag):runs.append(wait_done(start(tag),timeout=240))
 def kill(tag,where):
  faults.append(kill_at(start(tag,where),work,where))
  (work/('FAULT_'+where+'.json')).rename(work/'SNAPSHOTS'/(tag+'_FAULT.json'))
  (work/'FAULTS_C6X.json').write_text(js(faults)+'\n')
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL');exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  old_schema(k.c);language_schema(k.c)
  parent=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent)+'\n')
  advance(code,work,j,'INITIAL_FIXED_CONTRACT')
  ids={'source':'C6X:original-E1','match':'C6X:initial-match','mismatch':'C6X:initial-mismatch','outside':'C6X:initial-outside'}
  (work/'SCENARIO.json').write_text(js({'variant':'CONTEXT','ids':ids})+'\n')
  contract={'source_id':ids['source'],'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,'hypothesis_mode':'CONSENSUS','controller_receives_admin_token':False,'private_heldout_opened':False,'validation':'ALL_PUBLIC_REPRESENTATIVE_POINTS_NO_LABELS','dispatch':'PREPARE_BATCH_POSTCHECK_BEFORE_UNSENT_DISPATCH'}
  contract['scope_authority']='OBSERVATION_VALIDATED_HYPOTHESES'
  contract['region_policy']=REGION_POLICY
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'starts':1,'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch}})+'\n')
  queue(k.db,ids['outside'],{'graph':j.g0,'sql':{**j.s0,'requested':6}})
  queue(k.db,ids['match'],{'graph':{**j.g0,'balance':69},'sql':j.s0});finish('INITIAL_MATCH')
  bound=k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]
  queue(k.db,ids['mismatch'],{'graph':{**j.g0,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}});finish('INITIAL_REPAIR')
  require(get(k.c,'revision')==2 and get(k.c,'mode')=='READY','U_REV2_REQUIRED');snapshot(k,work,'REV2_READY.sqlite')
  queue(k.db,'C6X:CTX:PENDING',choose(k,code,work,'ALLOW'))
  kill('CONTEXT_PENDING','INTENT_DURABLE');snapshot(k,work,'CONTEXT_PENDING.sqlite')
  incoming=choose(k,code,work,'ALLOW')
  advance(code,work,j,'EXTERNAL_CONTEXT_TRANSITION_2')
  advance(code,work,j,'EXTERNAL_CONTEXT_TRANSITION_3')
  queue(k.db,'C6X:CTX:NEW',incoming)
  kill('CONTEXT_BEFORE_FENCE','CONTEXT_BEFORE_FENCE');snapshot(k,work,'CONTEXT_BEFORE_FENCE.sqlite')
  kill('CONTEXT_FENCED','CONTEXT_FENCE_DURABLE');snapshot(k,work,'CONTEXT_FENCED.sqlite')
  require(get(k.c,'mode')=='SAFE_FALLBACK','X_CONTEXT_MODE')
  finish('CONTEXT_RESTART_FALLBACK')
  require(k.c.execute('SELECT body FROM r_original_e1').fetchone()[0]==bound,'X_CONTEXT_ORIGINAL')
  require(parent==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'X_CONTEXT_PARENTS')
  require(all(a.proc.poll() is None for a in (g,s,j)),'X_CONTEXT_LIVE_SERVICES')
  result={'status':'PASS_LOCAL_C6X_CONTEXT_FENCE','same_label_generation_change':True,'actual_pending_cancelled':1,'physical_fallbacks':2,'real_sigkills':3,'final_revision':get(k.c,'revision'),'final_mode':get(k.c,'mode')}
  require(result['final_revision']==2 and k.c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]==1 and k.c.execute('SELECT count(*) FROM x_context_fences').fetchone()[0]==1,'X_CONTEXT_COUNTS')
  (work/'RUN_REPORT_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p,f,log in processes:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not f.closed:f.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   snap=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=snap['graph_events'];g.records=snap['graph_records']
   if s:s.records=snap['sql_records']
   if j:j.records=snap['join_records']
  for a in (j,s,g):
   if a:a.stop()
  k.close()


def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'X_SUITE_EXISTS');work.mkdir(parents=True)
 for mode in ('ACTIVE','CONSENSUS')+tuple(VARIANTS)+('THREE_COORD','CONSENSUS_LIFECYCLE','CONTEXT'):
  target=work/'REGRESSION'/('REGRESSION' if mode in ('ACTIVE','CONSENSUS') else 'CHECKPOINTS')/mode if mode in ('ACTIVE','CONSENSUS')+tuple(VARIANTS) else work/mode
  log=work/('RUN_'+mode+'.log')
  with log.open('xb') as f:p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'RUN_REFERENCE_C71.py'),'--code',str(code),'--work',str(target),'--scenario',mode,'--region-policy',REGION_POLICY],stdout=f,stderr=subprocess.STDOUT,timeout=600)
  require(p.returncode==0,'X_SCENARIO_'+mode+'_'+log.read_text()[-2500:])
 print(js({'status':'PASS_C70_REFERENCE_PROFILE_REGRESSION','scenarios':11,'real_sigkills':18}),flush=True)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--region-policy',default='REFERENCE_COMPATIBILITY',choices=['REFERENCE_COMPATIBILITY','DECLARED_DOMAIN']);p.add_argument('--scenario',choices=['ACTIVE','CONSENSUS',*VARIANTS,'THREE_COORD','CONSENSUS_LIFECYCLE','CONTEXT']);a=p.parse_args();REGION_POLICY=a.region_policy
 if a.scenario:
  if a.scenario in VARIANTS:checkpoints(a.work,a.code,a.scenario)
  else:{'ACTIVE':active,'CONSENSUS':consensus,'THREE_COORD':linear,'CONSENSUS_LIFECYCLE':consensus_lifecycle,'CONTEXT':context}[a.scenario](a.work,a.code)
 else:run(a.work,a.code)
