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
 p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6W.py'),'--code',str(code),'--work',str(work)]+(['--fault',fault] if fault else []),cwd=code,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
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

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'W_SUITE_EXISTS');work.mkdir(parents=True)
 for mode in ('ACTIVE','CONSENSUS')+tuple(VARIANTS):
  target=work/('REGRESSION' if mode in ('ACTIVE','CONSENSUS') else 'CHECKPOINTS')/mode
  with (work/('RUN_'+mode+'.log')).open('xb') as f:p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'RUN_C6W.py'),'--code',str(code),'--work',str(target),'--scenario',mode],stdout=f,stderr=subprocess.STDOUT,timeout=600)
  require(p.returncode==0,'W_SCENARIO_'+mode+'_'+(work/('RUN_'+mode+'.log')).read_text()[-2500:])
 print(js({'status':'PASS_C6W_CURRENT_CONTROLLER_CHECKPOINTS_AND_BOTH_POLICIES','scenarios':8,'real_sigkills':10}),flush=True)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--scenario',choices=['ACTIVE','CONSENSUS',*VARIANTS]);a=p.parse_args()
 if a.scenario:
  if a.scenario in ('ACTIVE','CONSENSUS'):(active if a.scenario=='ACTIVE' else consensus)(a.work,a.code)
  else:checkpoints(a.work,a.code,a.scenario)
 else:run(a.work,a.code)
