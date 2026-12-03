"""Experiment supervisor: inputs, external policy transitions and SIGKILL only.
No manual repair calls or target-H injection. Controller chooses all diagnostic,
subset, synthesis, validation, certificate and route actions from its own ledger.
Original C6K services and C6H CP operator code remain byte-identical.
"""
from __future__ import annotations
import argparse,json,os,signal,sqlite3,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event
from ADAPTERS_C6D import Graph,SQL
from ADAPTER_C6K import MultiJoin
from RUN_C6D import exercise
from RUN_C6K import advance
from RUNTIME_C6L import DurableKernel,schema,put,get,save_runtime
from NET_GUARD_C6G import enable as connection_guard

ID='P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107'
PARENT='P1_R070C6M_C6K_ATOMIC_YCHILD_LEASE_R001_20261105'
PARENT_SHA='cfe9e33dd798d47c27e8e56c89c9e89088f735a55b145c74e3305d3b0e4b4bf5'

def queue(db,id,q):
 c=sqlite3.connect(db)
 try:c.execute('INSERT INTO l_inbox(id,coord,state) VALUES(?,?,?)',(id,js(q),'NEW'));c.commit()
 finally:c.close()

def request(credit=29,locked=0,balance=69,stock=14,reserved=1,amount=28,demand=5):
 return {'graph':{'balance':balance,'credit':credit,'amount':amount,'vip':True},'sql':{'stock':stock,'reserved':reserved,'locked':locked,'requested':demand}}

def controller(code,work,tag,fault=None):
 log=work/(tag+'.log');stream=log.open('xb')
 args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6L.py'),'--code',str(code),'--work',str(work)]
 if fault:args+=['--fault',fault]
 p=subprocess.Popen(args,cwd=code,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
 return p,stream,log

def wait_done(item,timeout=150):
 p,stream,log=item
 try:rc=p.wait(timeout=timeout)
 except subprocess.TimeoutExpired:
  os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C6L_CONTROLLER_TIMEOUT_'+log.name)
 finally:stream.close()
 require(rc==0,'C6L_CONTROLLER_EXIT_'+log.name+'_'+log.read_text()[-1700:])
 return {'pid':p.pid,'exit':rc,'log':log.name}

def kill_at(item,work,where):
 p,stream,log=item;marker=work/('FAULT_'+where+'.json');end=time.monotonic()+150
 while not marker.exists():
  if p.poll() is not None:
   stream.close();raise RuntimeError('STOP_C6L_BEFORE_FAULT_'+where+'_'+log.read_text()[-1800:])
  require(time.monotonic()<end,'C6L_FAULT_MARK_TIMEOUT');time.sleep(.04)
 body=json.loads(marker.read_text());require(body['pid']==p.pid,'C6L_FAULT_PID')
 os.kill(p.pid,signal.SIGKILL);rc=p.wait(timeout=10);stream.close();require(rc==-9,'C6L_REAL_KILL')
 return {'pid':p.pid,'returncode':rc,'where':where,'marker':body,'log':log.name}

def graph_fixture(code,work,k):
 from RUNTIME_C6L import attach,EpisodeBridge,get,save_runtime
 from CP_C5R import plan,execute
 g,s,j=attach(code,work,k)
 repair=k.c.execute("SELECT data FROM l_repairs ORDER BY rowid DESC LIMIT 1").fetchone();d=json.loads(repair[0]);b=d['source']['bridge']
 src=b['src']['graph_source'];catalog=b['src']['graph_catalog'];changes={'credit':27}
 _,_,_,selected,plan1=plan(g.proto,src,catalog,['credit'],changes,'CP2_OLD_VERSION',None)
 require(selected and selected['stage_index']==1,'C6L_BAD_VERSION_SELECTS_CP1')
 start=len(g.http.events);_,actual=execute(g.proto,src,catalog,['credit'],changes,'CP2_OLD_VERSION',g.http)
 require(actual and actual['stage']==1 and len(g.http.events)==start+3,'C6L_REAL_CP1')
 _,_,_,none,denied=plan(g.proto,src,catalog,['credit'],changes,'ALL_BAD_CONTEXT',None)
 require(none is None and denied['error']=='NO_LEGAL_E1_CHECKPOINT','C6L_BAD_CONTEXT_DENIED')
 receipt=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
 result={'selected_stage':1,'start':start+1,'end':len(g.http.events),'receipt':receipt,'version_plan':plan1,'context_plan':denied}
 (work/'CP1_CONTEXT_QUALIFICATION.json').write_text(js(result)+'\n');save_runtime(work,g,s,j)


def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'C6L_WORK_EXISTS');work.mkdir(parents=True)
 connection_guard(work)
 k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[]
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  pg=exercise(k,g,work);ps=exercise(k,s,work)
  j=MultiJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  schema(k.c)
  parent_before=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  parent_digest=dg(parent_before)
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(parent_before)+'\n')
  control={'status':'BOUNDED_DECLARED_MONITOR_AND_OPERATOR_SPACE','e1':j.e1,
   'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},
   'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},
   'max_subset_budget':15,'max_adaptive_queries':16,
   'controller_receives_admin_token':False,'private_heldout_opened':False}
  (work/'PUBLIC_CONTRACT.json').write_text(js(control)+'\n')
  save_runtime(work,g,s,j)
  service_pids={'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid}
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'pids':service_pids,'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch},'starts':1})+'\n')
  queue(k.db,'C6L:R0',request(28,1,stock=15,reserved=2))
  p=controller(code,work,'CONTROLLER_0');processes.append(p);runs=[wait_done(p)];faults=[]
  # Harness changes the physical world, does not request a repair or pass a H.
  advance(code,work,j,'FIRST')
  queue(k.db,'C6L:R1',request(29,0,stock=15,reserved=1))
  p=controller(code,work,'CONTROLLER_1','SUBSET_DURABLE');processes.append(p)
  faults.append(kill_at(p,work,'SUBSET_DURABLE'))
  first_pays=k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
  first_subsets=k.c.execute('SELECT count(*) FROM l_subsets').fetchone()[0]
  require(first_subsets==1,'C6L_FIRST_SUBSET_SAVED')
  p=controller(code,work,'CONTROLLER_2','REMOTE_COMMIT');processes.append(p)
  faults.append(kill_at(p,work,'REMOTE_COMMIT'))
  state=k.c.execute("SELECT state FROM l_outbox WHERE id='C6L:R1'").fetchone()[0]
  require(state=='INTENT' and k.c.execute("SELECT 1 FROM receiver WHERE id='C6L:R1'").fetchone() is None,'C6L_LOCAL_ACK_NOT_YET_WRITTEN')
  remote=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
  try:require(remote.execute("SELECT count(*) FROM receiver WHERE id='C6L:R1'").fetchone()[0]==1,'C6L_REMOTE_DURABLE_BEFORE_KILL')
  finally:remote.close()
  # The old receipt remains recoverable even after generation advances.
  advance(code,work,j,'SECOND')
  p=controller(code,work,'CONTROLLER_3');processes.append(p);runs.append(wait_done(p))
  require(k.c.execute("SELECT state FROM l_inbox WHERE id='C6L:R1'").fetchone()[0]=='DONE','C6L_RESTART_FINISHED_OLD_REQUEST')
  queue(k.db,'C6L:R2',request(29,0,stock=14,reserved=2))
  queue(k.db,'C6L:R3',request(28,1,stock=14,reserved=2))
  queue(k.db,'C6L:RF',request(28,0,balance=67,stock=14,reserved=1))
  bad=request();bad['unexpected']=True;queue(k.db,'C6L:INVALID',bad)
  p=controller(code,work,'CONTROLLER_4');processes.append(p);runs.append(wait_done(p))
  repairs=[dict(r) for r in k.c.execute('SELECT * FROM l_repairs ORDER BY rowid')]
  require(len(repairs)==2 and all(r['stage']=='DONE' for r in repairs),'C6L_TWO_OBSERVED_REPAIRS')
  require(k.c.execute("SELECT count(*) FROM l_inbox WHERE state='DONE'").fetchone()[0]==5,'C6L_FIVE_COMPLETED_RESPONSES')
  require(k.c.execute("SELECT count(*) FROM l_inbox WHERE state='REJECTED'").fetchone()[0]==1,'C6L_SCHEMA_DENIAL')
  require(k.c.execute("SELECT count(*) FROM l_outbox WHERE state='ACKED'").fetchone()[0]==4,'C6L_FOUR_REMOTE_EFFECTS')
  require(k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT'").fetchone()[0]==4,'C6L_FOUR_LOCAL_ACKS')
  require(parent_digest==dg([list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]),'C6L_UNRELATED_PARENT_FAMILY_UNCHANGED')
  graph_fixture(code,work,k)
  repaired=[]
  for r in repairs:
   d=json.loads(r['data']);repaired.append({'id':r['id'],'subset_count':k.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(r['id'],)).fetchone()[0],
    'delta_fields':d['delta_fields'],'h_counts':d['model_counts'],'adaptive_extra':d['probes'],'revision':d['revision'],'models':d['models']})
  report={'status':'PASS_LOCAL_C6L_DURABLE_AUTOMATIC_CAUSAL_CYCLES',
   'parent_sha256':PARENT_SHA,'repairs':repaired,'controller_restarts':len(list(k.c.execute('SELECT * FROM l_boots')))-1,
   'real_sigkills':faults,'completed_controller_processes':runs,
   'live_services_never_restarted':all(a.proc.poll() is None for a in (g,s,j)),
   'controller_source_sha256':sha_local(code/'CONTROLLER_C6L.py'),
   'diagnostic_restart_first_paid_count':first_pays,'diagnostic_restart_subset_count':first_subsets,
   'requests_total':6,'certified_ychild_effects':4,'fallback_responses':1,'schema_rejections':1,
   'parent_families_preserved':True,'physical_counts':{'GRAPH':len((work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()),
     'SQL':sqlite_count(work/'LIVE_SQL/SQL_ORIGIN.sqlite','origin_calls'),'JOIN':sqlite_count(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite','physical')},
   'limits':['ONE_LOCAL_TRUSTED_HOST','SAME_LIVE_SERVICES_REMAIN_RUNNING_DURING_CONTROLLER_KILL',
    'CONTROLLED_EXTERNAL_POLICY_TRANSITIONS','PUBLIC_BOUNDED_CANARY_POLICY_AND_OPERATOR_LIBRARY',
    'KNOWN_PINNED_POLICY_AT_CERTIFIER_NOT_GENERAL_OPAQUE_ORIGIN','ORIGIN_IO_AMBIGUITY_FAILS_CLOSED_NO_BLIND_RETRY',
    'CRASH_TESTS_AT_TWO_DECLARED_BOUNDARIES_NOT_ALL_INSTRUCTIONS','GRAPH_SQL_INITIALIZATION_REMAINS_FIXED_ORIGINAL_RUN_C6D',
    'NO_PRIVATE_HELDOUT','NO_SOTA_COMPARISON','ASFILED_PARTIAL_NOT_FULL_P1']}
  # End the experiment explicitly; recovery was demonstrated while epochs were live.
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
  (work/'RUN_REPORT_C6L.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  (work/'FAULT_RESULTS_C6L.json').write_text(js(faults)+'\n')
  print(js({'status':report['status'],'repairs':repaired,'physical_counts':report['physical_counts'],'sigkills':[-9,-9],'joint_effects':4}),flush=True)
 finally:
  for p,stream,log in processes:
   if p.poll() is None:
    os.killpg(p.pid,signal.SIGKILL);p.wait()
   if not stream.closed:stream.close()
  # Preserve controller-collected traces rather than overwriting with bootstrap memory.
  if (work/'LIVE_RUNTIME.json').is_file():
   st=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=st['graph_events'];g.records=st['graph_records']
   if s:s.records=st['sql_records']
   if j:j.records=st['join_records']
  if j:j.stop()
  if s:s.stop()
  if g:g.stop()
  k.close()

def sha_local(p):
 import hashlib
 return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def sqlite_count(path,table):
 c=sqlite3.connect(path)
 try:return c.execute('SELECT count(*) FROM '+table).fetchone()[0]
 finally:c.close()
if __name__=='__main__':
 def terminate(signum,frame):raise SystemExit('STOP_C6L_TERMINATED_BY_SUPERVISOR')
 signal.signal(signal.SIGTERM,terminate)
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
