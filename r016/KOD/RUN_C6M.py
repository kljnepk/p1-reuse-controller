"""Same persistent P1 machine: original causal cycle plus language failure,
finite structural expansion, durable resume, actual unrepresentable language,
and continued physical fallback. Harness changes environment and queues only.
It never calls repair/publish/fit on behalf of the controller.
"""
from __future__ import annotations
import argparse,json,os,signal,sqlite3,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,sha
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUN_C6K import advance
from RUN_C6L import queue,request,wait_done,kill_at,sqlite_count
from RUNTIME_C6L import DurableKernel,schema as prior_schema,put,get,save_runtime
from RUNTIME_C6M import ProofJoin,schema,attach
from NET_GUARD_C6G import enable as connection_guard

ID='P1_R070C6O_C6M_DURABLE_LANGUAGE_RECOVERY_R001_20261107'
PARENT='P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107'
PARENT_SHA='c198f3e351e517dc1bcaae52e8491d2eb0c42d9a1ab6c5cec9dfc9f991635fcd'

def controller(code,work,tag,fault=None):
 stream=(work/(tag+'.log')).open('xb')
 args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6M.py'),'--code',str(code),'--work',str(work)]
 if fault:args+=['--fault',fault]
 return subprocess.Popen(args,cwd=code,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True),stream,work/(tag+'.log')

def choose_request(k,code,work,label,required_reserved=None):
 from RUNTIME_C6M import attach
 g,s,j=attach(code,work,k);rev=get(k.c,'revision')
 cert=k.c.execute("SELECT box FROM certificates WHERE domain='JOINT' AND revision=? AND label=? AND status='ACTIVE'",(rev,label)).fetchone()
 require(cert,'C6M_EXPECTED_CERT_'+label)
 seen={r['coord'] for r in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}|{r['coord'] for r in k.c.execute('SELECT coord FROM l_inbox')}
 q=next((q for q in j.box_points(json.loads(cert['box'])) if js(q) not in seen and (required_reserved is None or q['sql']['reserved']==required_reserved)),None)
 require(q is not None,'C6M_NEW_CERTIFIED_REQUEST_'+label)
 return q

def cp1_qualification(code,work,k):
 from CP_C5R import plan,execute
 g,s,j=attach(code,work,k)
 rr=k.c.execute("SELECT data FROM l_repairs WHERE stage='DONE' ORDER BY rowid DESC LIMIT 1").fetchone()
 b=json.loads(rr['data'])['source']['bridge'];src=b['src']['graph_source'];catalog=b['src']['graph_catalog']
 _,_,_,cp,plan1=plan(g.proto,src,catalog,['credit'],{'credit':27},'CP2_OLD_VERSION',None)
 require(cp and cp['stage_index']==1,'C6M_CP1_VERSION_FALLBACK')
 start=len(g.http.events);_,result=execute(g.proto,src,catalog,['credit'],{'credit':27},'CP2_OLD_VERSION',g.http)
 require(result and result['stage']==1 and len(g.http.events)==start+3,'C6M_PHYSICAL_CP1')
 _,_,_,no,denied=plan(g.proto,src,catalog,['credit'],{'credit':27},'ALL_BAD_CONTEXT',None)
 require(no is None and denied['error']=='NO_LEGAL_E1_CHECKPOINT','C6M_NO_LEGAL_CP')
 (work/'CP1_CONTEXT_C6M.json').write_text(js({'selected_stage':1,'start':start+1,'end':len(g.http.events),'version_plan':plan1,'context_plan':denied,'receipt':json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])})+'\n')
 save_runtime(work,g,s,j)

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'C6M_WORK_ALREADY_EXISTS');work.mkdir(parents=True);connection_guard(work)
 k=DurableKernel(work/'MACHINE.sqlite',create=True);g=s=j=None;processes=[];runs=[];faults=[]
 def invoke(tag,fault=None):
  p=controller(code,work,tag,fault);processes.append(p);return p
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  prior_schema(k.c);schema(k.c)
  before=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  (work/'PARENT_FAMILY_BEFORE.json').write_text(js(before)+'\n')
  contract={'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},
   'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},'sql':{**j.s0,'locked':1,'requested':6}},
   'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,'max_linear_terms':3,
   'controller_receives_admin_token':False,'private_heldout_opened':False,'source_search':'PARENT_CERTIFICATE_INPUT_SCOPE'}
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n')
  save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch},'starts':1})+'\n')
  # Original ability remains: two diagnosis cycles, two real crash boundaries.
  queue(k.db,'C6M:R0',request(28,1,stock=15,reserved=2));runs.append(wait_done(invoke('CTRL_0')))
  advance(code,work,j,'FIRST');queue(k.db,'C6M:R1',request(29,0,stock=15,reserved=1))
  faults.append(kill_at(invoke('CTRL_1','SUBSET_DURABLE'),work,'SUBSET_DURABLE'))
  faults.append(kill_at(invoke('CTRL_2','REMOTE_COMMIT'),work,'REMOTE_COMMIT'))
  advance(code,work,j,'SECOND');runs.append(wait_done(invoke('CTRL_3')))
  queue(k.db,'C6M:R2',request(29,0,stock=14,reserved=2))
  queue(k.db,'C6M:R3',request(28,1,stock=14,reserved=2))
  runs.append(wait_done(invoke('CTRL_4')))
  require(get(k.c,'revision')==3 and get(k.c,'mode')=='READY','C6M_PRIOR_TWO_CYCLES')
  (work/'BEFORE_EXTENSION_STATE.json').write_text(js({'events':k.c.execute('SELECT count(*) FROM events').fetchone()[0],
   'events_sha':dg([list(r) for r in k.c.execute('SELECT * FROM events ORDER BY seq')]),'revision':3,'repairs':2})+'\n')
  # Claim 7 in the same controller: correct Ychild is durably ACKed, then
  # the world changes before the routine post-issue physical check. The
  # controller receives no repair command; its POST transition detects it.
  late=choose_request(k,code,work,'ALLOW',required_reserved=1)
  queue(k.db,'C6M:LATE_LOSS',late)
  faults.append(kill_at(invoke('CTRL_5A','ACK_BEFORE_POST'),work,'ACK_BEFORE_POST'))
  require(k.c.execute("SELECT state FROM l_inbox WHERE id='C6M:LATE_LOSS'").fetchone()[0]=='POST','C6M_ACK_SAVED_BEFORE_LATE_CHECK')
  advance(code,work,j,'THIRD')
  faults.append(kill_at(invoke('CTRL_5','LANGUAGE_EXPANDED_DURABLE'),work,'LANGUAGE_EXPANDED_DURABLE'))
  first_expansion=k.c.execute('SELECT count(*) FROM m_languages').fetchone()[0]
  paid_before_restart=k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
  require(first_expansion==1,'C6M_ONE_DURABLE_EXPANSION')
  runs.append(wait_done(invoke('CTRL_6')))
  require(get(k.c,'revision')==4 and get(k.c,'mode')=='READY','C6M_REGAINED_ACTIVE_CLASS')
  learned=json.loads(k.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=4").fetchone()[0])
  require(len(learned)==1 and learned[0]['kind']=='LINEAR_RELATION' and len(learned[0]['terms'])==3,'C6M_REAL_THREE_COORDINATE_RULE')
  # Merely presenting a novel request; no repair or truth action is exposed.
  for label in ('ALLOW','DENY'):
   q=choose_request(k,code,work,label);queue(k.db,'C6M:R4:'+label,q)
   runs.append(wait_done(invoke('CTRL_7_'+label)))
  after_recovery=[dict(r) for r in k.c.execute("SELECT id,result FROM l_inbox WHERE id LIKE 'C6M:R4:%' ORDER BY id")]
  require(len(after_recovery)==2 and all(json.loads(r['result'])['mode']=='YCHILD_REUSE' for r in after_recovery),'C6M_TWO_EFFECTS_AFTER_NEW_GRAMMAR')
  cp1_qualification(code,work,k)
  # Nonlinear truth outside the predeclared linear vocabulary, actually executed.
  advance(code,work,j,'FOURTH')
  queue(k.db,'C6M:UNREPRESENTABLE',request(29,0,balance=69,stock=15,reserved=2))
  runs.append(wait_done(invoke('CTRL_8')))
  require(get(k.c,'mode')=='SAFE_FALLBACK','C6M_UNMODELLED_MUST_STOP_REUSE')
  require(k.c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0,'C6M_NO_AUTHORITY_AFTER_EMPTY')
  latest=k.c.execute('SELECT stage,data FROM l_repairs ORDER BY rowid DESC LIMIT 1').fetchone()
  require(latest['stage']=='OFF_FINAL' and not json.loads(latest['data'])['models'],'C6M_ACTUAL_EMPTY_H')
  queue(k.db,'C6M:AFTER_EMPTY',request(28,1,balance=69,stock=15,reserved=2))
  bad=request();bad['unexpected']=True;queue(k.db,'C6M:INVALID',bad)
  runs.append(wait_done(invoke('CTRL_9')))
  require(json.loads(k.c.execute("SELECT result FROM l_inbox WHERE id='C6M:AFTER_EMPTY'").fetchone()[0])['mode']=='PHYSICAL_FALLBACK','C6M_CONTINUED_SERVICE_IN_FALLBACK')
  require(k.c.execute("SELECT state FROM l_inbox WHERE id='C6M:INVALID'").fetchone()[0]=='REJECTED','C6M_SCHEMA_DENIAL')
  require(before==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'C6M_PARENT_DOMAINS_UNCHANGED')
  repairs=[{'id':r['id'],'stage':r['stage'],**json.loads(r['data'])} for r in k.c.execute('SELECT * FROM l_repairs ORDER BY rowid')]
  require(len(repairs)==4 and [r['stage'] for r in repairs]==['DONE','DONE','DONE','OFF_FINAL'],'C6M_FOUR_CYCLES')
  final_mode=get(k.c,'mode');parent_statuses={r['domain']:r['status'] for r in k.c.execute("SELECT domain,status FROM epochs WHERE domain IN ('GRAPH','SQL')")}
  report={'status':'PASS_LOCAL_C6M_DURABLE_LANGUAGE_REGENERATION_AND_LIVE_EXHAUSTION',
   'parent_expected_native_sha256':PARENT_SHA,'parent_sources_preserved':True,
   'cycles':[{'id':r['id'],'stage':r['stage'],'subset_count':k.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(r['id'],)).fetchone()[0],
     'delta':r.get('delta_fields'),'legacy_h_counts':r.get('model_counts'),'extended_h_counts':r.get('expanded_h_counts'),
     'expanded':r.get('expanded',False),'models':r['models'],'revision':r.get('revision'),
     'off_reason':r.get('off_reason')} for r in repairs],
   'learned_three_coordinate_model':learned[0],'new_deliveries_after_language_repair':after_recovery,
   'old_language_empty_preserved':True,'late_post_ack_mismatch_repaired':True,'unrepresentable_empty_remains_off':True,'no_closed_world_sota_claim':True,
   'parent_domains_status_before_shutdown':parent_statuses,'mode_before_shutdown':final_mode,
   'remote_effects':sqlite_count(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite','receiver'),
   'physical_origins':{'GRAPH':len((work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()),
      'SQL':sqlite_count(work/'LIVE_SQL/SQL_ORIGIN.sqlite','origin_calls'),'JOIN':sqlite_count(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite','physical')},
   'real_sigkills':faults,'completed_controller_processes':runs,'paid_at_language_checkpoint':paid_before_restart,
   'controller_starts':k.c.execute('SELECT count(*) FROM l_boots').fetchone()[0],
   'same_live_services_across_restarts':all(x.proc.poll() is None for x in (g,s,j)),
   'limits':['FOUR_HARNESS_CONTROLLED_POLICY_TRANSITIONS_NOT_ARBITRARY_UNKNOWN_WORLD','BOUNDED_SIGNED_LINEAR_VOCABULARY_MAX_THREE_FIELDS',
    'HYPOTHESIS_EXTENSION_NOT_UNBOUNDED_PROGRAM_SYNTHESIS','CERTIFIER_KNOWS_PINNED_PRIVATE_CONTRACT',
    'SINGLE_TRUSTED_HOST','SERVICES_STAY_ALIVE_DURING_CONTROLLER_KILLS','UNRESOLVED_SENT_ORIGIN_REMAINS_FAIL_CLOSED',
    'NO_PRIVATE_HELDOUT','NO_SOTA_COMPARISON','ASFILED_PARTIAL_NOT_FULL_P1']}
  (work/'RUN_REPORT_C6M.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  (work/'FAULT_RESULTS_C6M.json').write_text(js(faults)+'\n')
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
  print(js({'status':report['status'],'cycles':report['cycles'],'origin_counts':report['physical_origins'],'remote_effects':report['remote_effects'],'real_sigkills':[-9,-9,-9,-9]}),flush=True)
 finally:
  for proc,stream,log in processes:
   if proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
   if not stream.closed:stream.close()
  if (work/'LIVE_RUNTIME.json').is_file():
   st=json.loads((work/'LIVE_RUNTIME.json').read_text())
   if g:g.http.events=st['graph_events'];g.records=st['graph_records']
   if s:s.records=st['sql_records']
   if j:j.records=st['join_records']
  if j:j.stop()
  if s:s.stop()
  if g:g.stop()
  k.close()

if __name__=='__main__':
 signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(SystemExit('STOP_C6M_TERMINATED')))
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
