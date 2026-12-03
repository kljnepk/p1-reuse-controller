"""One source-faithful P1 claim 1(a-i) live execution.
The harness supplies an E2 request and changes the pre-test physical JOIN
world before E1; only CONTROLLER_C6P decides observed mismatch and repair.
No truth label, H, Delta mask, proof or repair stage is passed to controller.
"""
from __future__ import annotations
import argparse,json,os,signal,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUN_C6K import advance
from RUN_C6L import queue,wait_done
from RUN_C6M import choose_request
from RUNTIME_C6L import DurableKernel,schema as prior_schema,put,get,save_runtime
from RUNTIME_C6M import ProofJoin,schema
from NET_GUARD_C6G import enable as connection_guard

ID='P1_R070C6R_C6P_ASFILED_SINGLE_SOURCE_CYCLE_R001_20261110'
PARENT_SHA='85934196c194efb70069cae9c221b8b856199e39b33d3dddb0a232058bfd302a'

def target(j):
 return {'graph':{**j.g0,'amount':29},
         'sql':{**j.s0,'locked':1,'requested':6}}

def launch(code,work,tag):
 file=(work/(tag+'.log')).open('xb')
 p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6P.py'),
   '--code',str(code),'--work',str(work)],cwd=str(code),stdout=file,stderr=subprocess.STDOUT,start_new_session=True)
 return p,file,work/(tag+'.log')

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'C6P_NEW_WORK_ONLY');work.mkdir(parents=True)
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True)
 g=s=j=None;controllers=[]
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  prior_schema(k.c);schema(k.c)
  initial_family=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  # A consistent physical contract is fixed BEFORE E1, rather than flipping
  # between E1 and E2. Repair is triggered by a real wrong cached Y1.
  advance(code,work,j,'FIRST')
  contract={'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},
   'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},
                     'sql':{**j.s0,'locked':1,'requested':6}},
   'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,
   'max_linear_terms':3,'controller_receives_admin_token':False,
   'private_heldout_opened':False,'source_search':'PARENT_CERTIFICATE_INPUT_SCOPE',
   'C6P_original_G1':'both_parent_classes_and_same_bridge_difference_23',
   'C6P_E2_reference_policy_change_between_E1_E2':False}
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n')
  save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},
   'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch},'live_during_entire_E1_E2_repair':True})+'\n')
  e2=target(j);queue(k.db,'C6P:E2',e2)
  runs=[wait_done(launch(code,work,'P1_SOURCE_CYCLE_0'),timeout=180)];controllers+=runs
  usage=k.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',('C6P:E2',)).fetchone()
  require(usage and usage['stage']=='REPAIR_STARTED' and usage['y1']=='ALLOW' and usage['y2']=='DENY','C6P_REAL_SOURCE_CONTRADICTION')
  r=k.c.execute('SELECT stage,data FROM l_repairs ORDER BY rowid DESC LIMIT 1').fetchone()
  require(r and r['stage']=='DONE','C6P_P1_REPAIR_NOT_DONE')
  details=json.loads(r['data'])
  require(len(details['delta_fields'])>=2 and details['subset_budget_exhaustive'] and
    k.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(details['tag'],)).fetchone()[0]==details['total_nonempty'],'C6P_ALL_CP_SUBSETS')
  require(get(k.c,'mode')=='READY' and get(k.c,'revision')==2,'C6P_REPAIRED_ACTIVE')
  for label in ('ALLOW','DENY'):
   q=choose_request(k,code,work,label);queue(k.db,'C6P:LATER:'+label,q)
  runs.append(wait_done(launch(code,work,'P1_SOURCE_CYCLE_1'),timeout=180))
  late=[dict(r) for r in k.c.execute("SELECT id,state,result FROM l_inbox WHERE id LIKE 'C6P:LATER:%' ORDER BY id")]
  require(len(late)==2 and all(r['state']=='DONE' and json.loads(r['result'])['mode']=='YCHILD_REUSE' for r in late),'C6P_REAL_YCHILD_ROUTING')
  paid_before_fallback=k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
  qbad={'graph':{**j.g0,'balance':67},'sql':{**j.s0,'locked':1,'requested':6}}
  # This is an ordinary incoming request beyond the repaired class, not a
  # command to choose a fallback or change H.
  queue(k.db,'C6P:FALLBACK',qbad)
  runs.append(wait_done(launch(code,work,'P1_SOURCE_CYCLE_2'),timeout=180))
  fallback=k.c.execute('SELECT state,result FROM l_inbox WHERE id=?',('C6P:FALLBACK',)).fetchone()
  require(fallback and fallback['state']=='DONE' and json.loads(fallback['result'])['mode']=='PHYSICAL_FALLBACK','C6P_NO_FALLBACK')
  require(k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]>paid_before_fallback,'C6P_FALLBACK_NOT_PAID')
  require(initial_family==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'C6P_UNRELATED_CLASSES_NOT_CHANGED')
  require(k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT' AND id LIKE 'C6P:LATER:%'").fetchone()[0]==2,'C6P_NEW_CHILD_EFFECTS')
  assert get(k.c,'revision')==2
  report={'status':'PASS_LOCAL_C6P_ONE_REAL_ASFILED_1A_TO_1I_CYCLE',
   'Y1_physically_observed_before_E2':True,'E2_actual_downstream_consumption_before_Y2':True,
   'e1_y1_source':'C6L:INITIAL:E1','e2_id':'C6P:E2',
   'e1_e2_same_JOIN_policy_phase':1,
   'delta_fields':details['delta_fields'],'subset_count':details['total_nonempty'],
   'repair_h_counts':details['model_counts'],
   'active_revision':get(k.c,'revision'),'new_real_ychild_effects':2,'new_paid_fallbacks':1,
   'physical_counts':{'GRAPH':len((work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()),
     'SQL':len(s.records),'JOIN':len(j.records)},
   'limits':['BOUNDED_SINGLE_K1_SOURCE_CYCLE','PRODUCTION_CONSUMER_ISOLATED_LOCAL_SQLITE',
     'TRUSTED_KNOWN_LOCAL_CERTIFIER','FINITE_H_DECLARED','NO_PRIVATE_HELDOUT',
     'SINGLE_E1_E2_CONTEXT_PHYSICAL_PHASE1','NOT_FULL_AS_FILED_1_TO_15_IN_ONE_RUN']}
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
  (work/'RUN_REPORT_C6P.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  print(js({'status':report['status'],'delta_subsets':report['subset_count'],
     'new_ychild_effects':2,'fallback':1}),flush=True)
 finally:
  for p in (j,s,g):
   if p is None:continue
   if p==j:
    if (work/'LIVE_RUNTIME.json').is_file():
     snap=json.loads((work/'LIVE_RUNTIME.json').read_text());g.http.events=snap['graph_events'];g.records=snap['graph_records'];s.records=snap['sql_records'];j.records=snap['join_records']
   p.stop()
  k.close()

if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--code',required=True);a.add_argument('--work',required=True)
 v=a.parse_args();run(v.work,v.code)
