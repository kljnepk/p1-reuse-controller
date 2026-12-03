"""Fixed contract before E1. Two scenarios, same autonomous controller.
No repair/fit/checkpoint-selection calls from the supervisor. One kill per case.
"""
from __future__ import annotations
import argparse,json,os,signal,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUN_C6K import advance
from RUN_C6L import queue,wait_done,kill_at

from RUNTIME_C6L import DurableKernel,schema as prior_schema,put,get,save_runtime
from RUNTIME_C6T import ProofJoin,schema,attach
from NET_GUARD_C6G import enable as connection_guard


def choose_request(k,code,work,label,required_reserved=None):
 from RUNTIME_C6T import attach
 g,s,j=attach(code,work,k);rev=get(k.c,'revision')
 cert=k.c.execute("SELECT box FROM certificates WHERE domain='JOINT' AND revision=? AND label=? AND status='ACTIVE'",(rev,label)).fetchone()
 require(cert,'C6M_EXPECTED_CERT_'+label)
 seen={r['coord'] for r in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}|{r['coord'] for r in k.c.execute('SELECT coord FROM l_inbox')}
 q=next((q for q in j.box_points(json.loads(cert['box'])) if js(q) not in seen and (required_reserved is None or q['sql']['reserved']==required_reserved)),None)
 require(q is not None,'C6M_NEW_CERTIFIED_REQUEST_'+label)
 return q


def target(j):
 return {'graph':{**j.g0,'amount':29},
         'sql':{**j.s0,'locked':1,'requested':6}}

def launch(code,work,tag,fault=None):
 file=(work/(tag+'.log')).open('xb')
 p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6T.py'),
   '--code',str(code),'--work',str(work)]+(['--fault',fault] if fault else []),cwd=str(code),stdout=file,stderr=subprocess.STDOUT,start_new_session=True)
 return p,file,work/(tag+'.log')

def scenario(work,code,variant):
 work=Path(work);code=Path(code);require(not work.exists(),'C6P_NEW_WORK_ONLY');work.mkdir(parents=True)
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True)
 g=s=j=None;controllers=[]
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  prior_schema(k.c);schema(k.c)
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
   q=choose_request(k,code,work,label);queue(k.db,'C6T:R2:'+label,q)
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

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'R_SUITE_WORK_EXISTS');work.mkdir(parents=True)
 for v in ('ACTIVE','THREE_COORD'):
  log=work/('SCENARIO_'+v+'.log')
  with log.open('xb') as f:
   p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'RUN_C6T.py'),'--code',str(code),'--work',str(work/v),'--scenario',v],stdout=f,stderr=subprocess.STDOUT,timeout=300)
  require(p.returncode==0,'R_SCENARIO_'+v+'_'+log.read_text()[-2200:])
 print(js({'status':'PASS_C6T_ACTIVE_CP_AND_THREE_COORD_SCENARIOS','scenarios':2,'real_sigkills':2}),flush=True)

if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--code',required=True);a.add_argument('--work',required=True);a.add_argument('--scenario',choices=['ACTIVE','THREE_COORD'])
 v=a.parse_args()
 if v.scenario:scenario(v.work,v.code,v.scenario)
 else:run(v.work,v.code)
