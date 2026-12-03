"""Inputs/fault supervisor only: no edits to internal machine state or plans."""
import argparse,json,os,secrets,signal,sqlite3,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUN_SCHEMA_C70 import world,queue
from SCHEMA_C70 import Schema,clone,set_value
from RUNTIME_C70 import call
from KERNEL_C6D import require,js,dg,sha
CASES=('VALIDATION_CONTEXT',)

def run_case(work,code,variant):
 work=Path(work).resolve();code=Path(code).resolve();require(not work.exists(),'71_NEW_WORK');work.mkdir(parents=True);(work/'PRIVATE').mkdir()
 schema,e1,e2,negative,rule,aux=world(0 if variant=='LATE_EMPTY' else 1);sc=Schema(schema)
 # One stationary private rule. The exception is outside the representative
 # observations, so late counterevidence is real, not an administrator flip.
 rule['exclude']=[{'field':aux,'value':2}]
 contract={'profile':'SCHEMA_LIFECYCLE_C71','hypothesis_mode':'CONSENSUS','schema':schema,'source_id':'original/'+variant+'/seed-9','e1':e1,'seed_negative':negative,'max_subset_budget':15,'max_linear_terms':4,'linear_coefficients':[-4,-3,-2,-1,1,2,3,4],'linear_search_budget':20000000,'candidate_budget':2048,'max_adaptive_queries':64}
 (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');(work/'SCENARIO.json').write_text(js({'variant':variant,'e2':e2,'auxiliary_field':aux,'synthetic_fixture':True,'private_policy_passed_to_controller':False})+'\n')
 keys={r:secrets.token_hex(32) for r in ('A','B','TARGET')};admin={r:secrets.token_hex(24) for r in keys};processes=[];logs=[];faults=[];runs=[]
 def database():
  c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row;return c
 def controller(tag,fault=None):
  log=work/(tag+'.log');f=log.open('xb');args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C77.py'),'--code',str(code),'--work',str(work)]
  if fault:args+=['--fault',fault]
  p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:
   if fault:
    marker=work/('FAULT_'+fault+'.json');end=time.monotonic()+300
    while not marker.exists():require(p.poll() is None and time.monotonic()<end,'71_CONTROLLER_EARLY_'+tag+'_'+log.read_text()[-2500:]);time.sleep(.03)
    ev=json.loads(marker.read_text());require(ev['pid']==p.pid,'71_FAULT_PID');os.kill(p.pid,signal.SIGKILL);rc=p.wait(timeout=20);require(rc==-9,'71_SIGKILL');faults.append({**ev,'returncode':rc,'tag':tag});marker.rename(work/(tag+'_FAULT.json'))
    if fault in ('DISPUTE_PAID_DURABLE','CONTEXT_BEFORE_FENCE'):
     src=sqlite3.connect(work/'MACHINE.sqlite');dst=sqlite3.connect(work/('SNAPSHOT_'+fault+'.sqlite'));src.backup(dst);dst.close();src.close()
   else:rc=p.wait(timeout=400);require(rc==0,'71_CONTROLLER_'+tag+'_'+log.read_text()[-4000:])
   runs.append({'tag':tag,'pid':p.pid,'returncode':rc})
  finally:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   f.close()
 def candidates(aux_value,label=None):
  c=database();seen={r[0] for r in c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}|{r[0] for r in c.execute('SELECT coord FROM l_inbox')};result=[]
  for cert in c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND status='ACTIVE' ORDER BY label"):
   if label and cert['label']!=label:continue
   for q in sc.box_points(json.loads(cert['box'])):
    if js(q) not in seen and q[aux.split('.')[0]][aux.split('.')[1]]==aux_value:result.append(q)
  c.close();return result
 def enqueue_safe(prefix,n):
  qs=candidates(0);require(len(qs)>=n,'71_ENOUGH_NONEXACT_SAFE_'+prefix)
  for i,q in enumerate(qs[:n]):queue(work,prefix+'/'+str(i),q)
 try:
  for role in ('A','B','TARGET'):
   d=work/('LIVE_'+role);d.mkdir();cfg={'role':role,'schema':schema,'key':keys[role],'admin_token':admin[role]}
   if role=='TARGET':cfg.update(policy=rule,upstream_keys={r:keys[r] for r in ('A','B')},peer_ready={r:str(work/('LIVE_'+r)/'READY.json') for r in ('A','B')})
   path=work/'PRIVATE'/(role+'.json');path.write_text(js(cfg)+'\n');f=(d/'SERVICE.log').open('xb');logs.append(f);p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C71.py'),'--work',str(d),'--config',str(path)],stdout=f,stderr=subprocess.STDOUT);processes.append(p);end=time.monotonic()+20
   while not (d/'READY.json').exists():require(p.poll() is None and time.monotonic()<end,'71_SERVICE_'+role);time.sleep(.03)
  (work/'SERVICES_STARTED.json').write_text(js({'pids':[p.pid for p in processes],'starts':1,'roles':['A','B','TARGET']})+'\n')
  controller('INITIALIZE');c=database();original=c.execute('SELECT body FROM c70_original').fetchone()[0];parents=[list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")];c.close();(work/'PARENTS_BEFORE.json').write_text(js(parents)+'\n')
  match=clone(e1);set_value(match,aux,0);queue(work,'order/matching/71',match);controller('MATCHING_REUSE')
  queue(work,'order/mismatching/94',e2);controller('SUBSET_KILLED','SUBSET_DURABLE');controller('FIRST_REPAIR_RECOVERED')
  c=database();family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=2").fetchone();hs=json.loads(family['models']);require(len(hs)>1,'71_MULTI_H_REQUIRED');c.close()
  enqueue_safe('pending/dispute',2);q=next(q for q in sc.points(e1,True) if sc.consensus(hs,q) is None);queue(work,'paid/disagreement',q)
  controller('PAID_DISPUTE_KILLED','DISPUTE_PAID_DURABLE');controller('CLARIFICATION_KILLED','CLARIFICATION_DURABLE');controller('REUSED_GRID_KILLED','REUSED_GRID_DURABLE')
  ready=json.loads((work/'LIVE_TARGET/READY.json').read_text());transition=call(ready,'/advance',{'token':admin['TARGET']});(work/'CONTEXT_TRANSITION.json').write_text(js(transition)+'\n')
  controller('CONTEXT_DURING_VALIDATION_RECOVERED')
  queue(work,'after/context/fallback',e2);controller('FALLBACK_AFTER_CONTEXT')
  c=database();state={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')};assert state['mode']=='SAFE_FALLBACK' and state['revision']==2
  row=c.execute("SELECT * FROM l_repairs WHERE id='REPAIR:2'").fetchone();data=json.loads(row['data']);assert row['stage']=='OFF_CONTEXT' and data['models'] and data['off_reason']=='VALIDATION_CONTEXT_CHANGED'
  assert c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND revision=3").fetchone()[0]==0
  assert c.execute('SELECT count(*) FROM c74_reused_checks').fetchone()[0]==1
  assert c.execute('SELECT count(*) FROM u_terminal').fetchone()[0]==0
  assert c.execute('SELECT count(*) FROM receiver').fetchone()[0]==0
  assert json.loads(c.execute("SELECT result FROM l_inbox WHERE id='after/context/fallback'").fetchone()[0])['mode']=='PHYSICAL_FALLBACK'
  c.close();report={'status':'PASS_C74_CONTEXT_CHANGE_DURING_REUSE','variant':variant,'real_sigkills':len(faults),'controller_runs':runs,'current_controller_sha256':sha((code/'CONTROLLER_C77.py').read_bytes()),'final_mode':state['mode'],'models_retained':len(data['models']),'reused_before_change':1,'rev3_certificates':0,'later_effects':0}
  (work/'FAULT_EVIDENCE.json').write_text(js(faults)+'\n');(work/'RUN_CONTEXT_C74.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k!='controller_runs'}),flush=True);return
  c=database();after=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=3").fetchone()[0]);require(0<len(after)<len(hs) and c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]==2,'71_STRICT_REDUCTION_CANCELS_TWO');c.close()
  enqueue_safe('effect/rev3',2);controller('REMOTE_KILLED','REMOTE_COMMIT');controller('REMOTE_RECONCILED')
  if variant=='LATE_EMPTY':
   bad=candidates(2,'ALLOW');require(bad,'71_LATE_UNSEEN_POINT');queue(work,'late/consumed',bad[0]);enqueue_safe('pending/late',2)
   controller('LATE_ACK_KILLED','ACK_BEFORE_POST');controller('LATE_QUARANTINE_KILLED','QUARANTINE_DURABLE');controller('EMPTY_KILLED','EMPTY_DURABLE');controller('EMPTY_RECOVERED')
  else:
   enqueue_safe('pending/context',2);controller('UNSENT_BATCH_KILLED','BATCH_READY')
   ready=json.loads((work/'LIVE_TARGET/READY.json').read_text());transition=call(ready,'/advance',{'token':admin['TARGET']});(work/'CONTEXT_TRANSITION.json').write_text(js(transition)+'\n')
   probe=candidates(0);require(probe,'71_CONTEXT_PROBE');queue(work,'context/probe',probe[0]);controller('CONTEXT_BEFORE_KILLED','CONTEXT_BEFORE_FENCE');controller('CONTEXT_FENCE_KILLED','CONTEXT_FENCE_DURABLE');controller('CONTEXT_RECOVERED')
  for i,q in enumerate((e1,e2)):queue(work,'terminal/fallback/'+str(i),q)
  controller('FINAL_FALLBACKS');c=database();state={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')};require(state['mode']=='SAFE_FALLBACK' and state['revision']==3,'71_FINAL_MODE')
  require(c.execute('SELECT body FROM c70_original').fetchone()[0]==original and parents==[list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")],'71_SOURCE_PARENTS_UNCHANGED')
  cancelled=c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0];effects=c.execute('SELECT count(*) FROM receiver').fetchone()[0];require(cancelled==4 and effects==(3 if variant=='LATE_EMPTY' else 2),'71_EFFECT_COUNTS');require(all(p.poll() is None for p in processes),'71_SAME_SERVICES')
  report={'status':'PASS_C71_CONTINUOUS_SCHEMA_LIFECYCLE','variant':variant,'family_sizes':[len(hs),len(after)],'cancelled_pending':cancelled,'retained_effects':effects,'real_sigkills':len(faults),'controller_runs':runs,'final_mode':state['mode'],'final_revision':state['revision'],'private_rule_sha256':dg(rule),'same_rule_throughout':True,'source_sha256':sha((code/'CONTROLLER_C71.py').read_bytes()),'current_controller_sha256':sha((code/'CONTROLLER_C77.py').read_bytes())};c.close()
  (work/'FAULT_EVIDENCE.json').write_text(js(faults)+'\n');(work/'RUN_REPORT_C71.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k!='controller_runs'}),flush=True)
 finally:
  for p in processes:
   if p.poll() is None:p.terminate();p.wait(timeout=10)
  for f in logs:f.close()

def run(work,code):
 work=Path(work);require(not work.exists(),'71_SUITE_EXISTS');work.mkdir(parents=True)
 for variant in CASES:
  log=work/(variant+'.log')
  with log.open('xb') as f:p=subprocess.run([sys.executable,'-I','-B','-S',str(Path(code)/'RUN_CONTEXT_C77.py'),'--code',str(code),'--work',str(work/variant),'--case',variant],stdout=f,stderr=subprocess.STDOUT,timeout=900)
  require(p.returncode==0,'71_CASE_'+variant+'_'+log.read_text()[-4500:]);print('C71_SCENARIO='+variant+'_PASS',flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--case',choices=CASES);a=p.parse_args()
 if a.case:run_case(a.work,a.code,a.case)
 else:run(a.work,a.code)
