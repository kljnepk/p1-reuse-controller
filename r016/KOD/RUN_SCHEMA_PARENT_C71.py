"""Supervisor supplies inputs, starts services and injects process/version faults.
It never edits controller families, repairs, checkpoints, plans or certificates.
Private target data is passed only to the separate target process and offline audit.
"""
import argparse,json,os,random,secrets,signal,sqlite3,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,sha
from SCHEMA_C70 import Schema,set_value,clone
from RUNTIME_C70 import call
CASES=('NATIVE','RENAMED_SCALED','LATEST_LEGAL_CP1','NO_LEGAL_CP','THREE_TERM_ABLATION','SEARCH_BUDGET_ABLATION')
def world(index):
 # Different domains and wire encodings; the public declaration contains no
 # hidden coefficients, threshold or decision labels.
 rng=random.Random(170031+index*7919);names=['unit'+str(n)+'.channel'+str(m)+'.reading' for n,m in zip(rng.sample(range(101,999),4),rng.sample(range(101,999),4))];shifts=[rng.randint(-11,11) for _ in names];scale=1 if index==0 else 2;gleft='batch'+str(index)+'.cycle';gright='route'+str(index)+'.position';aux='trace'+str(index)+'.ordinal';gv=-17 if index==0 else 31;left=6;right=2*left-gv
 entries=[]
 for i,p in enumerate(names):entries.append({'path':p,'values':[shifts[i]+scale*v for v in (0,1,2)],'role':'A' if i%2==0 else 'B','multiplier':rng.choice((2,3,5)),'offset':rng.randint(-4,5),'representative_fixed':False})
 entries.extend([{'path':aux,'values':[0,1,2],'role':'A','multiplier':2,'offset':7,'representative_fixed':True},{'path':gleft,'values':[left,left+1],'role':'A','multiplier':3,'offset':-2,'representative_fixed':True},{'path':gright,'values':[right,right+1,right+2],'role':'B','multiplier':2,'offset':3,'representative_fixed':True}])
 g1={'terms':[{'field':gleft,'coefficient':2},{'field':gright,'coefficient':-1}],'value':gv};schema={'schema_id':'C70_SCHEMA_'+str(index),'fields':entries,'g1':g1,'context':'FIXED_CONTEXT_'+str(index),'point_budget':10000}
 def coord(v):
  q={}
  for p,shift,x in zip(names,shifts,v):set_value(q,p,shift+scale*x)
  for p,x in ((aux,1),(gleft,left),(gright,right)):set_value(q,p,x)
  return q
 e1=coord((1,1,0,0));e2=coord((0,0,1,1));negative=clone(e1);set_value(negative,gright,right+1)
 policy={'g1':g1,'terms':[{'field':p,'coefficient':v} for p,v in zip(names,(3,1,-1,-1))],'threshold':sum(a*b for a,b in zip(shifts,(3,1,-1,-1)))+scale}
 return schema,e1,e2,negative,policy,aux

def queue(work,ident,q):
 c=sqlite3.connect(Path(work)/'MACHINE.sqlite',isolation_level=None);c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(ident,js(q)));c.close()
def run_case(work,code,variant):
 work=Path(work).resolve();code=Path(code).resolve();require(not work.exists(),'70_NEW_WORK_ONLY');work.mkdir(parents=True);(work/'PRIVATE').mkdir();schema,e1,e2,negative,policy,aux=world(1 if variant=='RENAMED_SCALED' else 0)
 contract={'profile':'SCHEMA_NATIVE_C70','schema':schema,'source_id':'original/'+variant+'/seed-9','e1':e1,'seed_negative':negative,'max_subset_budget':15,'max_linear_terms':3 if variant=='THREE_TERM_ABLATION' else 4,'linear_coefficients':[-4,-3,-2,-1,1,2,3,4],'linear_search_budget':1 if variant=='SEARCH_BUDGET_ABLATION' else 20000000,'candidate_budget':2048,'max_adaptive_queries':64}
 (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');(work/'SCENARIO.json').write_text(js({'variant':variant,'e2':e2,'auxiliary_field':aux,'world_generation':'DECLARED_REPRODUCIBLE_SERVICE_FIXTURES_NOT_PRIVATE_BENCHMARK','private_policy_passed_to_controller':False})+'\n')
 keys={r:secrets.token_hex(32) for r in ('A','B','TARGET')};admin={r:secrets.token_hex(24) for r in keys};processes=[];logs=[];faults=[];controller_runs=[]
 def controller(tag,fault=None):
  log=work/(tag+'.log');f=log.open('xb');args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C71.py'),'--code',str(code),'--work',str(work)]
  if fault:args+=['--fault',fault]
  p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:
   if fault:
    marker=work/('FAULT_'+fault+'.json');end=time.monotonic()+300
    while not marker.exists():
     require(p.poll() is None,'70_CONTROLLER_EARLY_'+tag+'_'+log.read_text()[-3000:]);require(time.monotonic()<end,'70_FAULT_TIMEOUT_'+tag);time.sleep(.03)
    evidence=json.loads(marker.read_text());require(evidence['pid']==p.pid,'70_FAULT_PID');os.kill(p.pid,signal.SIGKILL);rc=p.wait(timeout=20);require(rc==-9,'70_REAL_SIGKILL');faults.append({**evidence,'returncode':rc,'tag':tag});marker.rename(work/(tag+'_FAULT.json'))
   else:
    rc=p.wait(timeout=400);require(rc==0,'70_CONTROLLER_'+tag+'_'+log.read_text()[-4000:])
   controller_runs.append({'tag':tag,'pid':p.pid,'returncode':rc})
  finally:
   if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait()
   f.close()
 try:
  for role in ('A','B','TARGET'):
   d=work/('LIVE_'+role);d.mkdir();cfg={'role':role,'schema':schema,'key':keys[role],'admin_token':admin[role]}
   if role=='TARGET':cfg.update(policy=policy,upstream_keys={r:keys[r] for r in ('A','B')},peer_ready={r:str(work/('LIVE_'+r)/'READY.json') for r in ('A','B')})
   path=work/'PRIVATE'/(role+'.json');path.write_text(js(cfg)+'\n');log=(d/'SERVICE.log').open('xb');logs.append(log);p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C70.py'),'--work',str(d),'--config',str(path)],stdout=log,stderr=subprocess.STDOUT);processes.append(p);end=time.monotonic()+20
   while not (d/'READY.json').exists():require(p.poll() is None and time.monotonic()<end,'70_SERVICE_NOT_READY_'+role);time.sleep(.03)
  (work/'SERVICES_STARTED.json').write_text(js({'pids':[p.pid for p in processes],'starts':1,'roles':['A','B','TARGET']})+'\n')
  controller('INITIALIZE');c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row;original=c.execute('SELECT body FROM c70_original').fetchone()[0];parents=[list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")];(work/'PARENTS_BEFORE.json').write_text(js(parents)+'\n');c.close()
  match=clone(e1);set_value(match,aux,0);queue(work,'order/matching/71',match);controller('MATCHING_REUSE')
  for role in (('B',) if variant=='LATEST_LEGAL_CP1' else (('A','B') if variant=='NO_LEGAL_CP' else ())):
   ready=json.loads((work/('LIVE_'+role)/'READY.json').read_text());call(ready,'/advance',{'token':admin[role]})
  queue(work,'order/mismatching/94',e2)
  if variant!='NO_LEGAL_CP':controller('SUBSET_KILLED','SUBSET_DURABLE')
  controller('REPAIR_RECOVERED')
  c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row;state=dict(c.execute('SELECT key,value FROM l_state'));mode=json.loads(state['mode']);revision=json.loads(state['revision']);job=c.execute('SELECT * FROM l_repairs').fetchone();data=json.loads(job['data']);require(c.execute('SELECT body FROM c70_original').fetchone()[0]==original,'70_ORIGINAL_CHANGED');c.close()
  success=variant in ('NATIVE','RENAMED_SCALED','LATEST_LEGAL_CP1')
  if success:
   require(mode=='READY' and revision==2 and job['stage']=='DONE' and data['probes']>0 and all(len(h['terms'])==4 for h in data['models']),'70_SCHEMA_REPAIR_RESULT')
   sc=Schema(schema);c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
   for label in ('ALLOW','DENY'):
    cert=c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND label=? AND status='ACTIVE'",(label,)).fetchone();seen={r[0] for r in c.execute("SELECT coord FROM paid WHERE domain='JOINT'")};q=next(q for q in sc.box_points(json.loads(cert['box'])) if js(q) not in seen);queue(work,'later/'+label,q)
   c.close();controller('REMOTE_KILLED','REMOTE_COMMIT');controller('REMOTE_RECONCILED_AND_POSTCHECKED')
  else:
   require(mode=='SAFE_FALLBACK' and job['stage']=='OFF_FINAL','70_ABLATION_FAIL_CLOSED');queue(work,'later/fallback',e2);controller('FALLBACK_AFTER_RESTART')
  queue(work,'outside/G1',negative);controller('OUTSIDE_G1')
  c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
  require(c.execute('SELECT body FROM c70_original').fetchone()[0]==original,'70_ORIGINAL_FINAL_CHANGED');require(parents==[list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")],'70_OTHER_CLASSES_CHANGED')
  effects=c.execute('SELECT count(*) FROM receiver').fetchone()[0];subsets=c.execute('SELECT count(*) FROM l_subsets').fetchone()[0];require(effects==(2 if success else 0) and subsets==(0 if variant=='NO_LEGAL_CP' else 15),'70_EFFECT_SUBSET_COUNTS')
  report={'status':'PASS_C70_SCHEMA_SCENARIO','variant':variant,'mode':mode,'revision':revision,'delta_fields':data['delta_fields'],'delta_subsets':subsets,'active_queries':data['probes'],'surviving_h':len(data['models']),'retained_effects':effects,'real_sigkills':len(faults),'reason':data.get('off_reason'),'controller_runs':controller_runs,'source_hashes':{n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C71.py','CONTROLLER_SCHEMA_C70.py','SCHEMA_C70.py','RUNTIME_C70.py','SERVICE_C70.py')}}
  c.close();require(all(p.poll() is None for p in processes),'70_SERVICES_RESTARTED');(work/'FAULT_EVIDENCE.json').write_text(js(faults)+'\n');(work/'RUN_REPORT_C70.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k not in ('controller_runs','source_hashes','delta_fields')}),flush=True)
 finally:
  for p in processes:
   if p.poll() is None:p.terminate();p.wait(timeout=10)
  for f in logs:f.close()

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'70_SUITE_EXISTS');work.mkdir(parents=True)
 for mode in CASES:
  log=work/(mode+'.log')
  with log.open('xb') as f:p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'RUN_SCHEMA_PARENT_C71.py'),'--code',str(code),'--work',str(work/mode),'--case',mode],stdout=f,stderr=subprocess.STDOUT,timeout=600)
  require(p.returncode==0,'70_CASE_'+mode+'_'+log.read_text()[-5000:]);print('C70_SCENARIO='+mode+'_PASS',flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--case',choices=CASES);a=p.parse_args()
 if a.case:run_case(a.work,a.code,a.case)
 else:run(a.work,a.code)
