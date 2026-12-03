"""Frozen C71 experiment: identical prespecified streams, all calls retained."""
import argparse,json,os,platform,resource,secrets,sqlite3,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,sha,require
def usage():
 r=resource.getrusage(resource.RUSAGE_CHILDREN);return r.ru_utime+r.ru_stime
def run_arm(work,code,world,arm):
 work=Path(work).resolve();code=Path(code).resolve();require(not work.exists(),'72_NEW_ARM');work.mkdir(parents=True);(work/'PRIVATE').mkdir();(work/'INPUTS').mkdir();contract=json.loads(js(world['contract']))
 if arm=='P1_RESTRICTED':contract['max_linear_terms']=1
 (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n');keys={r:secrets.token_hex(32) for r in ('A','B','TARGET')};procs=[];logs=[];runs=[];wall=time.perf_counter();cpu=usage();client_cpu=0.;setup=0.;failure=None
 def client(tag,request=None):
  nonlocal client_cpu
  f=(work/(tag+'.log')).open('xb');args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)] if arm.startswith('P1') else [sys.executable,'-I','-B','-S',str(code/'BASELINE_C72.py'),'--work',str(work),'--request',str(request),'--mode',arm]
  if arm.startswith('P1') and request is not None:args+=['--result',json.loads(Path(request).read_text())['id']]
  t=time.perf_counter();u=usage();p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:rc=p.wait(timeout=180)
  except subprocess.TimeoutExpired:os.killpg(p.pid,9);rc=p.wait();
  finally:f.close()
  elapsed=time.perf_counter()-t;used=usage()-u;client_cpu+=used;record={'tag':tag,'pid':p.pid,'returncode':rc,'wall_seconds':elapsed,'cpu_seconds':used};runs.append(record);return rc
 try:
  for role in ('A','B','TARGET'):
   d=work/('LIVE_'+role);d.mkdir();cfg={'role':role,'schema':contract['schema'],'key':keys[role],'admin_token':secrets.token_hex(20)}
   if role=='TARGET':cfg.update(policy=world['private_policy'],upstream_keys={r:keys[r] for r in ('A','B')},peer_ready={r:str(work/('LIVE_'+r)/'READY.json') for r in ('A','B')})
   cp=work/'PRIVATE'/(role+'.json');cp.write_text(js(cfg)+'\n');f=(d/'SERVICE.log').open('xb');logs.append(f);p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C71.py'),'--work',str(d),'--config',str(cp)],stdout=f,stderr=subprocess.STDOUT);procs.append(p);end=time.monotonic()+20
   while not (d/'READY.json').exists():require(p.poll() is None and time.monotonic()<end,'72_SERVICE_START');time.sleep(.03)
  if arm.startswith('P1') and client('INITIALIZE')!=0:failure='INITIALIZATION_FAILED'
  setup=time.perf_counter()-wall
  for index,item in enumerate(world['requests']):
   if failure:break
   ip=work/'INPUTS'/(str(index)+'.json');ip.write_text(js(item)+'\n')
   if arm.startswith('P1'):
    c=sqlite3.connect(work/'MACHINE.sqlite');c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(item['id'],js(item['coord'])));c.commit();c.close()
   rc=client('REQUEST_'+str(index),ip)
   if rc==0 and arm.startswith('P1'):
    lines=[s[len('C76_RESULT='):] for s in (work/('REQUEST_'+str(index)+'.log')).read_text().splitlines() if s.startswith('C76_RESULT=')];require(len(lines)==1,'76_ONE_EXPLICIT_RESULT');body=json.loads(lines[0]);require(body['request_id']==item['id'],'76_RESULT_ID');(work/'RETURNS').mkdir(exist_ok=True);(work/'RETURNS'/(str(index)+'.json')).write_text(js(body)+'\n')
   if rc!=0:failure='CLIENT_FAILURE_AT_'+str(index)
  require(all(p.poll() is None for p in procs),'72_SERVICE_FAILURE')
 finally:
  for p in procs:
   if p.poll() is None:p.terminate();p.wait(timeout=10)
  for f in logs:f.close()
 report={'world':world['id'],'arm':arm,'status':'COMPLETE' if failure is None else 'ENGINE_FAILURE_RECORDED','failure':failure,'submitted_requests':sum(r['tag'].startswith('REQUEST_') for r in runs),'requested_requests':len(world['requests']),'setup_wall_seconds':setup,'total_wall_seconds':time.perf_counter()-wall,'client_cpu_seconds':client_cpu,'total_children_cpu_seconds':usage()-cpu,'runs':runs,'service_pids':[p.pid for p in procs],'services_started_once':True,'host':platform.system(),'python':sys.version.split()[0],'request_stream_sha256':dg(world['requests']),'engine_sha256':sha((code/'CONTROLLER_C71.py').read_bytes()),'controller_entrypoint':'CONTROLLER_C81.py' if arm.startswith('P1') else 'BASELINE_C72.py','current_controller_sha256':sha((code/'CONTROLLER_C81.py').read_bytes()),'guard_sha256':sha((code/'GUARD_C73.py').read_bytes()),'client_timeout_seconds':180};(work/'RUN_C72.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(js({k:v for k,v in report.items() if k not in ('runs','service_pids')}),flush=True)
def run(work,code,challenge):
 work=Path(work);code=Path(code).resolve();challenge=Path(challenge).resolve();d=json.loads(challenge.read_text());freeze=json.loads((code/'ENGINE_FREEZE_C72.json').read_text());require(sha((code/'ENGINE_FREEZE_C72.json').read_bytes())==d['freeze_sha256'] and all(sha((code/n).read_bytes())==h for n,h in freeze['engine_sha256'].items()),'72_ENGINE_FREEZE')
 require(not work.exists(),'72_SUITE_EXISTS');work.mkdir(parents=True);(work/'CHALLENGE_C72.json').write_bytes(challenge.read_bytes())
 for w in d['worlds']:
  for arm in d['arms']:
   log=work/(w['id']+'_'+arm+'.log')
   with log.open('xb') as f:r=subprocess.run([sys.executable,'-I','-B','-S',str(code/'RUN_MEASUREMENT_C81.py'),'--code',str(code),'--work',str(work/w['id']/arm),'--challenge',str(challenge),'--world',w['id'],'--arm',arm],stdout=f,stderr=subprocess.STDOUT,timeout=1200)
   require(r.returncode==0,'72_PROTOCOL_FAILURE_'+w['id']+'_'+arm+'_'+log.read_text()[-3000:]);print('C72_ARM='+w['id']+'_'+arm+'_RECORDED',flush=True)
 require(all(sha((code/n).read_bytes())==h for n,h in freeze['engine_sha256'].items()),'72_ENGINE_CHANGED_DURING_RUN')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--challenge',required=True);p.add_argument('--world');p.add_argument('--arm');a=p.parse_args()
 if a.world:run_arm(a.work,a.code,next(w for w in json.loads(Path(a.challenge).read_text())['worlds'] if w['id']==a.world),a.arm)
 else:run(a.work,a.code,a.challenge)
