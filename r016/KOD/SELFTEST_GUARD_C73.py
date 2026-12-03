"""Original-vs-current guard decisions, identity collision and real profile execution."""
import argparse,json,sys,time,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6Y import OracleCallGuard,BLOCKED_MODULES
from CONTROLLER_C71 import Controller as Parent
from CONTROLLER_C73 import Controller
from GUARD_C73 import CallGuard

def original(oracle):
 def parent(frame,what,arg):
  oracle(frame,what,arg)
  if what=='call' and frame.f_code.co_filename.rsplit('/',1)[-1]=='SERVICE_C70.py':raise RuntimeError('STOP_C70_PRIVATE_WORKER_CODE_CALL')
 def guard(frame,what,arg):
  parent(frame,what,arg)
  if what=='call' and Path(frame.f_code.co_filename).name=='SERVICE_C71.py':raise RuntimeError('STOP_C71_PRIVATE_WORKER_CODE_CALL')
 return guard

def code_for(filename,name):
 ns={};exec(compile('def '+name+'():\n return 7\n',filename,'exec'),ns);return ns[name].__code__
def call_result(guard,oracle,frame,kind):
 try:guard(frame,kind,None);value=('ALLOW',None)
 except RuntimeError as e:value=('BLOCK',str(e))
 return value+(oracle.blocked_calls,oracle.allowed_calls)
def run(out):
 files=sorted(BLOCKED_MODULES)+['SERVICE_C70.py','SERVICE_C71.py','OBSERVATION_SCOPE_C6Y.py','NORMAL.py','SERVICE_C71.py/','SERVICE_C71.py/.','./SERVICE_C70.py','nested//SERVICE_C71.py'];names=['make_proof','truth','label','predict','normal'];events=['call','return','c_call','c_return','c_exception'];oldoracle=OracleCallGuard();neworacle=OracleCallGuard();old=original(oldoracle);new=CallGuard(neworacle);checks=0
 for filename in files:
  for name in names:
   frame=types.SimpleNamespace(f_code=code_for(filename,name))
   for event in events:
    for _ in range(2):
     assert call_result(old,oldoracle,frame,event)==call_result(new,neworacle,frame,event),(filename,name,event);checks+=1
 # Distinct code objects can compare equal despite having different filenames.
 allowed=code_for('NORMAL.py','normal');denied=code_for('SERVICE_C71.py','normal');assert allowed is not denied
 for code in (allowed,denied,allowed,denied):
  frame=types.SimpleNamespace(f_code=code);assert call_result(old,oldoracle,frame,'call')==call_result(new,neworacle,frame,'call');checks+=1
 # Capacity saturation never grants permission; no reliance on global policy snapshots.
 limited=CallGuard(OracleCallGuard(),capacity=1);a=types.SimpleNamespace(f_code=allowed);b=types.SimpleNamespace(f_code=denied);limited(a,'call',None)
 for _ in range(2):
  try:limited(b,'call',None)
  except RuntimeError as e:assert str(e)=='STOP_C71_PRIVATE_WORKER_CODE_CALL';checks+=1
  else:raise AssertionError('CAPACITY_BYPASS')
 candidate=types.SimpleNamespace(f_code=code_for('DYNAMIC.py','truth'));o=OracleCallGuard();g=CallGuard(o);g(candidate,'call',None);BLOCKED_MODULES.add('DYNAMIC.py')
 try:
  try:g(candidate,'call',None)
  except RuntimeError as e:assert str(e)=='STOP_C6Y_PRIVATE_ORACLE_CALL:DYNAMIC.py:truth';checks+=1
  else:raise AssertionError('MUTATED_POLICY_BYPASS')
 finally:BLOCKED_MODULES.remove('DYNAMIC.py')
 for name in ('repair_step','request_step','drain','paid','send_outbox','ack','init'):
  assert getattr(Controller,name) is getattr(Parent,name),name;checks+=1
 # Active profiler blocks entry before a function body executes, on both cold/hot cache.
 for filename,name in [('SERVICE_C70.py','normal'),('SERVICE_C71.py','normal'),('RUNTIME_C6L.py','truth')]:
  ns={'sentinel':[]};exec(compile('def '+name+'():\n sentinel.append(1)\n',filename,'exec'),ns);oracle=OracleCallGuard();guard=CallGuard(oracle)
  for _ in range(2):
   sys.setprofile(guard)
   try:
    try:ns[name]()
    except RuntimeError:assert ns['sentinel']==[];checks+=1
    else:raise AssertionError('BODY_EXECUTED')
   finally:sys.setprofile(None)
 result={'status':'PASS_C73_EQUIVALENT_GUARD','checks':checks,'identity_collision_tested':True,'equal_code_distinct_filename':allowed==denied,'real_profile_body_blocks':6,'cache_capacity_refusal':True,'live_oracle_policy_retained':True,'p1_methods_inherited_unchanged':7,'scope':'Python-level guard, not OS isolation'};Path(out).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--out',required=True);a=p.parse_args();run(a.out)
