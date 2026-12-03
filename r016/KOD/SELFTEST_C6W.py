"""Source/checkpoint regression plus final-boundary gates on real E1 copies."""
import argparse,copy,fcntl,json,sqlite3,subprocess,sys,tempfile,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SELFTEST_C6V import run as prior_v
from SELFTEST_C6S import run as prior_s,NoNetwork
from CHECKPOINTS_C6W import RecheckedBridge,execution_guard
from SOURCE_C6R import validate
from KERNEL_C6D import dg,js

def run(work,code):
 work=Path(work);code=Path(code);v=prior_v(work/'REGRESSION',code);s=prior_s(work/'CHECKPOINTS',code);cases=[]
 def prepare():
  src=sqlite3.connect('file:'+str((work/'CHECKPOINTS/NORMAL/MACHINE.sqlite').resolve())+'?mode=ro',uri=True);c=sqlite3.connect(':memory:',isolation_level=None);src.backup(c);src.close();c.row_factory=sqlite3.Row
  bound=validate(c);b=object.__new__(RecheckedBridge);b.c=c;b.bound=bound;b.src=bound['bridge']['src'];b.planned=None
  b.graph=types.SimpleNamespace(proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text()),http=NoNetwork());b.sql=types.SimpleNamespace(records=[]);b.j=types.SimpleNamespace(records=[])
  q=copy.deepcopy(bound['coord']);q['graph']['amount']+=1;b.preflight('W:UNIT',q)
  return c,b,q
 c,b,q=prepare();guard=execution_guard(b,'W:UNIT',q['graph'],{'amount'});assert guard['catalog_sha']==dg(b.planned[5]['catalog']) and c.execute("SELECT count(*) FROM w_replay_guards WHERE id='W:UNIT'").fetchone()[0]==1 and not b.graph.http.events;cases.append('ACTUAL_ORIGINAL_PLAN_ACCEPTED_BEFORE_IO')
 before=list(c.iterdump())
 try:execution_guard(b,'W:UNIT',q['graph'],{'amount'})
 except AssertionError as e:assert str(e)=='KERNEL_C6D_W_REPLAY_ALREADY_STARTED' and before==list(c.iterdump());cases.append('REPLAY_BOUNDARY_NOT_REENTERED')
 else:raise AssertionError('W_REPEAT_ACCEPTED')
 c.close()
 def alter_catalog(c,b,q):
  cat=json.loads(c.execute('SELECT body FROM s_checkpoint_store').fetchone()[0]);cat[2]['state']['request']['node_version']='later';cat[2]['state_sha256']=dg(cat[2]['state']);c.execute('UPDATE s_checkpoint_store SET body=?,digest=?',(js(cat),dg(cat)))
 def alter_attempt(c,b,q):
  d=json.loads(c.execute("SELECT body FROM s_checkpoint_attempts WHERE id='W:UNIT'").fetchone()[0]);d['coord']['graph']['amount']+=1;c.execute("UPDATE s_checkpoint_attempts SET body=?,digest=? WHERE id='W:UNIT'",(js(d),dg(d)))
 tests=[
 ('STORED_VERSION_CHANGED_AFTER_SELECTION','W_CATALOG_CHANGED_AFTER_SELECTION',alter_catalog),
 ('CURRENT_VERSION_CHANGED_IN_PLACE','W_PROTOCOL_CHANGED_AFTER_SELECTION',lambda c,b,q:b.graph.proto.update(version='NEW')),
 ('CURRENT_CONTEXT_CHANGED_IN_PLACE','W_PROTOCOL_CHANGED_AFTER_SELECTION',lambda c,b,q:b.graph.proto['profile_definitions'][b.graph.proto['tenants'][b.src['graph_source']['tenant']]].update(_qualification_nonce='NEW')),
 ('SELECTED_BYTES_CHANGED','W_SELECTED_BYTES_CHANGED',lambda c,b,q:b.planned[4].update(safe=False)),
 ('ATTEMPT_COMPLETED','W_ATTEMPT_NOT_PLANNED',lambda c,b,q:c.execute("UPDATE s_checkpoint_attempts SET state='GRAPH_DONE' WHERE id='W:UNIT'")),
 ('ATTEMPT_REMOVED','W_ATTEMPT_NOT_PLANNED',lambda c,b,q:c.execute("DELETE FROM s_checkpoint_attempts WHERE id='W:UNIT'")),
 ('ATTEMPT_HASH_CHANGED','W_ATTEMPT_NOT_PLANNED',lambda c,b,q:c.execute("UPDATE s_checkpoint_attempts SET digest='bad' WHERE id='W:UNIT'")),
 ('ATTEMPT_COORD_RESEALED','W_ATTEMPT_BIND',alter_attempt),
 ('PLAN_REMOVED','W_NO_CHECKPOINT_PLAN',lambda c,b,q:setattr(b,'planned',None)),
 ('REQUEST_CHANGED','W_PLAN_REQUEST_BIND',lambda c,b,q:q['graph'].update(amount=q['graph']['amount']+1)),
 ('SOURCE_STORE_BIND_CHANGED','S_STORE_SEAL',lambda c,b,q:c.execute("UPDATE s_checkpoint_store SET binding_sha='bad'"))]
 for name,reason,change in tests:
  c,b,q=prepare();q=copy.deepcopy(q);change(c,b,q);before=list(c.iterdump())
  try:execution_guard(b,'W:UNIT',q['graph'],{'amount'})
  except AssertionError as e:
   assert str(e)=='KERNEL_C6D_'+reason,(name,str(e));assert before==list(c.iterdump()) and not b.graph.http.events;cases.append(name)
  else:raise AssertionError('W_GATE_ACCEPTED_'+name)
  finally:c.close()
 with tempfile.TemporaryDirectory(prefix='C6W_OWNER_') as tmp:
  lock=Path(tmp)/'CONTROLLER_C6U.lock'
  with lock.open('wb') as owner:
   fcntl.flock(owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6W.py'),'--code',str(code),'--work',tmp],capture_output=True,text=True,timeout=15)
   assert p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout+p.stderr and list(Path(tmp).iterdir())==[lock];cases.append('C6W_SECOND_OWNER_REFUSED_BEFORE_IO')
 result={'status':'PASS_C6W_RUNTIME_GATES','count':v['count']+s['count']+len(cases),'new_count':len(cases),'current_queue_regression_count':v['count'],'checkpoint_source_regression_count':s['count'],'new_cases':cases,'network_calls':0}
 (work/'SELFTEST_RESULT_C6W.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);a=p.parse_args();run(a.work,a.code)
