"""Schema, original-checkpoint and actual-controller trust-boundary tests."""
import argparse,importlib.util,json,os,shutil,sqlite3,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SCHEMA_C70 import Schema,clone,set_value
from RUNTIME_C70 import choose_checkpoint,NoCheckpoint
from CONTROLLER_SCHEMA_C70 import Controller
from CONTROLLER_C6U import Controller as Durable
from CONTROLLER_C6M import Controller as AckParent
from KERNEL_C6D import dg,js
from RUNTIME_C6U import dispatch_binding

def run(work,code):
 work=Path(work);code=Path(code);source=work/'NATIVE';contract=json.loads((source/'PUBLIC_CONTRACT.json').read_text());sc=Schema(contract['schema']);cases=[]
 def ok(name,v):
  assert v,name
  cases.append(name)
 def reject(name,reason,fn):
  try:fn()
  except (AssertionError,RuntimeError,ValueError) as e:ok(name,reason in str(e))
  else:raise AssertionError('UNEXPECTED_ACCEPT_'+name)
 q=contract['e1'];ok('ACTUAL_NEW_SCHEMA_ACCEPTED',sc.valid(q));p=sc.names[0];v=sc.by_name[p]['values'][0]
 extra=clone(q);extra['undeclared']=1;ok('EXTRA_FIELD_REFUSED',not sc.valid(extra))
 boolean=clone(q);set_value(boolean,p,True);ok('BOOL_NOT_INTEGER_COORDINATE',not sc.valid(boolean))
 outside=clone(q);set_value(outside,p,max(sc.by_name[p]['values'])+100);ok('OUTSIDE_PUBLIC_DOMAIN_REFUSED',not sc.valid(outside))
 broken=clone(contract['schema']);broken['fields'].append(broken['fields'][0]);reject('DUPLICATE_PATH_REFUSED','70_SCHEMA_NAMES',lambda:Schema(broken))
 broken=clone(contract['schema']);broken['g1']['terms'][0]['field']='absent.value';reject('G1_UNDECLARED_FIELD_REFUSED','70_PUBLIC_G1',lambda:Schema(broken))
 patched=sc.patch(q,{p:v});ok('TRIAL_COPY_PRESERVES_ORIGINAL',patched is not q and q==contract['e1']);ok('REQUEST_AND_PREPARED_CONSISTENT',sc.coherent(patched,sc.prepared(patched)))
 reject('PATCH_UNKNOWN_FIELD_REFUSED','70_PATCH_UNKNOWN',lambda:sc.patch(q,{'absent.value':1}))
 b=sc.prepared(q);b[p]+=1;ok('INCOHERENT_PREPARED_FIELD_REFUSED',not sc.coherent(q,b))
 c=sqlite3.connect(source/'MACHINE.sqlite');original=json.loads(c.execute('SELECT body FROM c70_original').fetchone()[0]);replay=json.loads(c.execute('SELECT body FROM c70_replays LIMIT 1').fetchone()[0]);c.close();status=replay['versions_checked'];checkpoints=original['checkpoints']
 ok('LATEST_CHECKPOINT_IS_TWO',choose_checkpoint(checkpoints,sc,status,replay['patch'])['body']['stage']==2)
 changed=clone(status);changed['B']['version']+=1;ok('REAL_VERSION_MODEL_SELECTS_EARLIER_CP',choose_checkpoint(checkpoints,sc,changed,replay['patch'])['body']['stage']==1)
 changed['A']['version']+=1;reject('NO_COMPATIBLE_CHECKPOINT_REFUSED','70_NO_LEGAL_ORIGINAL_CHECKPOINT',lambda:choose_checkpoint(checkpoints,sc,changed,replay['patch']))
 false=clone(checkpoints);false[-1]['body']['prepared'][p]=999;reject('CHECKPOINT_BYTES_REHASH_REQUIRED','70_CHECKPOINT_HASH_SCHEMA',lambda:choose_checkpoint(false,sc,status,replay['patch']))
 changed=clone(status);changed['A']['context']='OTHER_CONTEXT';reject('CHECKPOINT_CONTEXT_REFUSED','70_NO_LEGAL_ORIGINAL_CHECKPOINT',lambda:choose_checkpoint(checkpoints,sc,changed,replay['patch']))
 ok('DURABLE_SCHEDULER_IS_EXISTING_C6U',Controller.drain is Durable.drain)
 ok('DURABLE_DISPATCH_IS_EXISTING_C6U',Controller.send_outbox is Durable.send_outbox)
 ok('ACK_IS_EXISTING_C6M',Controller.ack is AckParent.ack)
 with tempfile.TemporaryDirectory(prefix='C70_ACTUAL_GATES_') as tmp:
  physical=Path(tmp)/'physical';physical.mkdir();alias=Path(tmp)/'work-alias';alias.symlink_to(physical.resolve(),target_is_directory=True)
  code_alias=Path(tmp)/'code-alias';code_alias.symlink_to(code.resolve(),target_is_directory=True)
  target=alias/'actual';shutil.copytree(source,target)
  file_alias=Path(tmp)/'private-file-alias';file_alias.symlink_to((target/'PRIVATE/TARGET.json').resolve())
  dir_alias=Path(tmp)/'private-dir-alias';dir_alias.symlink_to((target/'PRIVATE').resolve(),target_is_directory=True)
  db_alias=Path(tmp)/'db-alias';db_alias.symlink_to((target/'LIVE_TARGET/PHYSICAL.sqlite').resolve())
  (target/'PRIVATE_NEIGHBOR').write_text('PUBLIC_SENTINEL')
  obj=Controller(code_alias,target)
  try:
   ok('CONTROLLER_WORK_ROOT_CANONICAL',obj.work==target.resolve())
   ok('CONTROLLER_CODE_ROOT_CANONICAL',obj.code==code.resolve())
   ok('ACTUAL_SOURCE_GATE_ACCEPTS_ORIGINAL',obj.j.original()==original)
   reject('CONTROLLER_PRIVATE_FILE_READ_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:(target/'PRIVATE/TARGET.json').read_text())
   reject('PRIVATE_CANONICAL_PATH_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:(target.resolve()/'PRIVATE/TARGET.json').read_text())
   reject('PRIVATE_FILE_ALIAS_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',file_alias.read_bytes)
   reject('PRIVATE_DIRECTORY_ALIAS_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:(dir_alias/'TARGET.json').read_text())
   reject('PRIVATE_PARENT_TRAVERSAL_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:(target/'PRIVATE/../PRIVATE/TARGET.json').read_text())
   reject('PRIVATE_BYTES_PATH_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:open(os.fsencode(target/'PRIVATE/TARGET.json'),'rb'))
   reject('PRIVATE_OS_OPEN_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:os.open(target/'PRIVATE/TARGET.json',os.O_RDONLY))
   reject('CONTROLLER_PRIVATE_SQLITE_READ_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:sqlite3.connect(target/'LIVE_TARGET/PHYSICAL.sqlite'))
   reject('PRIVATE_SQLITE_FILE_ALIAS_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ',lambda:sqlite3.connect(db_alias))
   ok('PUBLIC_SIMILAR_PREFIX_ALLOWED',(target/'PRIVATE_NEIGHBOR').read_text()=='PUBLIC_SENTINEL')
   spec=importlib.util.spec_from_file_location('worker_probe',code/'SERVICE_C70.py');module=importlib.util.module_from_spec(spec)
   try:reject('ACTUAL_WORKER_IMPORT_BLOCKED_BEFORE_BODY','STOP_C70_PRIVATE_WORKER_CODE_CALL',lambda:spec.loader.exec_module(module))
   finally:sys.setprofile(obj.profile_guard)
   before=list(obj.c.iterdump());p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C70.py'),'--code',str(code),'--work',str(target)],capture_output=True,text=True,timeout=20);ok('SECOND_CONTROLLER_REFUSED_BEFORE_DATABASE_CHANGE',p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout+p.stderr and before==list(obj.c.iterdump()))
   saved=obj.c.execute('SELECT details FROM checkpoints ORDER BY stage LIMIT 1').fetchone()[0];obj.c.execute("UPDATE checkpoints SET details='{}' WHERE stage=1");reject('ALTERED_STORED_CHECKPOINT_REFUSED','70_ORIGINAL_CP_STORE',obj.j.original);obj.c.execute('UPDATE checkpoints SET details=? WHERE stage=1',(saved,))
   ident=obj.c.execute('SELECT id FROM l_outbox ORDER BY id LIMIT 1').fetchone()[0];obj.c.execute("UPDATE l_outbox SET state='INTENT' WHERE id=?",(ident,));obj.c.execute("UPDATE issues SET status='PENDING' WHERE id=?",(ident,));obj.c.execute('DELETE FROM u_dispatch WHERE id=?',(ident,));row,payload=dispatch_binding(obj.c,ident,obj.j);ok('CURRENT_DISPATCH_WITH_NATIVE_SCHEMA',row['id']==ident and obj.sc.valid(payload['coord']))
   cert=obj.c.execute('SELECT * FROM certificates WHERE id=(SELECT certificate FROM issues WHERE id=?)',(ident,)).fetchone();proof=json.loads(cert['proof']);proof['universal_equivalence_claim']=True;obj.c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(proof),cert['id']));reject('GENERIC_PROOF_CANNOT_BE_STRENGTHENED','U_DISPATCH_PAYLOAD',lambda:dispatch_binding(obj.c,ident,obj.j))
  finally:obj.close()
  for name,change in [('MAX_TERMS',lambda x:x.update(max_linear_terms=5)),('G1',lambda x:x['schema']['g1'].update(value=999)),('SCHEMA_ENCODING',lambda x:x['schema']['fields'][0].update(multiplier=17)),('SEARCH_BUDGET',lambda x:x.update(linear_search_budget=1))]:
   dst=Path(tmp)/name;shutil.copytree(source,dst);p=dst/'PUBLIC_CONTRACT.json';data=json.loads(p.read_text());change(data);p.write_text(js(data)+'\n');result=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C70.py'),'--code',str(code),'--work',str(dst)],capture_output=True,text=True,timeout=20);ok('RESTART_REFUSES_'+name,result.returncode!=0 and '70_RESTART_CONTRACT_OR_CODE_CHANGED' in result.stdout+result.stderr)
 report={'status':'PASS_C70_SCHEMA_RUNTIME_GATES','count':len(cases),'cases':cases,'network_calls_in_gate_tests':0,'uses_actual_schema_run_fixture':True};(work/'SELFTEST_RESULT_C70.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k!='cases'}));return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
