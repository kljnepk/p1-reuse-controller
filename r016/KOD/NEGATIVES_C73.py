"""Current-guard/semantic-boundary mutations on the actual C73 measurements."""
import argparse,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C73 import audit
from AUDIT_C72 import ck,read,js,dg
from NEGATIVES_C72 import edit,sql

def boot_stats(root,field,value):
 p=root/'WORLD_0/P1/MACHINE.sqlite';c=sqlite3.connect(p);pid,s=c.execute("SELECT pid,stats FROM c73_boots WHERE state='CLOSED' LIMIT 1").fetchone();v=json.loads(s);v[field]=value;c.execute('UPDATE c73_boots SET stats=? WHERE pid=?',(js(v),pid));c.commit();c.close()
def rehash_binding(root):
 c=sqlite3.connect(root/'WORLD_0/P1/MACHINE.sqlite');b=json.loads(c.execute('SELECT body FROM c73_binding').fetchone()[0]);b['GUARD_C73.py']='0'*64;c.execute('UPDATE c73_binding SET body=?,digest=?',(js(b),dg(b)));c.commit();c.close()
def run(work,code):
 work=Path(work);baseline=audit(work,code);ck(read(work/'AUDIT_RESULT_C73.json')==baseline,'73_NEGATIVE_BASELINE');base='WORLD_0/P1/';m=base+'MACHINE.sqlite';report=base+'RUN_C72.json';cases=[
 ('CURRENT_BINDING_REMOVED',lambda r:sql(r,m,'DELETE FROM c73_binding')),
 ('CURRENT_BINDING_FALSE_REHASHED',rehash_binding),
 ('GUARD_BOOT_FALSE_SOURCE',lambda r:sql(r,m,"UPDATE c73_boots SET guard_sha='wrong'")),
 ('CLOSED_GUARD_MISSING',lambda r:sql(r,m,"UPDATE c73_boots SET state='OPEN'")),
 ('ACTUAL_CLIENT_BOOT_REMOVED',lambda r:sql(r,m,'DELETE FROM c73_boots WHERE pid=(SELECT min(pid) FROM c73_boots)')),
 ('FALSE_GUARD_COUNTERS',lambda r:boot_stats(r,'calls',0)),
 ('PRIVATE_ORACLE_ATTEMPT_HIDDEN',lambda r:boot_stats(r,'private_oracle_blocked',1)),
 ('VALUE_EQUALITY_INSTEAD_OF_IDENTITY',lambda r:boot_stats(r,'key','CODE_OBJECT_EQUALITY')),
 ('FALSE_CURRENT_ENTRYPOINT',lambda r:edit(r,report,lambda v:v.__setitem__('controller_entrypoint','CONTROLLER_C71.py'))),
 ('TIMEOUT_SILENTLY_INCREASED',lambda r:edit(r,report,lambda v:v.__setitem__('client_timeout_seconds',900))),
 ('REQUEST_STATE_SEMANTICS_CHANGED',lambda r:sql(r,m,"UPDATE l_inbox SET attempt=attempt+1 WHERE id='request/0'")),
 ('FAMILY_MODELS_CHANGED',lambda r:sql(r,m,"UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2")),
 ('CERTIFIED_SCOPE_CHANGED',lambda r:sql(r,m,"UPDATE certificates SET box='{}' WHERE domain='JOINT'")),
 ('SUMMARY_WRONG_COMPLETENESS',lambda r:edit(r,'AUDIT_RESULT_C73.json',lambda v:v.__setitem__('engine_execution_complete',not v['engine_execution_complete']))),
 ]
 passed=[]
 for name,fn in cases:
  with tempfile.TemporaryDirectory(prefix='C73_NEG_',dir=work.parent) as d:
   target=Path(d)/'MEASUREMENT';shutil.copytree(work,target);fn(target)
   try:ck(audit(target,code)==read(target/'AUDIT_RESULT_C73.json'),'73_SUMMARY_RECOMPUTATION')
   except AssertionError as e:ck(str(e).startswith('AUDIT_C72_'),'73_EXPECTED_AUDIT_REFUSAL');passed.append({'name':name,'rejection':str(e)})
   else:raise AssertionError('73_UNEXPECTED_ACCEPT_'+name)
 with tempfile.TemporaryDirectory(prefix='C73_CLASSIFY_',dir=work.parent) as d:
  target=Path(d)/'MEASUREMENT';shutil.copytree(work,target)
  def fail(v):v.update(status='ENGINE_FAILURE_RECORDED',failure='SYNTHETIC_NONZERO_EXIT_AFTER_FINAL_WRITE');v['runs'][-1]['returncode']=1
  edit(target,report,fail);partial=audit(target,code);ck(partial['engine_execution_complete'] is False and partial['status']=='RECORDED_C73_INCOMPLETE_NOT_ACCEPTED','73_INCOMPLETE_NOT_PASS')
 result={'status':'PASS_C73_GUARD_AND_SEMANTIC_FALSIFICATIONS','count':len(passed),'rehashed_binding':1,'incomplete_execution_not_accepted':True,'cases':passed};(work/'NEGATIVE_RESULT_C73.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
