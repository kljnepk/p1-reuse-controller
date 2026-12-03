"""Evidence authority gates on a real pre-dispatch checkpoint; no network."""
import argparse,copy,json,sqlite3,sys,types,fcntl,subprocess,tempfile
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SELFTEST_C6X import run as prior
from OBSERVATION_SCOPE_C6Y import ObservationJoin,replace_transport
import SELFTEST_C6U
from CONTROLLER_C6Y import OracleCallGuard
from RUNTIME_C6T import ProofJoin as PrivateOracle
from KERNEL_C6D import js,dg

def extra(work,code):
 work=Path(work);cases=[]
 def prepare():
  source=sqlite3.connect('file:'+str((work/'CONSENSUS_LIFECYCLE/SNAPSHOTS/REV2_READY.sqlite').resolve())+'?mode=ro',uri=True);c=sqlite3.connect(':memory:',isolation_level=None);source.backup(c);source.close();c.row_factory=sqlite3.Row
  cert=c.execute("SELECT * FROM certificates WHERE id='C6D:JOINT:2:ALLOW'").fetchone();proof=json.loads(cert['proof']);j=object.__new__(ObservationJoin);j.k=types.SimpleNamespace(c=c);j.epoch=cert['epoch'];j.source_sha=proof['source_sha'];j.phase=proof['phase'];j.admin_receipt=json.loads(c.execute("SELECT value FROM l_state WHERE key='certifier_binding'").fetchone()[0]);j.admin_receipts={j.phase:j.admin_receipt}
  args=[json.loads(cert['box']),cert['label'],cert['epoch'],2,proof['h_sha'],proof['anchor_sha']];return c,j,args,proof
 c,j,args,p=prepare();assert j.make_proof(*args)==p and p['universal_equivalence_claim'] is False;cases.append('ACTUAL_OBSERVATION_AUTHORITY_ACCEPTED_WITHOUT_ORACLE')
 old={**p,'kind':'C6M_TRUSTED_PRIVATE_JOIN_CONTRACT'};assert j.verify_proof(old,*args) is False;cases.append('OLD_PRIVATE_CERTIFICATE_NOT_RELABELED');c.close()
 def evidence(c,fn):
  r=c.execute("SELECT evidence FROM family WHERE domain='JOINT' AND revision=2").fetchone();ids=json.loads(r[0]);fn(ids);c.execute("UPDATE family SET evidence=? WHERE domain='JOINT' AND revision=2",(js(ids),))
 def job(c,fn):
  r=c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone();d=json.loads(r[0]);fn(d);c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:1'",(js(d),))
 tests=[
 ('PARENT_OFF','PARENT_SCOPE',lambda c,j,a:c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='GRAPH'")),
 ('FAMILY_OFF','ACTIVE_FAMILY',lambda c,j,a:c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'")),
 ('EMPTY_H','FAMILY_BIND',lambda c,j,a:c.execute("UPDATE family SET models='[]' WHERE domain='JOINT'")),
 ('WRONG_H_DIGEST','FAMILY_BIND',lambda c,j,a:a.__setitem__(4,'wrong')),
 ('DUPLICATE_EVIDENCE','FAMILY_BIND',lambda c,j,a:evidence(c,lambda ids:ids.append(ids[0]))),
 ('UNPAID_EVIDENCE','PAID_EVIDENCE_BIND',lambda c,j,a:evidence(c,lambda ids:ids.append('NOT_PAID'))),
 ('FALSE_PAID_DIGEST','PAID_EVIDENCE_BIND',lambda c,j,a:c.execute("UPDATE paid SET receipt_sha='bad' WHERE id='REPAIR:1:U_CHECK:0'")),
 ('MIXED_CONTEXT','ONE_OBSERVED_CONTEXT',lambda c,j,a:setattr(j,'phase',99)),
 ('MISSING_REPAIR','REPAIR_BIND',lambda c,j,a:c.execute('DELETE FROM l_repairs')),
 ('UNVALIDATED_STAGE','VALIDATED_JOB',lambda c,j,a:c.execute("UPDATE l_repairs SET stage='REFINE'")),
 ('WRONG_JOB_MODELS','VALIDATED_JOB',lambda c,j,a:job(c,lambda d:d.update(models=[]))),
 ('MISSING_VALIDATION_LABEL','BOTH_VALIDATION_LABELS',lambda c,j,a:job(c,lambda d:d['validations'].pop('DENY'))),
 ('FALSE_VALIDATION_COORD','FRESH_VALIDATION_BIND',lambda c,j,a:job(c,lambda d:d['validations']['DENY']['coord']['graph'].update(credit=0))),
 ('NO_GRID','GRID_EVIDENCE',lambda c,j,a:c.execute('DELETE FROM u_checks')),
 ('PARTIAL_GRID','COMPLETE_REPRESENTATIVE_VALIDATION',lambda c,j,a:c.execute("DELETE FROM u_checks WHERE id='REPAIR:1:U_CHECK:0'")),
 ('GRID_FALSE_ANSWER','GRID_PHYSICAL_BIND',lambda c,j,a:c.execute("UPDATE u_checks SET actual='WRONG' WHERE id='REPAIR:1:U_CHECK:0'")),
 ('WRONG_SAVED_ANCHOR','CONCRETE_ANCHOR',lambda c,j,a:a.__setitem__(5,'wrong')),
 ('SCOPE_WITH_DISAGREEMENT','SCOPE_UNANIMITY',lambda c,j,a:a[0]['sql'].update(locked=[0,1]))]
 for name,reason,change in tests:
  c,j,args,p=prepare();change(c,j,args);before=list(c.iterdump())
  try:j.make_proof(*args)
  except AssertionError as e:assert str(e)=='KERNEL_C6D_Y_'+reason,(name,str(e));assert before==list(c.iterdump());cases.append(name)
  else:raise AssertionError('Y_GATE_ACCEPTED_'+name)
  finally:c.close()
 guard=OracleCallGuard();sys.setprofile(guard)
 try:PrivateOracle.make_proof(None,None,None,None,None,None,None)
 except RuntimeError as e:assert str(e)=='STOP_C6Y_PRIVATE_ORACLE_CALL:RUNTIME_C6T.py:make_proof' and guard.blocked_calls==1;cases.append('REAL_PRIVATE_ORACLE_CALL_TRAPPED_BEFORE_BODY')
 else:raise AssertionError('Y_PRIVATE_ORACLE_NOT_BLOCKED')
 finally:sys.setprofile(None)
 with tempfile.TemporaryDirectory(prefix='C6Y_OWNER_') as tmp:
  lock=Path(tmp)/'CONTROLLER_C6U.lock'
  with lock.open('wb') as owner:
   fcntl.flock(owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
   p=subprocess.run([sys.executable,'-I','-B','-S',str(Path(code)/'CONTROLLER_C6Y.py'),'--code',str(code),'--work',tmp],capture_output=True,text=True,timeout=15)
   assert p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout+p.stderr and list(Path(tmp).iterdir())==[lock];cases.append('CURRENT_Y_SECOND_OWNER_REFUSED_BEFORE_IO')
 return cases

def run(work,code):
 work=Path(work)
 # Inject the current adapter only into the inherited test fixture. The tested
 # dispatch_binding implementation and every assertion remain unchanged.
 original=SELFTEST_C6U.attach
 def attach_observation(*args,**kwargs):
  g,s,j=original(*args,**kwargs);return g,s,replace_transport(j)
 with patch.object(SELFTEST_C6U,'attach',attach_observation):old=prior(work,code)
 cases=extra(work,code);result={'status':'PASS_C6Y_OBSERVATION_AUTHORITY_GATES','count':old['count']+len(cases),'regression_count':old['count'],'new_count':len(cases),'new_cases':cases,'network_calls':0,'regression_fixture_adapter':'ObservationJoin; inherited assertions and dispatch code unchanged'}
 (work/'SELFTEST_RESULT_C6Y.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
