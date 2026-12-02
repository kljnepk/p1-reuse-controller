"""Runtime gates from actual paid-before-clarification snapshots, no HTTP calls."""
import argparse,json,sqlite3,sys,fcntl,subprocess,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6V import schema,policy,clarify
from KERNEL_C6D import dg,js
from SELFTEST_C6U import run as inherited

def run(work,code):
 work=Path(work);code=Path(code);old=inherited(work/'ACTIVE',code);cases=[]
 def clone():
  src=sqlite3.connect('file:'+str((work/'CONSENSUS/SNAPSHOTS/PAID_BEFORE_CLARIFICATION.sqlite').resolve())+'?mode=ro',uri=True);c=sqlite3.connect(':memory:',isolation_level=None);src.backup(c);src.close();c.row_factory=sqlite3.Row;return c
 def call(c):return clarify(c,'C6V:DISPUTE','C6V:DISPUTE:FALLBACK')
 def snapshot(c):return list(c.iterdump())
 def refuse(name,why,change):
  c=clone();change(c);before=snapshot(c)
  try:call(c)
  except AssertionError as e:
   assert str(e)=='KERNEL_C6D_'+why,(name,str(e));assert before==snapshot(c);cases.append(name)
  else:raise AssertionError('V_GATE_ACCEPTED_'+name)
  finally:c.close()
 c=clone();job=call(c);assert job=='REPAIR:2' and c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]==2 and c.execute('SELECT state FROM v_disputes').fetchone()[0]=='APPLIED';cases.append('ACTUAL_PAID_REPLY_ATOMICALLY_CANCELS_TWO_PENDING')
 before=snapshot(c)
 try:call(c)
 except AssertionError as e:assert str(e)=='KERNEL_C6D_V_CLARIFY_INACTIVE' and snapshot(c)==before;cases.append('REPLAY_DOES_NOT_DUPLICATE_REPAIR')
 else:raise AssertionError('V_REPEAT_ACCEPTED')
 c.close()
 tests=[
 ('REPAIR_MODE','V_CLARIFY_INACTIVE',"UPDATE l_state SET value='\"REPAIR\"' WHERE key='mode'"),
 ('OFF_FAMILY','V_CLARIFY_INACTIVE',"UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=2"),
 ('MISSING_PLAN','V_CLARIFY_DURABLE_PLAN','DELETE FROM v_disputes'),
 ('WRONG_PLAN_REVISION','V_CLARIFY_DURABLE_PLAN','UPDATE v_disputes SET revision=1'),
 ('WRONG_PLAN_H','V_CLARIFY_DURABLE_PLAN',"UPDATE v_disputes SET h_sha='bad'"),
 ('PLAN_ALREADY_APPLIED','V_CLARIFY_DURABLE_PLAN',"UPDATE v_disputes SET state='APPLIED'"),
 ('UNFINISHED_REQUEST','V_CLARIFY_PHYSICAL_FALLBACK',"UPDATE l_inbox SET state='FALLBACK' WHERE id='C6V:DISPUTE'"),
 ('WRONG_PAID_MODE','V_CLARIFY_PHYSICAL_FALLBACK',"UPDATE paid SET mode='CACHE' WHERE id='C6V:DISPUTE:FALLBACK'"),
 ('WRONG_RETURN_BIND','V_CLARIFY_RETURN_BIND',"UPDATE l_inbox SET result='{}' WHERE id='C6V:DISPUTE'"),
 ('WRONG_RECEIPT_HASH','V_CLARIFY_RETURN_BIND',"UPDATE paid SET receipt_sha='bad' WHERE id='C6V:DISPUTE:FALLBACK'"),
 ('UNCERTAIN_SEND','V_CLARIFY_RECONCILE_FIRST',"UPDATE l_outbox SET state='SENDING' WHERE id='C6V:PENDING:ALLOW'"),
 ('MISSING_INTENT','V_CLARIFY_PENDING_BIND',"DELETE FROM l_outbox WHERE id='C6V:PENDING:ALLOW'"),
 ('STALE_INTENT_REVISION','V_CLARIFY_PENDING_BIND',"UPDATE l_outbox SET revision=1 WHERE id='C6V:PENDING:ALLOW'"),
 ('ALREADY_DISPATCHED','V_CLARIFY_NEVER_SENT',"INSERT INTO u_dispatch VALUES('C6V:PENDING:ALLOW','bad',2,1)"),
 ('NO_ACTIVE_CERTIFICATE','V_CLARIFY_CERTIFICATES_MISSING',"UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND revision=2")]
 for name,why,sql in tests:refuse(name,why,lambda c,sql=sql:c.execute(sql))
 def unanimous(c):
  h=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0])[:1]
  c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=2",(js(h),));c.execute('UPDATE v_disputes SET h_sha=?',(dg(h),))
 refuse('SINGLE_H_NOT_A_DISAGREEMENT','V_CLARIFY_REQUIRES_DISAGREEMENT',unanimous)
 def phase(c):
  r=json.loads(c.execute("SELECT receipt FROM paid WHERE id='C6V:DISPUTE:FALLBACK'").fetchone()[0]);r['join_receipt']['phase']=2
  c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='C6V:DISPUTE:FALLBACK'",(js(r),dg(r)))
 refuse('OTHER_CONTEXT_RESEALED','V_CLARIFY_CONTEXT_CHANGED',phase)
 def no_source(c):
  r=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()[0]);r.pop('source');c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:1'",(js(r),))
 refuse('MISSING_ORIGINAL_SOURCE_ROLLS_BACK_REVOCATION','V_CLARIFY_ORIGINAL_REPAIR_SOURCE_MISSING',no_source)
 for mode in ('ACTIVE','CONSENSUS'):
  c=sqlite3.connect(':memory:',isolation_level=None);c.row_factory=sqlite3.Row
  c.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,domain TEXT,op TEXT,payload TEXT,prev TEXT,digest TEXT)');schema(c)
  assert policy(c,mode)==policy(c,mode)==mode;cases.append('PERSISTENT_POLICY_'+mode)
  for value,why in [('UNKNOWN','V_UNKNOWN_QUERY_POLICY'),('CONSENSUS' if mode=='ACTIVE' else 'ACTIVE','V_QUERY_POLICY_CHANGED')]:
   before=snapshot(c)
   try:policy(c,value)
   except AssertionError as e:assert str(e)=='KERNEL_C6D_'+why and before==snapshot(c);cases.append(mode+'_'+why)
   else:raise AssertionError('V_POLICY_FLIP_ACCEPTED')
  c.close()
 with tempfile.TemporaryDirectory(prefix='C6V_OWNER_TEST_') as tmp:
  lock=Path(tmp)/'CONTROLLER_C6U.lock'
  with lock.open('wb') as owner:
   fcntl.flock(owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
   p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6V.py'),'--code',str(code),'--work',tmp],capture_output=True,text=True,timeout=15)
   assert p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout+p.stderr and list(Path(tmp).iterdir())==[lock];cases.append('C6V_SECOND_CONTROLLER_REFUSED_BEFORE_IO')
 result={'status':'PASS_C6V_RUNTIME_GATES','new_count':len(cases),'inherited_count':old['count'],'count':len(cases)+old['count'],'new_cases':cases,'inherited_cases':old['cases'],'network_calls':0}
 (work/'SELFTEST_RESULT_C6V.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
