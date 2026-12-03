"""Runtime authority gates on isolated copies of actual live snapshots. No network."""
import argparse,fcntl,json,sqlite3,subprocess,sys,tempfile,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6U import LifecycleGuard,dispatch_binding
from RUNTIME_C6T import attach
from RUNTIME_C6L import get,put
from KERNEL_C6D import dg,js

def run(work,code):
 work=Path(work);code=Path(code);cases=[];ident='C6U:PENDING:ONE'
 def clone(name='ACK_WITH_PENDING.sqlite'):
  src=sqlite3.connect('file:'+str((work/'SNAPSHOTS'/name).resolve())+'?mode=ro',uri=True);c=sqlite3.connect(':memory:',isolation_level=None);src.backup(c);src.close();c.row_factory=sqlite3.Row;return c
 def adapter(c):
  k=types.SimpleNamespace(c=c);_,_,j=attach(code,work,k)
  j.remote_commit=lambda *a,**k:(_ for _ in ()).throw(AssertionError('U_TEST_UNEXPECTED_NETWORK'))
  return j
 c=clone();dispatch_binding(c,ident,adapter(c));cases.append('ACTUAL_UNSENT_INTENT_ACCEPTED');c.close()
 tests=[('CANCELLED_OUTBOX','U_DISPATCH_NOT_UNSENT',"UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(ident,)),
 ('CANCELLED_ISSUE','U_DISPATCH_ISSUE_NOT_PENDING',"UPDATE issues SET status='CANCELLED' WHERE id=?",(ident,)),
 ('REVOKED_CERT','U_DISPATCH_AUTHORITY_OFF',"UPDATE certificates SET status='REVOKED' WHERE id=(SELECT certificate FROM issues WHERE id=?)",(ident,)),
 ('OFF_FAMILY','U_DISPATCH_AUTHORITY_OFF',"UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=2",()),
 ('OFF_EPOCH','U_DISPATCH_AUTHORITY_OFF',"UPDATE epochs SET status='OFF' WHERE domain='JOINT'",()),
 ('WRONG_REVISION','U_DISPATCH_REVISION',"UPDATE l_outbox SET revision=3 WHERE id=?",(ident,)),
 ('EMPTY_H','U_DISPATCH_EMPTY_H',"UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2",()),
 ('WRONG_SOURCE','U_DISPATCH_SOURCE',"UPDATE l_outbox SET source_id='other' WHERE id=?",(ident,)),
 ('REPAIR_MODE','U_DISPATCH_REVISION',"UPDATE l_state SET value='\"REPAIR\"' WHERE key='mode'",())]
 for name,expected,sql,args in tests:
  c=clone();j=adapter(c);c.execute(sql,args)
  try:dispatch_binding(c,ident,j)
  except AssertionError as exc:assert str(exc)=='KERNEL_C6D_'+expected;cases.append(name)
  else:raise AssertionError('U_GATE_ACCEPTED_'+name)
  finally:c.close()
 for name,key,value,expected in [('WRONG_PAYLOAD_ID','id','other','U_DISPATCH_PAYLOAD'),('WRONG_PAYLOAD_LABEL','label','DENY','U_DISPATCH_PAYLOAD'),('WRONG_PAYLOAD_SOURCE','source_sha','0'*64,'U_DISPATCH_PAYLOAD'),('WRONG_PROOF_DIGEST','cert_sha','0'*64,'U_DISPATCH_PAYLOAD'),('WRONG_GENERATION','phase',4,'U_DISPATCH_GENERATION')]:
  c=clone();j=adapter(c);p=json.loads(c.execute('SELECT payload FROM l_outbox WHERE id=?',(ident,)).fetchone()[0])
  if key=='phase':p['lease'][key]=value
  else:p[key]=value
  c.execute('UPDATE l_outbox SET payload=? WHERE id=?',(js(p),ident))
  try:dispatch_binding(c,ident,j)
  except AssertionError as exc:assert str(exc)=='KERNEL_C6D_'+expected;cases.append(name)
  else:raise AssertionError('U_GATE_ACCEPTED_'+name)
  finally:c.close()
 def precancel():
  c=clone('CANCEL_COMMITTED.sqlite');c.execute("UPDATE blind_monitor SET state='MISMATCH' WHERE state='QUARANTINED' AND ticket='C6U:LATE:ONE:POST_MONITOR'")
  c.execute("UPDATE issues SET status='PENDING' WHERE id=?",(ident,));c.execute("UPDATE l_outbox SET state='INTENT' WHERE id=?",(ident,));c.execute('DELETE FROM u_cancelled');c.execute("UPDATE certificates SET status='ACTIVE' WHERE domain='JOINT' AND revision=2")
  return c
 c=precancel();guard=LifecycleGuard(types.SimpleNamespace(c=c));n,x=guard.quarantine('UNIT_VALID_PHYSICAL_EVIDENCE');assert n==2 and x==1 and c.execute('SELECT state FROM l_outbox WHERE id=?',(ident,)).fetchone()[0]=='CANCELLED';cases.append('UNSENT_CANCELLED_WITH_PHYSICAL_EVIDENCE');c.close()
 for name,expected,change in [('UNRESOLVED_SEND_BLOCKS_CANCEL','U_RECONCILE_UNCERTAIN_BEFORE_QUARANTINE',lambda c:c.execute("UPDATE l_outbox SET state='SENDING' WHERE id=?",(ident,))),('MISSING_INTENT_BLOCKS_CANCEL','U_PENDING_INTENT_BIJECTION',lambda c:c.execute('DELETE FROM l_outbox WHERE id=?',(ident,))),('DISPATCHED_INTENT_BLOCKS_CANCEL','U_CANCEL_ONLY_NEVER_DISPATCHED',lambda c:c.execute('INSERT INTO u_dispatch VALUES(?,?,?,?)',(ident,'0'*64,2,1))),('PASS_IS_NOT_CONTRADICTION','U_QUARANTINE_REQUIRES_PHYSICAL_MISMATCH',lambda c:c.execute("UPDATE blind_monitor SET state='PASS' WHERE ticket='C6U:LATE:ONE:POST_MONITOR'")),('FALSE_PAID_BINDING_BLOCKS_CANCEL','U_QUARANTINE_EVIDENCE',lambda c:c.execute("UPDATE blind_monitor SET receipt_sha='bad' WHERE ticket='C6U:LATE:ONE:POST_MONITOR'"))]:
  c=precancel();change(c);guard=LifecycleGuard(types.SimpleNamespace(c=c));before=[tuple(r) for r in c.execute("SELECT id,status FROM certificates WHERE domain='JOINT'")]
  try:guard.quarantine('UNIT_MUST_REFUSE')
  except AssertionError as exc:
   assert str(exc)=='KERNEL_C6D_'+expected
   assert before==[tuple(r) for r in c.execute("SELECT id,status FROM certificates WHERE domain='JOINT'")]
   assert not c.execute('SELECT 1 FROM u_cancelled').fetchone();cases.append(name)
  else:raise AssertionError('U_GUARD_ACCEPTED_'+name)
  finally:c.close()
 with tempfile.TemporaryDirectory(prefix='C6U_OWNER_TEST_') as tmp:
  lock=Path(tmp)/'CONTROLLER_C6U.lock'
  with lock.open('wb') as owner:
   fcntl.flock(owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
   p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6U.py'),'--code',str(code),'--work',tmp],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=15)
   assert p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout and list(Path(tmp).iterdir())==[lock]
   cases.append('SECOND_CONTROLLER_REFUSED_BEFORE_DATABASE_OR_NETWORK')
 result={'status':'PASS_C6U_RUNTIME_GATES','count':len(cases),'cases':cases,'network_calls':0}
 (work/'SELFTEST_RESULT_C6U.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
