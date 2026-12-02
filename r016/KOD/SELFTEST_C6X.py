"""Actual persisted pre-fence authority, atomic rejection and language routing."""
import argparse,fcntl,json,sqlite3,subprocess,sys,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SELFTEST_C6W import run as prior
from RUNTIME_C6X import fence_context
from RUNTIME_C6L import put
from KERNEL_C6D import js,dg

def extra(work,code):
 work=Path(work);code=Path(code);cases=[];ident='C6X:CTX:NEW';cert='C6D:JOINT:2:ALLOW';ticket=ident+':MON:1'
 def prepare():
  src=sqlite3.connect('file:'+str((work/'CONTEXT/SNAPSHOTS/CONTEXT_BEFORE_FENCE.sqlite').resolve())+'?mode=ro',uri=True);c=sqlite3.connect(':memory:',isolation_level=None);src.backup(c);src.close();c.row_factory=sqlite3.Row;return c
 c=prepare();b=fence_context(c,ident,cert);assert b['cancelled']==['C6X:CTX:PENDING'] and c.execute("SELECT state FROM l_outbox").fetchone()[0]=='CANCELLED';cases.append('MATCHING_PHYSICAL_CONTEXT_CANCELS_PENDING_ATOMICALLY')
 before=list(c.iterdump())
 try:fence_context(c,ident,cert)
 except AssertionError as e:assert str(e)=='KERNEL_C6D_X_CONTEXT_AUTHORITY' and list(c.iterdump())==before;cases.append('REPLAY_CANNOT_REPEAT_FENCE')
 else:raise AssertionError('X_FENCE_REPLAY_ACCEPTED')
 c.close()
 def proof(c):
  p=json.loads(c.execute('SELECT proof FROM certificates WHERE id=?',(cert,)).fetchone()[0]);p['phase']=3;c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(p),cert))
 tests=[
 ('NOT_READY','AUTHORITY',lambda c:put(c,'mode','REPAIR')),
 ('REVOKED_CERTIFICATE','AUTHORITY',lambda c:c.execute('UPDATE certificates SET status=\'REVOKED\'')),
 ('OFF_FAMILY','AUTHORITY',lambda c:c.execute('UPDATE family SET status=\'OFF\'')),
 ('MONITOR_MISMATCH','REAL_MATCHING_MONITOR',lambda c:c.execute('UPDATE blind_monitor SET state=\'MISMATCH\' WHERE ticket=?',(ticket,))),
 ('MONITOR_WRONG_REVISION','REAL_MATCHING_MONITOR',lambda c:c.execute('UPDATE blind_monitor SET revision=1 WHERE ticket=?',(ticket,))),
 ('MONITOR_WRONG_DOMAIN','REAL_MATCHING_MONITOR',lambda c:c.execute('UPDATE blind_monitor SET domain=\'GRAPH\' WHERE ticket=?',(ticket,))),
 ('MONITOR_FALSE_RECEIPT','PAID_BIND',lambda c:c.execute('UPDATE blind_monitor SET receipt_sha=\'bad\' WHERE ticket=?',(ticket,))),
 ('MONITOR_NOT_CANARY','PAID_BIND',lambda c:c.execute('UPDATE paid SET mode=\'PAID_FALLBACK\' WHERE id=?',(ticket+':PAID',))),
 ('MONITOR_OLD_OBSERVATION','FRESH_OBSERVATION',lambda c:c.execute('UPDATE blind_monitor SET observation_event=armed_event WHERE ticket=?',(ticket,))),
 ('LATEST_LEASE_UNBOUND','LEASE_BIND',lambda c:put(c,'latest_lease',{})),
 ('EPOCH_OFF','LEASE_BIND',lambda c:c.execute('UPDATE epochs SET status=\'OFF\' WHERE domain=\'JOINT\'')),
 ('SAME_CONTEXT_IS_NOT_FENCE','DIFFERENT_GENERATION',proof),
 ('UNCERTAIN_SEND_REQUIRES_RECONCILIATION','RECONCILE_FIRST',lambda c:c.execute('UPDATE l_outbox SET state=\'SENDING\'')),
 ('PENDING_WITHOUT_INTENT','PENDING_BIND',lambda c:c.execute('DELETE FROM l_outbox')),
 ('INTENT_WITHOUT_ISSUE','PENDING_BIND',lambda c:c.execute('DELETE FROM issues WHERE id=\'C6X:CTX:PENDING\'')),
 ('WRONG_INTENT_REVISION','PENDING_BIND',lambda c:c.execute('UPDATE l_outbox SET revision=1')),
 ('ALREADY_DISPATCHED','NEVER_SENT',lambda c:c.execute("INSERT INTO u_dispatch VALUES('C6X:CTX:PENDING','hash',2,1)"))]
 for name,reason,mutate in tests:
  c=prepare();mutate(c);before=list(c.iterdump())
  try:fence_context(c,ident,cert)
  except AssertionError as e:assert str(e)=='KERNEL_C6D_X_CONTEXT_'+reason,(name,str(e));assert list(c.iterdump())==before;cases.append(name)
  else:raise AssertionError('X_GATE_ACCEPTED_'+name)
  finally:c.close()
 # A unanimous family in the newer representation must never enter the old grammar.
 from CONTROLLER_C6X import Controller,PhysicalRouting
 c=prepare();h={'kind':'LINEAR_RELATION','terms':[{'field':'graph.credit','coefficient':1}],'op':'>=','threshold':0,'bridge_offset':23};c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=2",(js([h,{**h,'id':'equivalent'}]),));obj=object.__new__(Controller);obj.c=c;row={'state':'FALLBACK','coord':c.execute('SELECT coord FROM l_inbox WHERE id=?',(ident,)).fetchone()[0]}
 with patch.object(PhysicalRouting,'request_step',return_value='PHYSICAL') as routed:
  assert obj.request_step(row)=='PHYSICAL' and routed.call_count==1;cases.append('NEW_LANGUAGE_UNANIMOUS_FALLBACK_PHYSICAL_ROUTING')
 c.close()
 with tempfile.TemporaryDirectory(prefix='C6X_OWNER_') as tmp:
  lock=Path(tmp)/'CONTROLLER_C6U.lock'
  with lock.open('wb') as owner:
   fcntl.flock(owner.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);p=subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6X.py'),'--code',str(code),'--work',tmp],capture_output=True,text=True,timeout=15)
   assert p.returncode!=0 and 'STOP_C6U_CONTROLLER_ALREADY_OWNED' in p.stdout+p.stderr and list(Path(tmp).iterdir())==[lock];cases.append('CURRENT_X_SECOND_OWNER_REFUSED_BEFORE_IO')
 return cases

def run(work,code):
 work=Path(work);old=prior(work/'REGRESSION',code);cases=extra(work,code);result={'status':'PASS_C6X_RUNTIME_GATES','count':old['count']+len(cases),'regression_count':old['count'],'new_count':len(cases),'new_cases':cases,'network_calls':0}
 (work/'SELFTEST_RESULT_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
