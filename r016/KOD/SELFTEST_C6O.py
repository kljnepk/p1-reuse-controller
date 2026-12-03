"""C6O preflight and protocol refusal selftests. No origin/network effects."""
from __future__ import annotations
import argparse,hashlib,hmac,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6L import DurableKernel
from RESTART_C6N import preflight
from REMOTE_C6O import durable_schema,sign,sha,validate,http,enqueue,reconcile,replay_if_absent,attempt,recover_uncertain
from KERNEL_C6D import js,require

def main(parent):
 parent=Path(parent);src=parent/'MACHINE.sqlite';oldhash=hashlib.sha256(src.read_bytes()).hexdigest();cases=[]
 def check(name,good):
  if not good:raise AssertionError('SELFTEST_C6O_'+name)
  cases.append(name)
 def refused(name,f):
  try:f()
  except AssertionError as e:
   check(name,str(e).startswith('KERNEL_C6D_'))
  else:raise AssertionError('SELFTEST_C6O_NOT_REFUSED_'+name)
 with tempfile.TemporaryDirectory(prefix='P1_C6O_SELF_') as tmp:
  db=Path(tmp)/'MACHINE.sqlite';shutil.copy2(src,db);k=DurableKernel(db)
  try:
   c=k.c;preflight(k);cases.append('C6N_NATIVE_PARENT_PRECHECK')
   check('C6N_SIX_OLD_SESSIONS',c.execute('SELECT count(*) FROM n_sessions').fetchone()[0]==6)
   check('THREE_EPOCHS_OFF',c.execute("SELECT count(*) FROM epochs WHERE status='OFF'").fetchone()[0]==3)
   check('NO_UNRESOLVED_REMOTE',c.execute("SELECT count(*) FROM l_outbox WHERE state IN ('INTENT','REMOTE')").fetchone()[0]==0)
   check('JOIN_EXHAUSTED',c.execute("SELECT count(*) FROM m_languages WHERE state='EXHAUSTED'").fetchone()[0]>=1)
   check('JOIN_HAS_NO_ACTIVE_CERT',c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0)
   check('OLD_ACKS_PRESERVED',c.execute("SELECT count(*) FROM l_outbox WHERE state='ACKED'").fetchone()[0]>=7)
   check('OLD_RECEIVER_EFFECTS',c.execute('SELECT count(*) FROM receiver').fetchone()[0]>=15)
   for name,sql in [('ACTIVE_EPOCH_BLOCKED',"UPDATE epochs SET status='ACTIVE' WHERE domain='GRAPH'"),
    ('UNKNOWN_REMOTE_BLOCKED',"UPDATE l_outbox SET state='REMOTE' WHERE id=(SELECT id FROM l_outbox LIMIT 1)"),
    ('ACTIVE_CERT_BLOCKED',"UPDATE certificates SET status='ACTIVE' WHERE id=(SELECT id FROM certificates LIMIT 1)"),
    ('UNFINISHED_REPAIR_BLOCKED',"UPDATE l_repairs SET stage='SOURCE' WHERE id=(SELECT id FROM l_repairs LIMIT 1)")]:
    c.execute('SAVEPOINT test');c.execute(sql)
    try:refused(name,lambda:preflight(k))
    finally:c.execute('ROLLBACK TO test');c.execute('RELEASE test')
   durable_schema(c)
   check('REMOTE_OPS_TABLE_CREATED',c.execute("SELECT count(*) FROM sqlite_master WHERE name='o_ops'").fetchone()[0]==1)
   check('REMOTE_RECOVERY_TABLE_CREATED',c.execute("SELECT count(*) FROM sqlite_master WHERE name='o_recovery'").fetchone()[0]==1)
   check('EMPTY_REMOTE_OPS',c.execute('SELECT count(*) FROM o_ops').fetchone()[0]==0)
   key=b'K'*32;body={'status':'ABSENT','op_id':'test','request_sha':'1'*64,'generation':1}
   response={**body,'mac':sign(key,body)}
   check('HMAC_SIGNATURE_EXACT',hmac.compare_digest(response['mac'],hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()))
   check('SIGNATURE_VERIFY_ACCEPT',validate(response,key,'test','1'*64)==response)
   refused('WRONG_MAC_DENIED',lambda:validate({**response,'mac':'0'*64},key,'test','1'*64))
   refused('WRONG_KEY_DENIED',lambda:validate(response,b'Z'*32,'test','1'*64))
   refused('WRONG_OP_DENIED',lambda:validate(response,key,'test2','1'*64))
   refused('WRONG_PAYLOAD_HASH_DENIED',lambda:validate(response,key,'test','0'*64))
   refused('UNEXPECTED_STATUS_DENIED',lambda:validate({**response,'status':'PERHAPS','mac':sign(key,{**body,'status':'PERHAPS'})},key,'test','1'*64))
   refused('NON_LOOPBACK_DENIED',lambda:http('http://example.org','/status',{'op_id':'test','request_sha':'1'*64}))
   refused('RECONCILE_NONEXISTENT_DENIED',lambda:reconcile(k,'http://127.0.0.1:1',Path(tmp)/'badkey','missing'))
   refused('REPLAY_WITHOUT_ABSENCE_DENIED',lambda:replay_if_absent(k,'http://127.0.0.1:1',Path(tmp)/'badkey','missing'))
   refused('ATTEMPT_WITHOUT_INTENT_DENIED',lambda:attempt(k,'http://127.0.0.1:1',Path(tmp)/'badkey','missing'))
   check('EMPTY_AUTO_RECOVERY_RETURNS_EMPTY',recover_uncertain(k,'http://127.0.0.1:1',Path(tmp)/'badkey')=={})
   check('PARENT_BYTE_UNCHANGED',hashlib.sha256(src.read_bytes()).hexdigest()==oldhash)
   check('NO_NETWORK_FROM_SELFTEST',c.execute('SELECT count(*) FROM o_ops').fetchone()[0]==0)
   check('AT_LEAST_TWENTY_SIX',len(cases)>=26)
  finally:k.close()
 print(json.dumps({'status':'PASS_SELFTEST_C6O','count':len(cases),'cases':cases},sort_keys=True),flush=True)
 return len(cases)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--parent',required=True)
 a=p.parse_args();main(a.parent)
