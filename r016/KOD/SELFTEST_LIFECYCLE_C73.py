"""Runtime gates on actual paused live-run snapshots; network denied in tests."""
import argparse,importlib.util,json,os,shutil,socket,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C71 import clarify,plan_dispute
from RUNTIME_C6X import fence_context
from RUNTIME_C6U import dispatch_binding
from RUNTIME_C6L import get
from SCHEMA_C70 import Schema
from CONTROLLER_C73 import Controller
from CONTROLLER_C6U import Controller as Durable
from KERNEL_C6D import js,dg

def run(work,code):
 work=Path(work);code=Path(code).resolve();cases=[];network=[];original_socket=socket.socket
 def deny(*a,**k):network.append(True);raise AssertionError('71_TEST_NETWORK_FORBIDDEN')
 socket.socket=deny
 def ok(name,value):assert value,name;cases.append(name)
 def connect(source,target):
  shutil.copy2(source,target);c=sqlite3.connect(target,isolation_level=None);c.row_factory=sqlite3.Row;return c
 try:
  with tempfile.TemporaryDirectory(prefix='C71_RUNTIME_') as tmp:
   tmp=Path(tmp);source=work/'LATE_EMPTY';spec=json.loads((source/'PUBLIC_CONTRACT.json').read_text());sc=Schema(spec['schema']);snap=source/'SNAPSHOT_DISPUTE_PAID_DURABLE.sqlite'
   mutations=[
    ('NOT_READY',"UPDATE l_state SET value='\"REPAIR\"' WHERE key='mode'"),
    ('FAMILY_OFF',"UPDATE family SET status='OFF' WHERE domain='JOINT' AND revision=2"),
    ('NO_PLAN','DELETE FROM v_disputes'),('PLAN_WRONG_REV','UPDATE v_disputes SET revision=9'),('PLAN_WRONG_H',"UPDATE v_disputes SET h_sha='wrong'"),('PLAN_ALREADY_APPLIED',"UPDATE v_disputes SET state='APPLIED'"),
    ('UNFINISHED_REQUEST',"UPDATE l_inbox SET state='FALLBACK' WHERE id='paid/disagreement'"),
    ('WRONG_PAID_MODE',"UPDATE paid SET mode='OTHER' WHERE id='paid/disagreement:FALLBACK'"),
    ('WRONG_RETURN',"UPDATE l_inbox SET result='{}' WHERE id='paid/disagreement'"),
    ('FALSE_RECEIPT',"UPDATE paid SET receipt_sha='wrong' WHERE id='paid/disagreement:FALLBACK'"),
    ('UNCERTAIN_SEND',"UPDATE l_outbox SET state='SENDING' WHERE rowid=(SELECT min(rowid) FROM l_outbox)"),
    ('MISSING_INTENT','DELETE FROM l_outbox WHERE rowid=(SELECT min(rowid) FROM l_outbox)'),
    ('MISSING_ISSUE','DELETE FROM issues WHERE rowid=(SELECT min(rowid) FROM issues)'),
    ('STALE_INTENT_REV','UPDATE l_outbox SET revision=1'),
    ('ALREADY_DISPATCHED',"INSERT INTO u_dispatch SELECT id,'wrong',revision,0 FROM l_outbox LIMIT 1"),
    ('NO_ACTIVE_CERT',"UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'"),
    ('EMPTY_H',"UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2"),
   ]
   for name,sql in mutations:
    c=connect(snap,tmp/(name+'.sqlite'));c.execute(sql);before=list(c.iterdump())
    try:clarify(c,'paid/disagreement','paid/disagreement:FALLBACK',sc)
    except (AssertionError,RuntimeError) as e:ok('CLARIFY_'+name,'V_' in str(e) and before==list(c.iterdump()))
    else:raise AssertionError('71_UNEXPECTED_CLARIFY_'+name)
    finally:c.close()
   c=connect(snap,tmp/'positive.sqlite');before=list(c.iterdump())
   try:plan_dispute(c,'paid/disagreement',sc)
   except (AssertionError,RuntimeError):ok('PLAN_NOT_REENTERED_AFTER_PHYSICAL_REPLY',before==list(c.iterdump()))
   else:raise AssertionError('71_PAID_PLAN_REENTERED')
   job=clarify(c,'paid/disagreement','paid/disagreement:FALLBACK',sc)
   ok('PHYSICAL_REPLY_ATOMICALLY_CANCELS_TWO',c.execute('SELECT count(*) FROM u_cancelled').fetchone()[0]==2 and get(c,'mode')=='REPAIR' and c.execute('SELECT stage FROM l_repairs WHERE id=?',(job,)).fetchone()[0]=='VALIDATE')
   before=list(c.iterdump())
   try:clarify(c,'paid/disagreement','paid/disagreement:FALLBACK',sc)
   except (AssertionError,RuntimeError):ok('CLARIFICATION_REPLAY_NO_DUPLICATE',before==list(c.iterdump()))
   else:raise AssertionError('71_REPLAY_ACCEPTED')
   c.close()
   source=work/'SAME_LABEL_CONTEXT';snap=source/'SNAPSHOT_CONTEXT_BEFORE_FENCE.sqlite';meta=json.loads((source/'CONTEXT_BEFORE_KILLED_FAULT.json').read_text());rid=meta['request_id'];cid=meta['certificate']
   mutations=[('NOT_READY',"UPDATE l_state SET value='\"REPAIR\"' WHERE key='mode'"),('REVOKED_CERT',"UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'"),('OFF_FAMILY',"UPDATE family SET status='OFF' WHERE domain='JOINT'"),('MONITOR_NOT_PASS',"UPDATE blind_monitor SET state='MISMATCH' WHERE ticket LIKE 'context/probe:MON:%'"),('MONITOR_WRONG_REV',"UPDATE blind_monitor SET revision=2 WHERE ticket LIKE 'context/probe:MON:%'"),('MONITOR_FALSE_RECEIPT',"UPDATE blind_monitor SET receipt_sha='wrong' WHERE ticket LIKE 'context/probe:MON:%'"),('NOT_CANARY',"UPDATE paid SET mode='OTHER' WHERE id LIKE 'context/probe:MON:%'"),('NO_BOUND_LEASE',"UPDATE l_state SET value='{}' WHERE key='latest_lease'"),('EPOCH_OFF',"UPDATE epochs SET status='OFF' WHERE domain='JOINT'"),('UNCERTAIN_SEND',"UPDATE l_outbox SET state='SENDING' WHERE state='INTENT'"),('MISSING_INTENT',"DELETE FROM l_outbox WHERE state='INTENT'"),('MISSING_ISSUE',"DELETE FROM issues WHERE status='PENDING'"),('WRONG_INTENT_REV',"UPDATE l_outbox SET revision=2 WHERE state='INTENT'"),('DISPATCHED_INTENT',"INSERT INTO u_dispatch SELECT id,'wrong',revision,0 FROM l_outbox WHERE state='INTENT' LIMIT 1")]
   for name,sql in mutations:
    c=connect(snap,tmp/('context_'+name+'.sqlite'));c.execute(sql);before=list(c.iterdump())
    try:fence_context(c,rid,cid)
    except (AssertionError,RuntimeError) as e:ok('CONTEXT_'+name,'X_' in str(e) and before==list(c.iterdump()))
    else:raise AssertionError('71_UNEXPECTED_FENCE_'+name)
    finally:c.close()
   c=connect(snap,tmp/'context_positive.sqlite');body=fence_context(c,rid,cid);ok('MATCHING_LABEL_CANCELS_REAL_CONTEXT_PENDING',len(body['cancelled'])==2 and body['old_phase']==1 and body['new_phase']==2 and get(c,'mode')=='SAFE_FALLBACK');before=list(c.iterdump())
   try:fence_context(c,rid,cid)
   except (AssertionError,RuntimeError):ok('CONTEXT_REPLAY_NO_DUPLICATE',before==list(c.iterdump()))
   else:raise AssertionError('71_CONTEXT_REPLAY_ACCEPTED')
   c.close()
   # Actual new controller, under a directory alias: retain the macOS fix.
   real=tmp/'real';shutil.copytree(work/'LATE_EMPTY',real);alias=tmp/'alias';alias.symlink_to(real.resolve(),target_is_directory=True);obj=Controller(code,alias)
   try:
    ok('CURRENT_CONTROLLER_CANONICAL_ROOT',obj.work==real.resolve())
    ok('CURRENT_DISPATCH_IS_INHERITED',Controller.send_outbox is Durable.send_outbox)
    ok('ORIGINAL_SOURCE_STILL_BOUND',obj.j.original()['id']==spec['source_id'])
    for name,fn in [('PRIVATE_FILE',lambda:(alias/'PRIVATE/TARGET.json').read_text()),('PRIVATE_SQLITE',lambda:sqlite3.connect(alias/'LIVE_TARGET/PHYSICAL.sqlite'))]:
     try:fn()
     except RuntimeError as e:ok('CURRENT_'+name+'_BLOCKED','STOP_C70_PRIVATE_WORKER_DATA_READ' in str(e))
     else:raise AssertionError('71_PRIVATE_READ_ALLOWED')
    module_spec=importlib.util.spec_from_file_location('forbidden71',code/'SERVICE_C71.py');module=importlib.util.module_from_spec(module_spec)
    try:
     try:module_spec.loader.exec_module(module)
     except RuntimeError as e:ok('CURRENT_SERVICE_CODE_BLOCKED_BEFORE_BODY','STOP_C71_PRIVATE_WORKER_CODE_CALL' in str(e))
     else:raise AssertionError('71_PRIVATE_CODE_ALLOWED')
    finally:sys.setprofile(obj.profile_guard)
   finally:obj.close()
  ok('NO_NETWORK_DURING_RUNTIME_GATES',not network)
 finally:socket.socket=original_socket
 result={'status':'PASS_C73_CURRENT_RUNTIME_GATES','count':len(cases),'cases':cases,'network_calls':len(network),'actual_paused_snapshots':True};(work/'SELFTEST_RESULT_LIFECYCLE_C73.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
