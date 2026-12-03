"""Actual paused states: no final result before postcheck, atomic publication,
idempotent restart and immutable storage. No network calls.
"""
import argparse,json,shutil,socket,sqlite3,sys,tempfile,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from OUTCOMES_C76 import build,stored
from CONTROLLER_C76 import Controller
from KERNEL_C6D import conn,js
def run(work):
    work=Path(work);case=work/'LATE_EMPTY';checks=[]
    def no_network(*a,**k):raise AssertionError('C76_TEST_NETWORK_FORBIDDEN')
    socket.socket=no_network
    pre=conn(case/'SNAPSHOT_LATE_ACK_KILLED.sqlite')
    try:
        row=pre.execute("SELECT * FROM l_inbox WHERE id='late/consumed'").fetchone();assert row['state']=='POST'
        for name,fn in [('NO_FINAL_BEFORE_POST',lambda:build(pre,row)),('NO_STORED_BEFORE_POST',lambda:stored(pre,row))]:
            try:fn()
            except AssertionError:checks.append(name)
            else:raise AssertionError('UNEXPECTED_'+name)
    finally:pre.close()
    with tempfile.TemporaryDirectory(prefix='C76_GATES_',dir=work.parent) as tmp:
        dest=Path(tmp)/'copy.sqlite';shutil.copyfile(case/'SNAPSHOT_MATCH_RESULT_BEFORE_KILLED.sqlite',dest);c=conn(dest)
        try:
            subject=types.SimpleNamespace(c=c,pause=lambda *args:None)
            count=c.execute('SELECT count(*) FROM events').fetchone()[0]
            c.execute("CREATE TEMP TRIGGER fail_result BEFORE INSERT ON c76_results BEGIN SELECT RAISE(ABORT,'INJECTED_WRITE_FAILURE'); END")
            try:Controller.finalize_results(subject)
            except sqlite3.IntegrityError:pass
            else:raise AssertionError('EXPECTED_INSERT_FAILURE')
            assert c.execute('SELECT count(*) FROM events').fetchone()[0]==count and c.execute('SELECT count(*) FROM c76_results').fetchone()[0]==0;checks.append('EVENT_AND_RESULT_ROLLBACK_TOGETHER')
            c.execute('DROP TRIGGER fail_result');Controller.finalize_results(subject)
            before=[tuple(r) for r in c.execute('SELECT * FROM c76_results')];events=c.execute('SELECT count(*) FROM events').fetchone()[0]
            Controller.finalize_results(subject);assert before==[tuple(r) for r in c.execute('SELECT * FROM c76_results')] and events==c.execute('SELECT count(*) FROM events').fetchone()[0];checks.append('REPLAY_NO_DUPLICATE_EVENT_OR_RESULT')
            for op in ['UPDATE c76_results SET digest=\'bad\'','DELETE FROM c76_results']:
                try:c.execute(op)
                except sqlite3.IntegrityError:checks.append('IMMUTABLE_'+op.split()[0])
                else:raise AssertionError('IMMUTABILITY_FAILED')
            row=c.execute("SELECT * FROM l_inbox WHERE id='order/matching/71'").fetchone();assert stored(c,row)['status']=='EFFECT_CONFIRMED';checks.append('READ_AFTER_REJECTED_MUTATION')
        finally:c.close()
    post=conn(case/'SNAPSHOT_BAD_RESULT_AFTER_KILLED.sqlite')
    try:
        row=post.execute("SELECT * FROM l_inbox WHERE id='late/consumed'").fetchone();body=stored(post,row)
        assert not body['ok'] and body['status']=='EFFECT_CONTRADICTED' and body['verified_label']=='DENY' and body['historical_result']['label']=='ALLOW' and not body['compensation_performed'];checks.append('DURABLE_FAILURE_KEEPS_ORIGINAL_EFFECT')
    finally:post.close()
    result={'status':'PASS_C76_CURRENT_RUNTIME_RESULT_GATES','count':len(checks),'network_calls':0,'actual_paused_databases':True,'checks':checks}
    (work/'SELFTEST_RESULT_C76.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(js(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);a=p.parse_args();run(a.work)
