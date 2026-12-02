"""Offline production gates on copies of actual paused C81 databases."""
import argparse
import json
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from CONTROLLER_C81 import Controller
from RUNTIME_C81 import Adapter, DefiniteNoEffect
import RUNTIME_C81
from OUTCOMES_C81 import stored
from KERNEL_C6D import js, dg
from SCHEMA_C70 import Schema


def memory(path):
    source=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
    result=sqlite3.connect(':memory:',isolation_level=None);result.row_factory=sqlite3.Row
    source.backup(result);source.close();return result


def run(work,code):
    work,code=Path(work),Path(code);checks=[]
    original_connection=RUNTIME_C81.http.client.HTTPConnection
    calls=[]
    response=SimpleNamespace(status=409,body={'error':'KERNEL_C6D_70_LEASE'},error=None)
    class FakeConnection:
        def __init__(self,*args,**kwargs):pass
        def request(self,*args,**kwargs):calls.append(args)
        def getresponse(self):
            if response.error:raise response.error
            return SimpleNamespace(status=response.status,read=lambda:js(response.body).encode())
        def close(self):pass
    RUNTIME_C81.http.client.HTTPConnection=FakeConnection
    try:
        adapter=Adapter.__new__(Adapter);adapter.code=code;adapter.ready={'TARGET':{'port':0}}
        for title,status,body,error,expected in [
            ('EXACT_ROLLBACK_REFUSAL_TYPED',409,{'error':'KERNEL_C6D_70_LEASE'},None,DefiniteNoEffect),
            ('OTHER_409_IS_UNCERTAIN',409,{'error':'KERNEL_C6D_70_COMMIT_CONFLICT'},None,AssertionError),
            ('SIMILAR_TEXT_NOT_A_REFUSAL',409,{'error':'KERNEL_C6D_70_LEASE','extra':True},None,AssertionError),
            ('WRONG_HTTP_STATUS_NOT_A_REFUSAL',500,{'error':'KERNEL_C6D_70_LEASE'},None,AssertionError),
            ('TIMEOUT_NEVER_PROVES_NO_EFFECT',None,None,TimeoutError('test response lost'),TimeoutError),
        ]:
            response.status,response.body,response.error=status,body,error
            try:adapter.remote_commit('op',{},'ALLOW','cert','source',{'paid_id':'p'})
            except expected:checks.append(title)
            else:raise AssertionError(title)
        response.status,response.body,response.error=200,{'status':'COMMITTED','reconciled':True},None
        assert adapter.remote_commit('op',{},'ALLOW','cert','source',{})==(200,response.body,None)
        checks.append('RECONCILED_COMMIT_REMAINS_COMMITTED')
    finally:RUNTIME_C81.http.client.HTTPConnection=original_connection

    fixture=work/'CONSENSUS'
    c=memory(fixture/'SNAPSHOT_SUBSET_BEFORE.sqlite')
    try:
        obj=Controller.__new__(Controller);obj.c=c;obj.sc=Schema(json.loads((fixture/'PUBLIC_CONTRACT.json').read_text())['schema'])
        obj.pause=lambda *args:None
        saved=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()[0])
        ident='REPAIR:1/SUBSET/0';paid=c.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone()
        replay=json.loads(c.execute('SELECT body FROM c70_replays WHERE id=?',(ident,)).fetchone()[0])
        # Deliberately reconstruct the old partial save in a memory-only clone.
        c.execute('INSERT INTO l_subsets VALUES(?,?,?,?,?)',('REPAIR:1',js(saved['remaining'][0]),ident,paid['coord'],js(replay)))
        def paid_again(i,q,mode):
            assert i==ident and js(q)==paid['coord'] and mode=='DELTA_SUBSET'
            return paid['label']
        obj.paid=paid_again
        obj.repair_step()
        after=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()[0])
        assert len(after['remaining'])==14 and after['evidence'].count(ident)==1 and c.execute('SELECT count(*) FROM l_subsets').fetchone()[0]==1
        checks.append('LEGACY_PARTIAL_SUBSET_RECONCILED_WITHOUT_NEW_OPERATION')
    finally:c.close()
    c=memory(fixture/'MACHINE.sqlite')
    try:
        row=c.execute("SELECT * FROM l_inbox WHERE id='stale/unsent'").fetchone();before=stored(c,row)
        for title,sql in [
            ('REFUSAL_UPDATE_IMMUTABLE',"UPDATE c81_refusals SET digest='changed'"),
            ('REFUSAL_DELETE_IMMUTABLE','DELETE FROM c81_refusals'),
            ('MONITOR_PLAN_IMMUTABLE',"UPDATE c81_monitors SET body='{}'"),
            ('MONITOR_HISTORY_IMMUTABLE','DELETE FROM c81_monitors'),
        ]:
            try:c.execute(sql)
            except sqlite3.IntegrityError:checks.append(title)
            else:raise AssertionError(title)
        assert stored(c,row)==before
        checks.append('READ_AFTER_REJECTED_MUTATION')
        c.execute("INSERT INTO receiver VALUES('stale/unsent','JOINT','ALLOW','fake')")
        try:stored(c,row)
        except AssertionError:checks.append('REFUSAL_CANNOT_HIDE_ACK')
        else:raise AssertionError('REFUSAL_CANNOT_HIDE_ACK')
    finally:c.close()
    report={'status':'PASS_C81_OFFLINE_RUNTIME_GATES','count':len(checks),'checks':checks,
            'network_calls':0,'in_memory_paused_database_copies':True,'stubbed_transport_calls':len(calls)}
    (work/'SELFTEST_RECOVERY_C81.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(js(report));return report


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
    a=p.parse_args();run(a.work,a.code)
