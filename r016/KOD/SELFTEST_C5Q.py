"""Small deterministic tests of delivery invariants; live SIGKILL tests are in RUN."""
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUN_C5P import schema
from GATE_C5Q import execute, deliver, payload, digest, js


def ck(condition,name):
    if not condition:raise AssertionError('C5Q_SELFTEST_'+name)


def fixture(path):
    c=sqlite3.connect(path,isolation_level=None);c.row_factory=sqlite3.Row;schema(c)
    c.execute('CREATE TABLE delivery_receipts(id TEXT PRIMARY KEY,payload TEXT NOT NULL,sha256 TEXT NOT NULL)')
    c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_2','ep1',2,'ACTIVE','w','p','h','r'))
    c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
              ('test','MESH_2','ep1',2,'cert',js({'balance':68,'credit':28,'amount':28,'vip':True}),'ALLOW','PENDING',0,'h'))
    return c


def stored(c):
    e=c.execute('SELECT * FROM effects WHERE id=?',('test',)).fetchone();body=payload(e)
    c.execute('INSERT INTO receiver VALUES(?,?,?)',('test',e['epoch'],e['label']))
    c.execute('INSERT INTO delivery_receipts VALUES(?,?,?)',('test',js(body),digest(body)))


def rejected(call):
    try:call()
    except ValueError:return
    raise AssertionError('EXPECTED_REJECTION')


def test_case(name,c,path):
    if name=='fresh_delivery':
        r=deliver(path,'test');ck(r=={'status':'DELIVERED','effect_created':True},name)
        ck(tuple(c.execute('SELECT status,ack FROM effects').fetchone())==('ACKED',1),name)
    elif name=='repeat_delivery':
        deliver(path,'test');r=deliver(path,'test')
        ck(r['status']=='ALREADY_ACKED' and c.execute('SELECT count(*) FROM receiver').fetchone()[0]==1,name)
    elif name=='durable_without_ack':
        stored(c);r=deliver(path,'test');ck(r=={'status':'RECONCILED','effect_created':False},name)
    elif name=='durable_after_revocation':
        stored(c);c.execute("UPDATE fences SET revision=3,status='OFF'")
        ck(deliver(path,'test')['status']=='RECONCILED',name)
    elif name=='durable_after_epoch_change':
        stored(c);c.execute("UPDATE fences SET epoch='ep2',revision=4,status='ACTIVE'")
        ck(deliver(path,'test')['status']=='RECONCILED',name)
    elif name=='off_denies_new_receiver':
        c.execute("UPDATE fences SET revision=3,status='OFF'")
        ck(deliver(path,'test')['status']=='DENIED' and c.execute('SELECT count(*) FROM receiver').fetchone()[0]==0,name)
    elif name=='stale_epoch_denied':
        c.execute("UPDATE fences SET epoch='ep2'");ck(deliver(path,'test')['status']=='DENIED',name)
    elif name=='stale_revision_denied':
        c.execute('UPDATE fences SET revision=3');ck(deliver(path,'test')['status']=='DENIED',name)
    elif name=='missing_fence_denied':
        c.execute('DELETE FROM fences');ck(deliver(path,'test')['status']=='DENIED',name)
    elif name=='missing_effect_denied':
        c.execute('DELETE FROM effects');ck(deliver(path,'test')['status']=='DENIED',name)
    elif name=='cancelled_denied':
        c.execute("UPDATE effects SET status='CANCELLED'");ck(deliver(path,'test')['status']=='DENIED',name)
    elif name=='receiver_mismatch_rejected':
        stored(c);c.execute("UPDATE receiver SET label='DENY'");rejected(lambda:deliver(path,'test'))
    elif name=='receipt_sha_rejected':
        stored(c);c.execute("UPDATE delivery_receipts SET sha256='fake'");rejected(lambda:deliver(path,'test'))
    elif name=='receipt_semantics_rejected':
        stored(c);b=json.loads(c.execute('SELECT payload FROM delivery_receipts').fetchone()[0]);b['revision']=4
        c.execute('UPDATE delivery_receipts SET payload=?,sha256=?',(js(b),digest(b)));rejected(lambda:deliver(path,'test'))
    elif name=='receipt_missing_rejected':
        stored(c);c.execute('DELETE FROM delivery_receipts');rejected(lambda:deliver(path,'test'))
    elif name=='orphan_receipt_rejected':
        stored(c);c.execute('DELETE FROM receiver');rejected(lambda:deliver(path,'test'))
    elif name=='delivered_cancelled_rejected':
        stored(c);c.execute("UPDATE effects SET status='CANCELLED'");rejected(lambda:deliver(path,'test'))
    elif name=='ack_flag_rejected':
        stored(c);c.execute("UPDATE effects SET status='ACKED',ack=0");rejected(lambda:deliver(path,'test'))
    elif name=='bad_role_rejected':rejected(lambda:execute(path,'invalid','test'))
    elif name=='empty_request_rejected':rejected(lambda:execute(path,'deliver',''))
    else:raise AssertionError('UNKNOWN_TEST')
    ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','INTEGRITY_'+name)


def main():
    cases=['fresh_delivery','repeat_delivery','durable_without_ack','durable_after_revocation',
           'durable_after_epoch_change','off_denies_new_receiver','stale_epoch_denied','stale_revision_denied',
           'missing_fence_denied','missing_effect_denied','cancelled_denied','receiver_mismatch_rejected',
           'receipt_sha_rejected','receipt_semantics_rejected','receipt_missing_rejected','orphan_receipt_rejected',
           'delivered_cancelled_rejected','ack_flag_rejected','bad_role_rejected','empty_request_rejected']
    completed=[]
    for name in cases:
        with tempfile.TemporaryDirectory(prefix='P1_C5Q_SELF_') as td:
            path=Path(td)/'CASE.sqlite';c=fixture(path)
            try:test_case(name,c,path)
            finally:c.close()
        completed.append(name)
    print('C5Q_SELFTEST='+str(len(completed))+'_OF_'+str(len(cases))+'_PASS',flush=True)
    print(js({'status':'PASS_SELFTEST_C5Q','cases':completed}),flush=True)


if __name__=='__main__':main()
