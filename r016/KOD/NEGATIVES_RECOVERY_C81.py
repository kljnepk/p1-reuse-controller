"""Independent rejection of altered recovery evidence; original files untouched."""
import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_RECOVERY_C81 import audit_case, js, dg
from NEGATIVES_CHECKPOINTS_C77 import rechain


def mutate(root,name):
    target='LIVE_TARGET/PHYSICAL.sqlite' if name in ('HIDDEN_REMOTE_EFFECT','WIRE_FALSE_SUCCESS','REMOTE_ORIGIN_MISSING') else ('SNAPSHOT_SUBSET_INSIDE.sqlite' if name=='PARTIAL_SUBSET_PROGRESS' else 'MACHINE.sqlite')
    c=sqlite3.connect(root/target);c.row_factory=sqlite3.Row
    try:
        if name=='HIDDEN_REMOTE_EFFECT':
            c.execute("INSERT INTO effects VALUES('stale/unsent','{}','{}')")
        elif name=='WIRE_FALSE_SUCCESS':
            c.execute("UPDATE wire SET status=200 WHERE path='/commit' AND status=409")
        elif name=='REMOTE_ORIGIN_MISSING':
            c.execute("DELETE FROM origins WHERE id='monitor/probe:MON:1:PAID'")
        elif name=='FAKE_LOCAL_ACK':
            c.execute("INSERT INTO receiver VALUES('stale/unsent','JOINT','ALLOW','fake')")
        elif name=='REFUSAL_OMITTED_FROM_RESULT':
            trigger=c.execute("SELECT sql FROM sqlite_master WHERE name='c76_no_result_update'").fetchone()[0]
            c.execute('DROP TRIGGER c76_no_result_update')
            row=c.execute("SELECT * FROM c76_results WHERE request_id='stale/unsent'").fetchone();body=json.loads(row['body'])
            del body['denied_effect_attempts'];body['contract']='C76_VERIFIED_RESULT_WITH_EFFECT_HISTORY_V1'
            c.execute('UPDATE c76_results SET body=?,digest=? WHERE request_id=?',(js(body),dg(body),row['request_id']))
            event=json.loads(c.execute('SELECT payload FROM events WHERE seq=?',(row['event_seq'],)).fetchone()[0]);event['result_sha']=dg(body)
            c.execute('UPDATE events SET payload=? WHERE seq=?',(js(event),row['event_seq']));rechain(c);c.execute(trigger)
        elif name=='REFUSAL_SERVICE_RESEALED':
            trigger=c.execute("SELECT sql FROM sqlite_master WHERE name='c81_refusal_no_update'").fetchone()[0];c.execute('DROP TRIGGER c81_refusal_no_update')
            row=c.execute('SELECT * FROM c81_refusals').fetchone();body=json.loads(row['body']);body['service_sha256']='0'*64
            c.execute('UPDATE c81_refusals SET body=?,digest=?',(js(body),dg(body)))
            c.execute('UPDATE l_outbox SET response=? WHERE id=?',(js(body),row['id']))
            c.execute('UPDATE events SET payload=? WHERE seq=?',(js(body),row['event_seq']));rechain(c);c.execute(trigger)
        elif name=='MONITOR_CHANGED_ATTEMPT':
            c.execute("UPDATE l_inbox SET attempt=2 WHERE id='monitor/probe'")
        elif name=='MONITOR_PLAN_RESEALED':
            trigger=c.execute("SELECT sql FROM sqlite_master WHERE name='c81_monitor_plan_no_update'").fetchone()[0];c.execute('DROP TRIGGER c81_monitor_plan_no_update')
            row=c.execute("SELECT * FROM c81_monitors WHERE request_id='monitor/probe'").fetchone();body=json.loads(row['body']);body['attempt']=2
            c.execute('UPDATE c81_monitors SET body=?,digest=? WHERE ticket=?',(js(body),dg(body),row['ticket']));c.execute(trigger)
        else:
            row=c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone();body=json.loads(row[0])
            if name=='SUBSET_EVIDENCE_MISSING':body['evidence'].remove('REPAIR:1/SUBSET/0')
            else:body['remaining'].pop(0)
            c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:1'",(js(body),))
        c.commit()
    finally:c.close()


def run(work,code):
    work,code=Path(work),Path(code);cases=[]
    for name in ('HIDDEN_REMOTE_EFFECT','WIRE_FALSE_SUCCESS','REMOTE_ORIGIN_MISSING','FAKE_LOCAL_ACK',
                 'REFUSAL_OMITTED_FROM_RESULT','REFUSAL_SERVICE_RESEALED','MONITOR_CHANGED_ATTEMPT',
                 'MONITOR_PLAN_RESEALED','SUBSET_EVIDENCE_MISSING','PARTIAL_SUBSET_PROGRESS'):
        with tempfile.TemporaryDirectory(prefix='C81_NEG_',dir=work.parent) as temp:
            root=Path(temp)/'CONSENSUS';shutil.copytree(work/'CONSENSUS',root);mutate(root,name)
            try:audit_case(root,code)
            except AssertionError as error:cases.append({'name':name,'rejected':True,'reason':str(error)})
            else:raise AssertionError('C81_ACCEPTED_FALSE_RECOVERY_'+name)
    result={'status':'PASS_C81_RECOVERY_EVIDENCE_FALSIFICATIONS','count':len(cases),'cases':cases}
    (work/'NEGATIVES_RECOVERY_C81.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(js(result));return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    a=p.parse_args();run(a.work,a.code)
