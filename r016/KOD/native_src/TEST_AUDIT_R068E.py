"""Independent adversarial alterations of COPIES of R068E offline records.
Never edits the original experiment path; tests rejection, not benchmark speed.
"""
from __future__ import annotations
import argparse,json,shutil,sqlite3,tempfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_R068E import audit

def update_json(dest,filename,change):
    path=dest/filename;d=json.loads(path.read_text());change(d)
    path.write_text(json.dumps(d),encoding='utf-8')
def update_db(dest,table,func):
    c=sqlite3.connect(dest/'authority.sqlite')
    try:
        id,raw=c.execute(f'SELECT id,data_json FROM {table} ORDER BY id LIMIT 1').fetchone()
        d=json.loads(raw);func(d)
        c.execute(f'UPDATE {table} SET data_json=? WHERE id=?',(json.dumps(d),id));c.commit()
    finally:c.close()
def flip(label):return 'DENY' if label=='ALLOW' else 'ALLOW'
def edit_checkpoint(dest):
    def change(d):d.update(original_e1_checkpoint='CP_NOT_REAL')
    update_db(dest,'p1_r068e_recoveries',change)
def edit_false_validation(dest):
    def change(d):d['validation'][0]['result']=flip(d['validation'][0]['result'])
    update_db(dest,'p1_r068e_recoveries',change)
def edit_child(dest):
    c=sqlite3.connect(dest/'authority.sqlite')
    try:
        row=json.loads(c.execute('SELECT data_json FROM p1_r068e_recoveries').fetchone()[0]);id=row['activated_children'][0]
        d=json.loads(c.execute('SELECT data_json FROM p1_classes WHERE id=?',(id,)).fetchone()[0])
        d['stored_result']=flip(d['stored_result'])
        c.execute('UPDATE p1_classes SET data_json=? WHERE id=?',(json.dumps(d),id));c.commit()
    finally:c.close()
def edit_old_error(dest):
    c=sqlite3.connect(dest/'authority.sqlite')
    try:
        r=c.execute("SELECT data_json FROM p1_executions WHERE id='MESH_1-R10'").fetchone()
        d=json.loads(r[0]);d['result']='DENY'
        c.execute("UPDATE p1_executions SET data_json=? WHERE id='MESH_1-R10'",(json.dumps(d),));c.commit()
    finally:c.close()
def edit_unknown(dest):
    c=sqlite3.connect(dest/'authority.sqlite')
    try:
        r=json.loads((dest/'R068E_REVIEW.json').read_text());id=r['unknown_origin_id']
        d=json.loads(c.execute('SELECT data_json FROM p1_executions WHERE id=?',(id,)).fetchone()[0]);d['source_kind']='REUSED'
        c.execute('UPDATE p1_executions SET data_json=? WHERE id=?',(json.dumps(d),id));c.commit()
    finally:c.close()
def run(root):
    assert audit(root)['status']=='PASS_INDEPENDENT_OFFLINE_R068E'
    attempts=[
        ('POLICY',lambda d:update_json(d,'ORACLE_POLICY.json',
            lambda x:x.update(policy_version='tampered'))),
        ('POLICY_PIN',lambda d:update_json(d,'ORACLE_COMMITMENT.json',
            lambda x:x.update(policy_sha256='0'*64))),
        ('MISSING_CERT',lambda d:(d/'ORIGIN_CERTIFICATES.jsonl').write_text('\n'.join(
            (d/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()[:-1])+'\n')),
        ('HTTP_STATUS',lambda d:(d/'RAW_HTTP.jsonl').write_text('\n'.join(
            json.dumps(dict(json.loads(s),status=503)) if i==0 else s
            for i,s in enumerate((d/'RAW_HTTP.jsonl').read_text().splitlines()))+'\n')),
        ('EVENT_EXPORT',lambda d:(d/'EVENTS.jsonl').write_text(
            (d/'EVENTS.jsonl').read_text().splitlines()[0]+'\n')),
        ('E1_CHECKPOINT',edit_checkpoint),
        ('VALIDATION_FAKE',edit_false_validation),
        ('CHILD_FAKE',edit_child),
        ('HISTORICAL_ERROR_ERASED',edit_old_error),
        ('UNSEEN_FALSLY_REUSED',edit_unknown),
    ]
    with tempfile.TemporaryDirectory(prefix='p1_r068e_auditor_negative_') as folder:
        for name,alter in attempts:
            dest=Path(folder)/name
            shutil.copytree(root,dest)
            alter(dest)
            try:audit(dest)
            except (AssertionError,KeyError,TypeError,ValueError,IndexError):
                print('R068E_AUDIT_TAMPER_'+name+'=REJECTED',flush=True)
            else:raise AssertionError('AUDITOR_ACCEPTED_FORGED:'+name)
    print('R068E_INDEPENDENT_NEGATIVE_TESTS=PASS '+str(len(attempts))+'/'+str(len(attempts)),flush=True)
    return len(attempts)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    a=p.parse_args();run(a.path)
