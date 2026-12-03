"""Mutation tests on COPIES of the offline evidence only; never the native data."""
from __future__ import annotations
import argparse,json,sqlite3,tempfile,shutil,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_R068F import audit

def update_json(dest,name,action):
    p=dest/name;d=json.loads(p.read_text());action(d);p.write_text(json.dumps(d))
def sql_update(dest,table,callback,where='ORDER BY id LIMIT 1'):
    c=sqlite3.connect(dest/'authority.sqlite')
    try:
        id,raw=c.execute(f'SELECT id,data_json FROM {table} {where}').fetchone()
        val=json.loads(raw);callback(val)
        c.execute(f'UPDATE {table} SET data_json=? WHERE id=?',(json.dumps(val),id));c.commit()
    finally:c.close()
def negate(x):return 'DENY' if x=='ALLOW' else 'ALLOW'
def edit_cp(d):sql_update(d,'p1_r068e_recoveries',lambda x:x.update(original_e1_checkpoint='CP_FAKE'))
def edit_child(d):
    c=sqlite3.connect(d/'authority.sqlite')
    try:
        row=json.loads(c.execute('SELECT data_json FROM p1_r068e_recoveries').fetchone()[0]);ident=row['activated_children'][0]
        doc=json.loads(c.execute('SELECT data_json FROM p1_classes WHERE id=?',(ident,)).fetchone()[0])
        doc['stored_result']=negate(doc['stored_result'])
        c.execute('UPDATE p1_classes SET data_json=? WHERE id=?',(json.dumps(doc),ident));c.commit()
    finally:c.close()
def edit_history(d):
    sql_update(d,'p1_executions',lambda x:x.update(result='DENY'),"WHERE id='MESH_1-R10'")
def edit_heldout_execution(d):
    review=json.loads((d/'R068F_REVIEW.json').read_text())
    sql_update(d,'p1_executions',lambda x:x.update(source_kind='REUSED'),
               "WHERE id='"+review['heldout'][0]['id']+"'")
def edit_counter(d):
    sql_update(d,'p1_r068f_counterexamples',lambda x:x.update(actual='DENY'))

def run(root):
    initial=audit(root)
    assert initial['status']=='PASS_INDEPENDENT_R068F'
    tests=[
      ('POLICY',lambda d:update_json(d,'ORACLE_POLICY.json',lambda x:x.update(policy_version='forged'))),
      ('HELDOUT_PIN',lambda d:update_json(d,'ORACLE_COMMITMENT.json',lambda x:x.update(heldout_sha256='0'*64))),
      ('ORIGIN_CERT',lambda d:(d/'ORIGIN_CERTIFICATES.jsonl').write_text(
        '\n'.join((d/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()[:-1])+'\n')),
      ('HTTP_STATUS',lambda d:(d/'RAW_HTTP.jsonl').write_text('\n'.join(
        json.dumps(dict(json.loads(line),status=503)) if i==0 else line
        for i,line in enumerate((d/'RAW_HTTP.jsonl').read_text().splitlines()))+'\n')),
      ('EVENT_EXPORT',lambda d:(d/'EVENTS.jsonl').write_text('')), 
      ('CHECKPOINT',edit_cp),
      ('CHILD_LABEL',edit_child),
      ('HELDOUT_LABEL',lambda d:update_json(d,'R068F_REVIEW.json',
                          lambda x:x['heldout'][0].update(actual=negate(x['heldout'][0]['actual'])))),
      ('HISTORICAL_ERROR',edit_history),
      ('ORIGIN_BYPASS',edit_heldout_execution),
    ]
    if initial['case']=='CROSS_ISLAND':tests.append(('COUNTEREXAMPLE',edit_counter))
    with tempfile.TemporaryDirectory(prefix='p1_r068f_mutations_') as tmp:
        for name,mutate in tests:
            dest=Path(tmp)/name;shutil.copytree(root,dest)
            mutate(dest)
            try:audit(dest)
            except (AssertionError,KeyError,ValueError,IndexError,TypeError,sqlite3.DatabaseError):
                print('R068F_TAMPER_'+name+'=REJECTED',flush=True)
            else:raise AssertionError('UNDETECTED_TAMPER:'+name)
    print('R068F_AUDITOR_NEGATIVES=PASS '+str(len(tests))+'/'+str(len(tests)),flush=True)
    return len(tests)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    a=p.parse_args();run(a.path)
