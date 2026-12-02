"""Adversarial mutations of copies; never touch the genuine scenario.
Audit must refuse fabricated evidence even when JSON remains parseable.
"""
from __future__ import annotations
import argparse,copy,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from AUDIT_R068C import audited


def db_patch(path,table,ident,edit):
    db=sqlite3.connect(path/'authority.sqlite')
    try:
        old=db.execute('SELECT data_json FROM p1_'+table+' WHERE id=?',(ident,)).fetchone()
        assert old is not None
        row=json.loads(old[0]);edit(row)
        db.execute('UPDATE p1_'+table+' SET data_json=? WHERE id=?',
                   (json.dumps(row,sort_keys=True,separators=(',',':')),ident))
        db.commit()
    finally:db.close()

def rewrite(path,name,edit):
    p=path/name
    obj=json.loads(p.read_text());edit(obj)
    p.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')

def main(root):
    result=audited(root);assert result['status']=='PASS_LIMITED_BOUNDED_EXCEPTION_REPAIR'
    rev=json.loads((root/'R068C_REVIEW.json').read_text()); ident=rev['original_late_execution']
    violations=[
      ('WRONG_POLICY_SHA',lambda p:rewrite(p,'ORACLE_COMMITMENT.json',lambda x:x.update(policy_sha256='f'*64))),
      ('FALSIFIED_BOUNDS',lambda p:db_patch(p,'r068c_recoveries',ident,
             lambda x:x['hypothesis']['bounds']['balance'].__setitem__(0,48))),
      ('FAKE_E1_CHECKPOINT',lambda p:db_patch(p,'r068c_recoveries',ident,
             lambda x:x.update(original_e1_checkpoint='not-a-real-cp'))),
      ('FAKE_ACTIVE_CLASS_SOURCE',lambda p:db_patch(p,'classes',rev['active_children'][2],
             lambda x:x.update(source_execution_id=ident))),
      ('FALSIFIED_VALIDATION_LABEL',lambda p:db_patch(p,'r068c_recoveries',ident,
             lambda x:x['validation'][0].update(truth='ALLOW'))),
      ('REMOVED_WRONG_RESULT',lambda p:db_patch(p,'executions',ident,
             lambda x:x.update(result='DENY'))),
      ('FORGED_HELDOUT_REFERENCE',lambda p:db_patch(p,'executions',rev['heldout_late_reference'],
             lambda x:x.update(source_kind='REUSED'))),
      ('ERASED_PAID_HTTP',lambda p:(p/'RAW_HTTP.jsonl').write_text(
              '\n'.join((p/'RAW_HTTP.jsonl').read_text().splitlines()[:-1])+'\n')),
      ('FABRICATED_ORIGIN_CERTIFICATE',lambda p:(p/'ORIGIN_CERTIFICATES.jsonl').write_text(
              '\n'.join((p/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()[:-1])+'\n')),
      ('FICTIONAL_VALIDATION_CYCLE',lambda p:db_patch(p,'cycles',rev['repaired_cycle'],
             lambda x:x.update(passed=False))),
      ('HOLDOUT_TRAINING_LEAK',lambda p:db_patch(p,'r068c_recoveries',ident,
             lambda x:x['selection'].append({'request':rev['heldout_new_request'],'result':'DENY',
                         'kind':'FAKE','probe_http':[1],'full_http':[1,2,3,4],
                         'checkpoint_id':x['original_e1_checkpoint']}))),
    ]
    for name,change in violations:
        with tempfile.TemporaryDirectory(prefix='p1_r068c_mut_') as tmp:
            path=Path(tmp)/'data';shutil.copytree(root,path)
            change(path)
            try:audited(path)
            except (AssertionError,KeyError,ValueError,IndexError) as exc:
                print('R068C_TAMPER_'+name+'=REJECTED; reason='+str(exc)[:90],flush=True)
            else:raise AssertionError('MUTATION_ACCEPTED:'+name)
    print('R068C_INDEPENDENT_TAMPER_TESTS=PASS '+str(len(violations))+'/'+str(len(violations)),flush=True)
    return 0

if __name__=='__main__':
    ar=argparse.ArgumentParser();ar.add_argument('--path',type=Path,required=True)
    a=ar.parse_args();raise SystemExit(main(a.path))
