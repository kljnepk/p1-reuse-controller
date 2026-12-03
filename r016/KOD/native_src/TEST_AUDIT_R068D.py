"""Reject independently introduced false evidence in R068D research result."""
from __future__ import annotations
import argparse,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_R068D import audit

def run(root):
    assert audit(root,True)['status']=='PASS'
    edits=[]
    def json_edit(dest,name,edit):
        p=dest/name;doc=json.loads(p.read_text());edit(doc);p.write_text(json.dumps(doc))
    edits.extend([
        ('POLICY_VERSION',lambda d:json_edit(d,'ORACLE_POLICY.json',lambda o:o.update(policy_version='falsified'))),
        ('PIN_MISMATCH',lambda d:json_edit(d,'ORACLE_COMMITMENT.json',lambda o:o.update(policy_sha256='0'*64))),
        ('GUARD_FALSE_CLAIM',lambda d:json_edit(d,'R068D_REVIEW.json',lambda o:o.update(wrong_issued_count=1))),
        ('EXPORTED_EVENTS_TAMPER',lambda d:(d/'EVENTS.jsonl').write_text((d/'EVENTS.jsonl').read_text().splitlines()[0]+'\n')),
        ('MISSING_CERTIFICATE',lambda d:(d/'ORIGIN_CERTIFICATES.jsonl').write_text('\n'.join((d/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()[:-1])+'\n')),
        ('WIRE_ERROR',lambda d:(d/'RAW_HTTP.jsonl').write_text('\n'.join([json.dumps(dict(json.loads(x),status=503)) if n==0 else x for n,x in enumerate((d/'RAW_HTTP.jsonl').read_text().splitlines())])+'\n')),
    ])
    def db_tamper(d):
        con=sqlite3.connect(d/'authority.sqlite')
        row=con.execute("SELECT id,data_json FROM p1_branches WHERE id='MESH_1/ALLOW_FAMILY'").fetchone()
        obj=json.loads(row[1]);obj['state']='OFF'
        con.execute('UPDATE p1_branches SET data_json=? WHERE id=?',(json.dumps(obj),row[0]));con.commit();con.close()
    edits.append(('DB_BRANCH_FORGERY',db_tamper))
    def fake_witness(d):
        con=sqlite3.connect(d/'authority.sqlite')
        row=con.execute('SELECT id,data_json FROM p1_r068c_recoveries').fetchone()
        obj=json.loads(row[1]);obj['validation'][0]['truth']='ALLOW' if obj['validation'][0]['truth']=='DENY' else 'DENY'
        con.execute('UPDATE p1_r068c_recoveries SET data_json=? WHERE id=?',(json.dumps(obj),row[0]));con.commit();con.close()
    edits.append(('DB_FAKE_VALIDATION',fake_witness))
    with tempfile.TemporaryDirectory(prefix='r068d_audit_neg_') as tmp:
        for name,edit in edits:
            p=Path(tmp)/name;shutil.copytree(root,p)
            edit(p)
            try:audit(p,True)
            except (AssertionError,KeyError,ValueError):
                print('R068D_TAMPER_'+name+'=REJECTED',flush=True)
            else:raise AssertionError('AUDITOR_ACCEPTED_TAMPER:'+name)
    print('R068D_INDEPENDENT_AUDITOR_NEGATIVES=PASS '+str(len(edits))+'/'+str(len(edits)),flush=True)
    return len(edits)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    args=p.parse_args();run(args.path)
