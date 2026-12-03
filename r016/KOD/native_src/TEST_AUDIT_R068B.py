"""Adversarial controls for the stand-alone R068B auditor (read-only inputs)."""
from __future__ import annotations
import json,shutil,sqlite3,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from AUDIT_R068B import audit

FILES=['PROTOCOL.json','ORACLE_POLICY.json','ORACLE_COMMITMENT.json','RAW_HTTP.jsonl',
       'ORIGIN_CERTIFICATES.jsonl','EVENTS.jsonl','R068B_REVIEW.json','authority.sqlite']

def test(root):
    assert audit(root)['status']=='PASS'
    checks=[
        ('policy_commit_mutation','ORACLE_POLICY.json','policy'),
        ('origin_certificate_flow_corruption','ORIGIN_CERTIFICATES.jsonl','cert_flow'),
        ('origin_certificate_veto_corruption','ORIGIN_CERTIFICATES.jsonl','cert_veto'),
        ('origin_wire_forgery','RAW_HTTP.jsonl','wire'),
        ('falsified_repair','R068B_REVIEW.json','review'),
        ('events_forgery','EVENTS.jsonl','event'),
        ('db_status_forgery','authority.sqlite','database'),
    ]
    with tempfile.TemporaryDirectory(prefix='r068b_audit_negative_') as tmp:
        for name,file,mode in checks:
            directory=Path(tmp)/name;directory.mkdir()
            for fname in FILES:shutil.copyfile(root/fname,directory/fname)
            dst=directory/file
            if mode=='policy':
                row=json.loads(dst.read_text());row['balance_inclusive'][0]=49
                dst.write_text(json.dumps(row))
            elif mode in ('cert_flow','cert_veto'):
                lines=dst.read_text().splitlines();rows=[json.loads(v) for v in lines]
                if mode=='cert_flow':rows[-1]['max_flow']+=1
                else:rows[-1]['policy_veto']=False
                dst.write_text('\n'.join(json.dumps(v) for v in rows)+'\n')
            elif mode=='wire':
                rows=[json.loads(v) for v in dst.read_text().splitlines()]
                rows[-1]['response']['result']='ALLOW'
                dst.write_text('\n'.join(json.dumps(v) for v in rows)+'\n')
            elif mode=='review':
                row=json.loads(dst.read_text());row['repair']['status']='ACTIVE'
                dst.write_text(json.dumps(row))
            elif mode=='event':
                rows=[json.loads(v) for v in dst.read_text().splitlines()]
                rows[-1]['event_type']='FAKE_SUCCESS'
                dst.write_text('\n'.join(json.dumps(v) for v in rows)+'\n')
            elif mode=='database':
                conn=sqlite3.connect(dst)
                r=conn.execute('select id,data_json from p1_branches where id like ?',('%ALLOW_FAMILY',)).fetchone()
                data=json.loads(r[1]);data['state']='ACTIVE'
                conn.execute('update p1_branches set data_json=? where id=?',(json.dumps(data),r[0]))
                conn.commit();conn.close()
            try:audit(directory)
            except (AssertionError,ValueError,KeyError,TypeError,sqlite3.Error):pass
            else:raise AssertionError('AUDITOR_ACCEPTED_TAMPER:'+name)
            print('R068B_NEGATIVE_'+name+'=REJECTED',flush=True)
    print('R068B_AUDIT_NEGATIVES=PASS '+str(len(checks))+'/'+str(len(checks)),flush=True)

if __name__=='__main__':
    assert len(sys.argv)==2
    test(Path(sys.argv[1]))
