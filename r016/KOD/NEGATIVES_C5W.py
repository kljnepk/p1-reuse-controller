"""C5W adversarial mutations of isolated copies, including selected semantically forged, resealed receipts.
Never touches native work. Every mutation must materially change its target before audit.
"""
from __future__ import annotations
import argparse,copy,hashlib,json,sqlite3,shutil,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5W import audit,js,dg

def ck(ok,why):
    if not ok:raise RuntimeError('NEGATIVES_C5W_'+why)
def sql(db,statement,params=()):
    c=sqlite3.connect(str(db));a=c.total_changes
    try:c.execute(statement,params);ck(c.total_changes>a,'NO_ACTUAL_MUTATION');c.commit()
    finally:c.close()
def change_stored_receipt(db):
    c=sqlite3.connect(str(db));row=c.execute("SELECT receipt_json FROM w_paid WHERE id='W:AUDIT:W:ISSUE_B'").fetchone()
    v=json.loads(row[0]);v['origin_receipt']['max_flow']+=1
    raw=js(v);c.execute("UPDATE w_paid SET receipt_json=?,receipt_sha=? WHERE id='W:AUDIT:W:ISSUE_B'",(raw,dg(v)))
    ck(c.total_changes,'RESHAPE');c.commit();c.close()
def change_cert_flow(db):
    c=sqlite3.connect(str(db));row=c.execute('SELECT id,proof_json FROM w_cert WHERE revision=12').fetchone()
    d=json.loads(row[1]);d['native_flow']+=1
    new=dg(d)
    # Semantic tamper reseals the certificate AND updates all primary references.
    c.execute('UPDATE w_cert SET id=?,proof_json=? WHERE id=?',(new,js(d),row[0]))
    c.execute('UPDATE w_root SET cert_id=? WHERE cert_id=?',(new,row[0]))
    c.execute('UPDATE w_issues SET cert_id=?,proof_sha=? WHERE cert_id=?',(new,new,row[0]))
    c.execute('UPDATE effects SET cert_id=? WHERE cert_id=?',(new,row[0]))
    c.execute('UPDATE effect_kinds SET evidence_id=? WHERE evidence_id=?',(new,row[0]))
    c.execute('UPDATE w_recoveries SET new_cert_id=? WHERE new_cert_id=?',(new,row[0]))
    # Reseal the durable receiver receipt to avoid a trivial integrity-only detection.
    row=c.execute("SELECT id,epoch,revision,cert_id,coord,label,h_sha,tenant FROM effects WHERE id='W:ISSUE_C'").fetchone()
    if row:
        obj=dict(zip(('id','epoch','revision','cert_id','coord','label','h_sha','tenant'),row));obj['coord']=json.loads(obj['coord'])
        c.execute('UPDATE delivery_receipts SET payload=?,sha256=? WHERE id=?',(js(obj),dg(obj),obj['id']))
    c.commit();c.close()

def mutate(case,dest):
    db=dest/'LIVE.sqlite'
    if case=='BASELINE_PREFIX':sql(db,"UPDATE events SET detail=detail||'X' WHERE seq=1")
    elif case=='HISTORY_H':sql(db,"UPDATE family_versions SET models='[]' WHERE revision=8")
    elif case=='PAID_LABEL':sql(db,"UPDATE w_paid SET label='DENY' WHERE id='W:SOURCE_1'")
    elif case=='AUDIT_REHASH_RECEIPT':change_stored_receipt(db)
    elif case=='CERT_REHASH_PRIMAL':change_cert_flow(db)
    elif case=='AUDIT_MATCH_FRAUD':sql(db,"UPDATE w_audits SET matched=1 WHERE decision='OFF_MISMATCH'")
    elif case=='AUDIT_POLICY_FRAUD':sql(db,"UPDATE w_audits SET observed_policy_sha=old_policy_sha WHERE decision='OFF_MISMATCH'")
    elif case=='AUDIT_RECEIPT_FRAUD':sql(db,"UPDATE w_audits SET receipt_sha=old_policy_sha WHERE decision='OFF_MISMATCH'")
    elif case=='RECOVERY_SOURCE_FRAUD':sql(db,"UPDATE w_recoveries SET fresh_source_id='W:SOURCE_1'")
    elif case=='RECOVERY_SCOPE_FRAUD':sql(db,"UPDATE w_recoveries SET scope_json='{}'")
    elif case=='ISSUED_COORD_FRAUD':sql(db,"UPDATE w_issues SET coord='{}' WHERE id='W:ISSUE_B'")
    elif case=='STALE_ISSUE_EPOCH':sql(db,"UPDATE w_issues SET epoch='stale' WHERE id='W:ISSUE_C'")
    elif case=='RECEIVER_LABEL_FRAUD':sql(db,"UPDATE receiver SET label='DENY' WHERE id='W:ISSUE_A'")
    elif case=='ACK_FRAUD':sql(db,"UPDATE effects SET ack=0 WHERE id='W:ISSUE_C'")
    elif case=='OLD_CERT_RESURRECT':sql(db,"UPDATE w_cert SET status='ACTIVE' WHERE revision=10")
    elif case=='FINAL_FENCE_REOPEN':sql(db,"UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")
    elif case=='FORGED_ORIGIN_POLICY':
        p=dest/'LATE'/'EPISODE_1'/'ORIGIN_CERTIFICATES.jsonl'
        rows=[json.loads(x) for x in p.read_text().splitlines()]
        rows[-1]['policy_sha256']='0'*64
        p.write_text(''.join(js(x)+'\n' for x in rows))
    elif case=='DRIFT_MARKER_ERASED':(dest/'LATE'/'EPISODE_1'/'SWITCH.txt').unlink()
    elif case=='RAW_WIRE_REHASH':
        p=dest/'LATE'/'EPISODE_2'/'HTTP.jsonl';rows=[json.loads(x) for x in p.read_text().splitlines()]
        rows[-1]['response']['status']='UNTRUSTED'
        p.write_text(''.join(js(x)+'\n' for x in rows))
    elif case=='FINAL_POST_CHECK_FRAUD':sql(db,"UPDATE w_audits SET matched=0 WHERE issue_id='W:ISSUE_C'")
    else:raise ValueError(case)

def run(work,code):
    work=Path(work);code=Path(code)
    baseline=audit(work,code);ck(baseline['status']=='PASS_INDEPENDENT_OFFLINE_C5W','BASELINE')
    cases=['BASELINE_PREFIX','HISTORY_H','PAID_LABEL','AUDIT_REHASH_RECEIPT','CERT_REHASH_PRIMAL',
           'AUDIT_MATCH_FRAUD','AUDIT_POLICY_FRAUD','AUDIT_RECEIPT_FRAUD','RECOVERY_SOURCE_FRAUD',
           'RECOVERY_SCOPE_FRAUD','ISSUED_COORD_FRAUD','STALE_ISSUE_EPOCH',
           'RECEIVER_LABEL_FRAUD','ACK_FRAUD','OLD_CERT_RESURRECT','FINAL_FENCE_REOPEN',
           'FORGED_ORIGIN_POLICY','DRIFT_MARKER_ERASED','RAW_WIRE_REHASH','FINAL_POST_CHECK_FRAUD']
    outcomes=[]
    with tempfile.TemporaryDirectory(prefix='P1_C5W_TAMPERS_') as td:
        td=Path(td)
        for case in cases:
            dest=td/case
            # The complete evidence is copied; no symlinks or mutation of original input.
            shutil.copytree(work,dest,symlinks=False)
            mutate(case,dest)
            try:audit(dest,code)
            except (ValueError,KeyError,TypeError,sqlite3.Error,IndexError) as exc:
                msg=str(exc);ck(msg.startswith('AUDIT_C5W_') or isinstance(exc,(KeyError,TypeError,sqlite3.Error,IndexError)),
                    'UNEXPECTED_FAILURE_'+case)
                outcomes.append({'case':case,'rejected':True,'reason':msg[:120]})
            else:raise RuntimeError('NEGATIVES_C5W_ACCEPTED_FORGED_'+case)
    return {'status':'PASS_C5W_20_SEMANTIC_MUTATIONS','count':len(outcomes),'cases':outcomes}

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
    v=a.parse_args();print(js(run(v.work,v.code)))
