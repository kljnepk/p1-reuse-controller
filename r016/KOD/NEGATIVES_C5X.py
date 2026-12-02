"""C5X independent tamper matrix: actual SQLite/data changes, rehashed where marked.
Never changes native parent or original work. All mutations run on temporary copies.
"""
from __future__ import annotations
import argparse,hashlib,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from AUDIT_C5X import audit

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()

def sql(c,statement,*args):
    before=c.total_changes;c.execute(statement,args)
    if c.total_changes==before:raise RuntimeError('NEGATIVE_NOT_MUTATED')

def mutate(name,root):
    db=root/'LIVE.sqlite';c=sqlite3.connect(db);c.row_factory=sqlite3.Row
    first='PERSISTENT_UNIDENTIFIABLE';second='PERSISTENT_IDENTIFIABLE'
    try:
        if name=='PARENT_EVENT':
            sql(c,"UPDATE events SET detail=? WHERE seq=1",'{"rehashed":"false_history"}')
        elif name=='CONTROL_TENANT':
            sql(c,"UPDATE fences SET status='OFF' WHERE tenant='MESH_1'")
        elif name=='PAID_REHASH_RESPONSE':
            row=c.execute("SELECT * FROM x_paid WHERE reason='PROOF_SOURCE' LIMIT 1").fetchone()
            p=json.loads(row['receipt_json']);p['response']['result']='ALLOW' if row['label']=='DENY' else 'DENY'
            sql(c,'UPDATE x_paid SET receipt_json=?,receipt_sha=? WHERE id=?',js(p),dg(p),row['id'])
        elif name=='PAID_LABEL':
            sql(c,"UPDATE x_paid SET label='ALLOW' WHERE reason='ADAPTIVE_LEARN' AND label='DENY'")
        elif name=='PAID_REASON':
            sql(c,"UPDATE x_paid SET reason='NOT_PAID' WHERE reason='ADAPTIVE_LEARN'")
        elif name=='PAID_SERVICE_SHA':
            sql(c,"UPDATE x_paid SET service_sha=? WHERE reason='PROOF_SOURCE'",'0'*64)
        elif name=='H_RESEALED':
            row=c.execute('SELECT * FROM x_family WHERE id=?',(second,)).fetchone()
            hs=json.loads(row['models_json']);hs.pop()
            sql(c,'UPDATE x_family SET models_json=?,model_sha=? WHERE id=?',js(hs),dg(hs),second)
            sql(c,'UPDATE x_guard SET model_sha=? WHERE id=?',dg(hs),second)
        elif name=='H_OBSERVATION_LABEL':
            row=c.execute('SELECT * FROM x_family WHERE id=?',(second,)).fetchone()
            obs=json.loads(row['observations_json']);obs[0]['label']='DENY' if obs[0]['label']=='ALLOW' else 'ALLOW'
            sql(c,'UPDATE x_family SET observations_json=? WHERE id=?',js(obs),second)
        elif name=='EPISODE_H_COUNT':
            sql(c,'UPDATE x_episode SET remaining_h=1 WHERE id=?',first)
        elif name=='EPISODE_POLICY_REHASH':
            sql(c,'UPDATE x_episode SET policy_sha=? WHERE id=?',('e'*64),second)
        elif name=='EPISODE_MODE':
            sql(c,'UPDATE x_episode SET trust_mode=? WHERE id=?','WRONG_TRUST',first)
        elif name=='CERT_REHASH_SCOPE':
            row=c.execute('SELECT * FROM x_cert WHERE label=? LIMIT 1',('ALLOW',)).fetchone()
            obj=json.loads(row['proof_json']);obj['region']['balance']=[63,70]
            sql(c,'UPDATE x_cert SET proof_json=?,region=? WHERE id=?',js(obj),js(obj['region']),row['id'])
        elif name=='CERT_ACTIVE_STALE':
            sql(c,"UPDATE x_cert SET status='ACTIVE' WHERE status='REVOKED'")
        elif name=='CERT_G1_RESEAL':
            row=c.execute('SELECT * FROM x_cert LIMIT 1').fetchone();obj=json.loads(row['proof_json']);obj['g1_sha256']='f'*64
            sql(c,'UPDATE x_cert SET proof_json=? WHERE id=?',js(obj),row['id'])
        elif name=='ISSUE_LABEL_COHERENT':
            row=c.execute('SELECT * FROM x_issue WHERE label=? LIMIT 1',('ALLOW',)).fetchone()
            sql(c,"UPDATE x_issue SET label='DENY' WHERE id=?",row['id'])
            sql(c,"UPDATE effects SET label='DENY' WHERE id=?",row['id'])
            sql(c,"UPDATE receiver SET label='DENY' WHERE id=?",row['id'])
        elif name=='ISSUE_STALE_REV':
            sql(c,'UPDATE x_issue SET revision=13 WHERE label=?','ALLOW')
        elif name=='POST_CHECK_REHASH':
            sql(c,"UPDATE x_post SET match=0,observed='DENY' WHERE expected='ALLOW'")
        elif name=='GUARD_REOPEN':
            sql(c,"UPDATE x_guard SET status='ACTIVE' WHERE status='OFF'")
        elif name=='RECEIVER_LABEL':
            sql(c,"UPDATE receiver SET label='ALLOW' WHERE id='X:ISSUE_0_0'")
        elif name=='ISSUE_EVENT_REMOVED':
            sql(c,"UPDATE events SET op='X_FORGED_EVENT' WHERE op='X_ISSUE_CERTIFIED'")
        elif name=='RAW_WIRE_REHASH':
            folder=root/'PERSISTENT'/second/'HTTP.jsonl'
            rows=[json.loads(v) for v in folder.read_text().splitlines()]
            prev=rows[0]['service'];rows[0]['service']='FORGED'
            if rows[0]['service']==prev:raise RuntimeError('WIRE_MUTATION_NOOP')
            folder.write_text(''.join(js(v)+'\n' for v in rows))
        elif name=='SERVICE_EXIT':
            file=root/'PERSISTENT'/first/'END.json';obj=json.loads(file.read_text());obj['exit']=-9;file.write_text(js(obj)+'\n')
        else:raise ValueError('UNKNOWN_MUTATION_'+name)
        c.commit()
    finally:c.close()

NAMES=['PARENT_EVENT','CONTROL_TENANT','PAID_REHASH_RESPONSE','PAID_LABEL','PAID_REASON',
       'PAID_SERVICE_SHA','H_RESEALED','H_OBSERVATION_LABEL','EPISODE_H_COUNT',
       'EPISODE_POLICY_REHASH','EPISODE_MODE','CERT_REHASH_SCOPE','CERT_ACTIVE_STALE',
       'CERT_G1_RESEAL','ISSUE_LABEL_COHERENT','ISSUE_STALE_REV','POST_CHECK_REHASH',
       'GUARD_REOPEN','RECEIVER_LABEL','ISSUE_EVENT_REMOVED','RAW_WIRE_REHASH','SERVICE_EXIT']

def run(work,code,parent):
    baseline=audit(work,code,parent)
    if baseline['status']!='PASS_INDEPENDENT_OFFLINE_C5X':raise RuntimeError('NO_BASELINE')
    rows=[]
    with tempfile.TemporaryDirectory(prefix='P1_C5X_ADVERSARIAL_') as d:
        for name in NAMES:
            work_copy=Path(d)/name;shutil.copytree(work,work_copy)
            mutate(name,work_copy)
            try:
                audit(work_copy,code,parent)
                raise RuntimeError('STOP_NEGATIVE_ACCEPTED_'+name)
            except (AssertionError,ValueError,KeyError,IndexError,sqlite3.Error) as ex:
                rows.append({'case':name,'reason':str(ex)[:180],'rejected':True})
    return {'status':'PASS_C5X_SEMANTIC_TAMPERS_REJECTED','baseline':baseline['status'],
            'count':len(rows),'cases':rows}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('work','code','parent'):p.add_argument('--'+n,required=True)
    a=p.parse_args()
    try:print(js(run(a.work,a.code,a.parent)))
    except BaseException as e:print(str(e),file=sys.stderr);raise SystemExit(2)
