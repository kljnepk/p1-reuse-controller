"""Semantic falsifications of C5Y evidence; verifies each mutation actually changes bytes.
Several mutations recompute hashes to ensure rejection is semantic, not CRC-only.
"""
from __future__ import annotations
import argparse,hashlib,json,shutil,sqlite3,subprocess,sys,tempfile
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def ck(x,w):
    if not x:raise RuntimeError('STOP_C5Y_NEG_'+w)

def mutate(case,root):
    c=sqlite3.connect(root/'LIVE.sqlite');c.row_factory=sqlite3.Row
    d=sqlite3.connect(root/'DIAGNOSTIC_RECEIVER.sqlite')
    try:
        if case=='PARENT_EVENT':c.execute("UPDATE events SET op='FRAUD' WHERE seq=(SELECT MIN(seq) FROM events)")
        elif case=='E1_LABEL':c.execute("UPDATE y_paid SET label='DENY' WHERE id='Y:E1'")
        elif case=='DIAGNOSTIC_WRONG':d.execute("UPDATE y_wrong SET used_label='DENY' WHERE id='Y:E2_WRONG'")
        elif case=='DIAGNOSTIC_ERASE':c.execute("DELETE FROM events WHERE op='Y_DIAGNOSTIC_WRONG_CONSUMED'")
        elif case=='PAID_REHASH':
            r=c.execute("SELECT receipt_json FROM y_paid WHERE id='Y:E1'").fetchone()
            payload=json.loads(r['receipt_json']);payload['origin_receipt']['final_label']='DENY'
            newsha=dg(payload)
            c.execute("UPDATE y_paid SET receipt_json=?,receipt_sha=? WHERE id='Y:E1'",(js(payload),newsha))
            evt=c.execute("SELECT seq,detail FROM events WHERE op='Y_PHYSICAL_ORIGIN' AND rid='Y:E1'").fetchone()
            detail=json.loads(evt['detail']);detail['receipt_sha']=newsha
            c.execute('UPDATE events SET detail=? WHERE seq=?',(js(detail),evt['seq']))
        elif case=='H_REHASH':
            r=c.execute('SELECT expanded_models_json FROM y_family').fetchone()
            h=json.loads(r['expanded_models_json']);h[0]['q']=28;h[0]['id']='C_65_67_28'
            c.execute('UPDATE y_family SET expanded_models_json=?,model_sha=?',(js(h),dg(h)))
        elif case=='H_OLD_NOT_EMPTY':c.execute("UPDATE y_family SET old_empty=0")
        elif case=='EPOCH_REV':c.execute("UPDATE y_epoch SET revision=18")
        elif case=='REOPEN_FENCE':c.execute("UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")
        elif case=='CERT_REOPEN':c.execute("UPDATE y_cert SET status='ACTIVE' WHERE kind='ALLOW'")
        elif case=='CERT_SCOPE_REHASH':
            r=c.execute("SELECT * FROM y_cert WHERE kind='ALLOW'").fetchone();pf=json.loads(r['proof_json'])
            pf['box']['amount']=[27,29];pf['label']='ALLOW'
            new_id=dg(pf)
            c.execute("UPDATE y_cert SET box=?, proof_json=?, id=? WHERE kind='ALLOW'",(js(pf['box']),js(pf),new_id))
            c.execute("UPDATE y_issue SET cert_id=? WHERE cert_id=?",(new_id,r['id']))
            c.execute("UPDATE effects SET cert_id=? WHERE cert_id=?",(new_id,r['id']))
        elif case=='ISSUE_COHERENT_LABEL':
            rid='Y:ISSUE:ALLOW';c.execute("UPDATE y_issue SET label='DENY' WHERE id=?",(rid,))
            c.execute("UPDATE effects SET label='DENY' WHERE id=?",(rid,))
            c.execute("UPDATE receiver SET label='DENY' WHERE id=?",(rid,))
            r=c.execute('SELECT payload FROM delivery_receipts WHERE id=?',(rid,)).fetchone()
            body=json.loads(r['payload']);body['label']='DENY'
            c.execute('UPDATE delivery_receipts SET payload=?,sha256=? WHERE id=?',(js(body),dg(body),rid))
        elif case=='ISSUE_COORD':c.execute("UPDATE y_issue SET coord=? WHERE id='Y:ISSUE:DENY'",(js({'balance':63,'credit':20,'amount':30,'vip':True}),))
        elif case=='POST_NOT_MATCH':c.execute("UPDATE y_post SET match=0 WHERE id='Y:POST:Y:ISSUE:DENY'")
        elif case=='POST_WRONG_LABEL':c.execute("UPDATE y_post SET label='ALLOW' WHERE id='Y:POST:Y:ISSUE:DENY'")
        elif case=='RECEIPT_PAYLOAD_REHASH':
            rid='Y:ISSUE:DENY';r=c.execute('SELECT payload FROM delivery_receipts WHERE id=?',(rid,)).fetchone()
            body=json.loads(r['payload']);body['revision']=18
            c.execute('UPDATE delivery_receipts SET payload=?,sha256=? WHERE id=?',(js(body),dg(body),rid))
        elif case=='CERT_POLICY_SOURCE':
            r=c.execute('SELECT * FROM y_cert WHERE kind=?',('DENY',)).fetchone();pf=json.loads(r['proof_json'])
            pf['trusted_policy']['credit_floor']=27;pf['policy_sha256']=dg(pf['trusted_policy'])
            new_id=dg(pf)
            c.execute('UPDATE y_cert SET id=?,proof_json=? WHERE id=?',(new_id,js(pf),r['id']))
            c.execute('UPDATE y_issue SET cert_id=? WHERE cert_id=?',(new_id,r['id']))
            c.execute('UPDATE effects SET cert_id=? WHERE cert_id=?',(new_id,r['id']))
        else:raise ValueError(case)
        c.commit();d.commit()
    finally:c.close();d.close()

def run(work,code,parent):
    cases=['PARENT_EVENT','E1_LABEL','DIAGNOSTIC_WRONG','DIAGNOSTIC_ERASE','PAID_REHASH','H_REHASH',
           'H_OLD_NOT_EMPTY','EPOCH_REV','REOPEN_FENCE','CERT_REOPEN','CERT_SCOPE_REHASH',
           'ISSUE_COHERENT_LABEL','ISSUE_COORD','POST_NOT_MATCH','POST_WRONG_LABEL',
           'RECEIPT_PAYLOAD_REHASH','CERT_POLICY_SOURCE']
    with tempfile.TemporaryDirectory(prefix='P1_C5Y_NEGATIVES_') as temp:
        t=Path(temp);out=[]
        for i,case in enumerate(cases):
            target=t/str(i);shutil.copytree(work,target)
            before=hashlib.sha256((target/'LIVE.sqlite').read_bytes()+(target/'DIAGNOSTIC_RECEIVER.sqlite').read_bytes()).hexdigest()
            mutate(case,target)
            after=hashlib.sha256((target/'LIVE.sqlite').read_bytes()+(target/'DIAGNOSTIC_RECEIVER.sqlite').read_bytes()).hexdigest()
            ck(before!=after,'MUTATION_NO_EFFECT_'+case)
            p=subprocess.run([sys.executable,'-I','-B','-S',str(Path(code)/'AUDIT_C5Y.py'),
              '--work',str(target),'--code',str(code),'--parent',str(parent)],capture_output=True,text=True,timeout=45)
            ck(p.returncode!=0,'MUTATION_NOT_REJECTED_'+case)
            out.append({'case':case,'rejected':True,'reason':(p.stderr or p.stdout)[-350:].splitlines()[-1],
                        'rehash':case in ('PAID_REHASH','H_REHASH','CERT_SCOPE_REHASH','ISSUE_COHERENT_LABEL',
                                          'RECEIPT_PAYLOAD_REHASH','CERT_POLICY_SOURCE')})
        result={'status':'PASS_C5Y_SEMANTIC_MUTATIONS','count':len(out),'cases':out,
                'fully_rehashed_cases':sum(x['rehash'] for x in out)}
        print(js(result))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('work','code','parent'):p.add_argument('--'+k,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent)
