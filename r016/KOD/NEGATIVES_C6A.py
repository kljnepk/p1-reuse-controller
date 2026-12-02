"""Actual semantic-falsification suite against copies of the native C6A evidence.
No test alters parent or canonical result. Every mutation must touch real data,
then the independent audit must reject it (including selected coherent rehashes).
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,tempfile,shutil,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6A import audit,js,dg,ck

def replace_field(c,table,col,new,where):
    v=c.execute(f'SELECT {col} FROM {table} WHERE {where}').fetchone()
    ck(v is not None,'NEGATIVE_TARGET_EXISTS_'+table)
    ck(v[0]!=new,'NEGATIVE_ACTUAL_CHANGE_'+table)
    c.execute(f'UPDATE {table} SET {col}=? WHERE {where}',(new,))
    ck(c.execute('SELECT changes()').fetchone()[0]==1,'NEGATIVE_CHANGED_ONE_'+table)

def act(c,name):
    old='A:REV20:ALLOW';fam20="revision=20";paid="id='A:CP2:DISCRIMINATE'"
    if name=='PARENT_EVENT':
        replace_field(c,'events','op','FALSIFIED_PREFIX','seq=1')
    elif name=='CONTROL_TENANT':
        replace_field(c,'fences','status','OFF',"tenant='MESH_1'")
    elif name=='PAID_LABEL':
        replace_field(c,'a_paid','label','ALLOW' if c.execute('SELECT label FROM a_paid WHERE '+paid).fetchone()[0]=='DENY' else 'DENY',paid)
    elif name=='PAID_COHERENT_REHASH':
        r=c.execute('SELECT payload FROM a_paid WHERE '+paid).fetchone();d=json.loads(r[0]);
        d['response']['result']='ALLOW' if d['response']['result']=='DENY' else 'DENY'
        replace_field(c,'a_paid','payload',js(d),paid)
        replace_field(c,'a_paid','receipt_sha',dg(d),paid)
    elif name=='CP_STAGE':replace_field(c,'a_cp','stage',3,"stage=2")
    elif name=='CP_STATE_REHASH':
        r=c.execute('SELECT state FROM a_cp WHERE stage=2').fetchone();v=json.loads(r[0]);v['request']['amount']+=1
        replace_field(c,'a_cp','state',js(v),'stage=2')
        replace_field(c,'a_cp','state_sha',dg(v),'stage=2')
    elif name=='FAMILY_H_REHASH':
        r=c.execute('SELECT models FROM a_family WHERE '+fam20).fetchone();v=json.loads(r[0]);v[0]['t']+=1
        replace_field(c,'a_family','models',js(v),fam20)
        replace_field(c,'a_family','h_sha',dg(v),fam20)
    elif name=='FAMILY_PARENT':replace_field(c,'a_family','parent_id','NO_PARENT',fam20)
    elif name=='FAMILY_EVIDENCE':
        r=c.execute('SELECT observations FROM a_family WHERE '+fam20).fetchone();v=json.loads(r[0]);v.pop()
        replace_field(c,'a_family','observations',js(v),fam20)
    elif name=='REV19_RESURRECT':replace_field(c,'a_family','status','ACTIVE','revision=19')
    elif name=='CHILD_REOPEN':replace_field(c,'a_child','status','ACTIVE',"id=(SELECT id FROM a_child WHERE revision=19 ORDER BY id LIMIT 1)")
    elif name=='CERT_REOPEN':replace_field(c,'a_cert','status','ACTIVE',"id=(SELECT id FROM a_cert WHERE revision=19 ORDER BY id LIMIT 1)")
    elif name=='CERT_SCOPE_REHASH':
        rid=c.execute('SELECT id FROM a_cert WHERE revision=20 LIMIT 1').fetchone()[0]
        r=c.execute('SELECT proof FROM a_cert WHERE id=?',(rid,)).fetchone();v=json.loads(r[0]);v['revision']=999
        replace_field(c,'a_cert','proof',js(v),'id='+"'"+rid+"'")
    elif name=='ISSUE_COORD':
        p=json.loads(c.execute('SELECT coord FROM a_issue WHERE id=?',(old,)).fetchone()[0]);p['amount']+=1
        replace_field(c,'a_issue','coord',js(p),"id='"+old+"'")
    elif name=='EFFECT_LABEL':replace_field(c,'effects','label','DENY',"id='A:REV20:ALLOW'")
    elif name=='EFFECT_REHASH_RECEIPT':
        p=json.loads(c.execute("SELECT payload FROM delivery_receipts WHERE id='A:REV20:ALLOW'").fetchone()[0]);p['label']='DENY'
        replace_field(c,'delivery_receipts','payload',js(p),"id='A:REV20:ALLOW'")
        replace_field(c,'delivery_receipts','sha256',dg(p),"id='A:REV20:ALLOW'")
    elif name=='CANCELLED_BECOMES_ACK':replace_field(c,'effects','status','ACKED',"id='A:REV19:PENDING'")
    elif name=='POST_LABEL':replace_field(c,'a_post','label','DENY',"issue_id='A:REV20:ALLOW'")
    elif name=='SIGKILL_RETURN':replace_field(c,'a_crash','returncode',0,"id='A:REV20:ALLOW'")
    elif name=='DENIAL_REASON':replace_field(c,'a_denial','reason','AUTHORIZED','id=\'A:STALE_19\'')
    elif name=='FENCE_REOPEN':replace_field(c,'fences','status','ACTIVE',"tenant='MESH_2'")
    elif name in ('POST_BEFORE_ISSUE','ACK_BEFORE_RECEIVER','CANCEL_BEFORE_ISSUE'):
        a,b={
          'POST_BEFORE_ISSUE':(450,458),
          'ACK_BEFORE_RECEIVER':(452,454),
          'CANCEL_BEFORE_ISSUE':(441,443)
        }[name]
        va=c.execute('SELECT op,rid FROM events WHERE seq=?',(a,)).fetchone()
        vb=c.execute('SELECT op,rid FROM events WHERE seq=?',(b,)).fetchone()
        ck(va is not None and vb is not None and va!=vb,'CHRONOLOGY_TARGET')
        c.execute('UPDATE events SET seq=? WHERE seq=?',(-a,a))
        c.execute('UPDATE events SET seq=? WHERE seq=?',(a,b))
        c.execute('UPDATE events SET seq=? WHERE seq=?',(b,-a))
        ck(c.execute('SELECT op,rid FROM events WHERE seq=?',(a,)).fetchone()==vb,
           'CHRONOLOGY_MUTATED')
    else:raise AssertionError('UNKNOWN_NEGATIVE_'+name)

def run(work,code,parent):
    work=Path(work);code=Path(code);parent=Path(parent)
    audit(work,code,parent)
    cases=['PARENT_EVENT','CONTROL_TENANT','PAID_LABEL','PAID_COHERENT_REHASH',
           'CP_STAGE','CP_STATE_REHASH','FAMILY_H_REHASH','FAMILY_PARENT',
           'FAMILY_EVIDENCE','REV19_RESURRECT','CHILD_REOPEN','CERT_REOPEN',
           'CERT_SCOPE_REHASH','ISSUE_COORD','EFFECT_LABEL','EFFECT_REHASH_RECEIPT',
           'CANCELLED_BECOMES_ACK','POST_LABEL','SIGKILL_RETURN','DENIAL_REASON','FENCE_REOPEN',
           'POST_BEFORE_ISSUE','ACK_BEFORE_RECEIVER','CANCEL_BEFORE_ISSUE']
    result=[]
    with tempfile.TemporaryDirectory(prefix='P1_C6A_NEGATIVES_') as td:
        root=Path(td)
        for n,case in enumerate(cases):
            d=root/f'M{n:02d}';shutil.copytree(work,d)
            con=sqlite3.connect(d/'LIVE.sqlite')
            try:
                act(con,case);con.commit()
            finally:con.close()
            try:
                audit(d,code,parent)
            except (AssertionError,KeyError,TypeError,ValueError,sqlite3.DatabaseError,IndexError) as err:
                reason=str(err);ck(reason.startswith(('AUDIT_C6A_','AUDIT_C5X_')),'NEGATIVE_WRONG_FAILURE_'+case)
                result.append({'case':case,'rejected':True,'reason':reason,'rehash':case in
                  ('PAID_COHERENT_REHASH','CP_STATE_REHASH','FAMILY_H_REHASH','CERT_SCOPE_REHASH','EFFECT_REHASH_RECEIPT')})
            else:raise AssertionError('C6A_MUTATION_NOT_REJECTED_'+case)
    ck(len(result)==len(cases) and all(x['rejected'] for x in result),'NEGATIVE_SUITE')
    out={'status':'PASS_C6A_SEMANTIC_FALSIFICATIONS','count':len(cases),'cases':result}
    (work/'NEGATIVE_RESULT_C6A.json').write_text(js(out)+'\n')
    print(js({'status':out['status'],'count':len(cases),'rehashed':sum(x['rehash'] for x in result)}),flush=True)
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
    p.add_argument('--parent',required=True);x=p.parse_args();run(x.work,x.code,x.parent)
