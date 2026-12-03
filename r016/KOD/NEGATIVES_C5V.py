"""Adversarial mutations on throwaway copies; original evidence is never changed."""
from __future__ import annotations
import argparse,copy,hashlib,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5V import audit,js,dg

def require_change(c,sql,params=()):
    before=c.total_changes;c.execute(sql,params)
    if c.total_changes==before:raise RuntimeError('NEGATIVE_NO_ACTUAL_MUTATION: '+sql)

def mutate(c,name,key):
    if name=='HISTORY_EVENT':require_change(c,"UPDATE events SET detail='{}' WHERE seq=1")
    elif name=='PAID_SEED':require_change(c,"UPDATE paid SET label='ALLOW' WHERE id='E2_REFERENCE'")
    elif name=='H_FAMILY':require_change(c,"UPDATE family_versions SET models='[]' WHERE revision=8")
    elif name=='EMPTY_REACTIVATED':require_change(c,"UPDATE family_versions SET status='ACTIVE' WHERE revision=6")
    elif name=='FENCE_OPEN':require_change(c,"UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")
    elif name=='OTHER_TENANT_CHANGED':require_change(c,"UPDATE fences SET status='OFF' WHERE tenant='MESH_1'")
    elif name=='RECEIVER_LABEL':require_change(c,"UPDATE receiver SET label='DENY' WHERE id='U:REUSE_ALLOW'")
    elif name=='DELIVERED_LABEL':require_change(c,"UPDATE effects SET label='DENY' WHERE id='U:REUSE_ALLOW'")
    elif name=='EFFECT_COORD':require_change(c,"UPDATE effects SET coord=? WHERE id='U:REUSE_ALLOW'",(js({'balance':66,'credit':27,'amount':29,'vip':True}),))
    elif name=='PAID_POST_LABEL':require_change(c,"UPDATE paid SET label='DENY' WHERE id='U:POST_ALLOW'")
    elif name=='CERT_BOX':require_change(c,"UPDATE certificates SET box=? WHERE revision=8 AND label='ALLOW'",(js({'balance':[63,65],'credit':[22,23],'amount':[29,30],'vip':True}),))
    elif name=='CERT_RESURRECTED':require_change(c,"UPDATE certificates SET status='ACTIVE' WHERE revision=8 AND label='ALLOW'")
    elif name=='CHILD_FAMILY':require_change(c,"UPDATE children SET family_id='FORGED' WHERE revision=8 AND label='ALLOW'")
    elif name=='MISSING_ORIGINAL_PARENT':require_change(c,"UPDATE family_versions SET parent_id='FORGED' WHERE revision=8")
    elif name=='POST_VALIDATION_KIND':require_change(c,"UPDATE paid SET kind='EVAL' WHERE id='U:VALIDATE_ALLOW'")
    elif name=='STALE_CERT_ENDPOINT':require_change(c,"UPDATE certificates SET lo='E1_SOURCE' WHERE revision=8 AND label='ALLOW'")
    elif name=='FORGED_ISSUE_ACK':require_change(c,"UPDATE events SET op='S_ISSUE_ISSUED' WHERE rid='U:AFTER_REVOKE' AND op='S_ISSUE_DENIED'")
    elif name=='PROPOSAL_REHASHED':
        row=c.execute("SELECT proposal_json FROM recovery_proposals WHERE id='U:PROPOSAL'").fetchone()
        obj=json.loads(row[0]);obj['models']=[]
        require_change(c,"UPDATE recovery_proposals SET proposal_json=?,proposal_sha=? WHERE id='U:PROPOSAL'",(js(obj),dg(obj)))
        require_change(c,"UPDATE recovery_bindings SET proposal_sha=?",(dg(obj),))
    elif name=='GRAPH_PROOF_REHASHED':
        row=c.execute("SELECT cert_id,proof_json FROM graph_proofs WHERE cert_id IN (SELECT id FROM certificates WHERE revision=8 AND label='ALLOW')").fetchone()
        obj=json.loads(row[1]);obj['box']['balance']=[64,70]
        require_change(c,"UPDATE graph_proofs SET proof_json=?,proof_sha=? WHERE cert_id=?",(js(obj),dg(obj),row[0]))
    elif name=='PREP_REHASHED':
        row=c.execute("SELECT response FROM preparations WHERE id='U:REUSE_ALLOW'").fetchone()
        obj=json.loads(row[0]);obj['coord']['amount']=31
        require_change(c,"UPDATE preparations SET response=?,response_sha=? WHERE id='U:REUSE_ALLOW'",(js(obj),dg(obj)))
    else:raise ValueError(name)

ATTACKS=('HISTORY_EVENT','PAID_SEED','H_FAMILY','EMPTY_REACTIVATED','FENCE_OPEN',
  'OTHER_TENANT_CHANGED','RECEIVER_LABEL','DELIVERED_LABEL','EFFECT_COORD',
  'PAID_POST_LABEL','CERT_BOX','CERT_RESURRECTED','CHILD_FAMILY','MISSING_ORIGINAL_PARENT',
  'POST_VALIDATION_KIND','STALE_CERT_ENDPOINT','FORGED_ISSUE_ACK','PROPOSAL_REHASHED',
  'GRAPH_PROOF_REHASHED','PREP_REHASHED')

def run(work,code):
    work=Path(work);code=Path(code)
    baseline=audit(work,code)
    outputs=[]
    with tempfile.TemporaryDirectory(prefix='p1_c5v_negative_') as d:
        root=Path(d)
        for name in ATTACKS:
            t=root/name;t.mkdir()
            for fname in ('REPORT_C5V.json','PRE_RECOVERY_PREFIX.json','PRIOR_SEMANTIC_STATES.json'):
                shutil.copy2(work/fname,t/fname)
            shutil.copytree(work/'SESSIONS/RECOVERY',t/'SESSIONS/RECOVERY')
            shutil.copy2(work/'LIVE.sqlite',t/'LIVE.sqlite')
            con=sqlite3.connect(t/'LIVE.sqlite')
            mutate(con,name,None);con.commit();con.close()
            try:audit(t,code)
            except (ValueError,KeyError,AssertionError,TypeError,IndexError) as e:
                msg=str(e)
                if 'AUDIT_C5V_' not in msg:raise RuntimeError('NEGATIVE_OTHER_ERROR_'+name+':'+msg)
                outputs.append({'mutation':name,'rejected':True,'reason':msg})
            else:raise RuntimeError('STOP_C5V_MUTATION_ACCEPTED_'+name)
    return {'status':'PASS_C5V_MUTATIONS_REJECTED','count':len(outputs),'cases':outputs,'baseline':baseline['status']}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
    a=p.parse_args();print(js(run(a.work,a.code)))
