"""Semantic falsifications against C5Z audit. Changed bytes are mandatory.
Several tests recalculate internal digests to avoid CRC-only acceptance.
All mutations affect isolated temporary copies, never the native or parent results.
"""
import argparse,contextlib,io,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5Z import audit,dg,js

def edit_db(work,func,other='LIVE.sqlite'):
    c=sqlite3.connect(work/other)
    try:
        before=c.total_changes
        func(c)
        assert c.total_changes>before,'MUTATION_NO_CHANGE'
        c.commit()
    finally:c.close()

def sql(statement,params=()):
    return lambda w:edit_db(w,lambda c:c.execute(statement,params))

def update_json(w,table,keycol,key,field,mutator,wherecol='id'):
    def mut(c):
        row=c.execute(f'SELECT {field} FROM {table} WHERE {wherecol}=?',(key,)).fetchone()
        assert row is not None
        obj=json.loads(row[0]);mutator(obj)
        c.execute(f'UPDATE {table} SET {field}=? WHERE {wherecol}=?',(js(obj),key))
    edit_db(w,mut)

def z_paid_label_resealed(w):
    def mutate(c):
        rid='Z:PROBE:0'
        row=c.execute('SELECT receipt_json,label FROM z_paid WHERE id=?',(rid,)).fetchone()
        pf=json.loads(row[0]);new='DENY' if row[1]=='ALLOW' else 'ALLOW'
        pf['response']['result']=new
        newsha=dg(pf)
        c.execute('UPDATE z_paid SET label=?,receipt_json=?,receipt_sha=? WHERE id=?',(new,js(pf),newsha,rid))
        ev=c.execute("SELECT seq,detail FROM events WHERE op='Z_PHYSICAL_ORIGIN' AND rid=?",(rid,)).fetchone()
        e=json.loads(ev[1]);e['label']=new;e['receipt_sha']=newsha
        c.execute('UPDATE events SET detail=? WHERE seq=?',(js(e),ev[0]))
    edit_db(w,mutate)

def forged_cert(w):
    def mutate(c):
        cid,pjson=c.execute("SELECT id,proof_json FROM z_cert WHERE kind='ALLOW'").fetchone()
        obj=json.loads(pjson);obj['trusted_policy']['credit_floor']=25
        newid=dg(obj)
        c.execute('UPDATE z_cert SET id=?,proof_json=? WHERE id=?',(newid,js(obj),cid))
        c.execute('UPDATE z_issue SET cert_id=? WHERE cert_id=?',(newid,cid))
        c.execute('UPDATE effects SET cert_id=? WHERE cert_id=?',(newid,cid))
        c.execute('UPDATE effect_kinds SET evidence_id=? WHERE evidence_id=?',(newid,cid))
    edit_db(w,mutate)

def family_rehash(w):
    def mutate(c):
        epoch,models=c.execute('SELECT epoch,surviving_models FROM z_family').fetchone()
        hs=json.loads(models);hs[0]['t']=66
        c.execute('UPDATE z_family SET surviving_models=?,sha=? WHERE epoch=?',(js(hs),dg(hs),epoch))
    edit_db(w,mutate)

def alter_wire(w):
    p=w/'SYNTH_SESSION'/'HTTP.jsonl'
    ss=p.read_text().splitlines();idx=next(i for i,line in enumerate(ss) if 'opaque_origin' in line)
    obj=json.loads(ss[idx]);obj['response']['result']='DENY' if obj['response']['result']=='ALLOW' else 'ALLOW'
    obj['response_sha']=dg(obj['response'])
    import base64
    obj['response_wire_b64']=base64.b64encode(js(obj['response']).encode()).decode()
    ss[idx]=js(obj);p.write_text('\n'.join(ss)+'\n')

def update_wrong(w):
    edit_db(w,lambda c:c.execute("UPDATE wrong SET reference='ALLOW' WHERE id='Z:E2_WRONG'"),'SYNTH_WRONG_RECEIVER.sqlite')

def modify_json_file(path,fn):
    p=Path(path);j=json.loads(p.read_text());fn(j);p.write_text(json.dumps(j,sort_keys=True))

CASES=[
 ('PARENT_EVENT_EDIT',sql("UPDATE events SET detail='{}' WHERE seq=1")),
 ('PARENT_Y_EVENT_EDIT',sql("UPDATE y_paid SET label='BOGUS' WHERE id='Y:E1'")),
 ('SECOND_TENANT_FENCE',sql("UPDATE fences SET status='OFF' WHERE tenant='MESH_1'")),
 ('DIAGNOSTIC_WRONG_RECEIVER',update_wrong),
 ('PAID_RESPONSE_RESEALED',z_paid_label_resealed),
 ('GENERATED_MODEL_DROPPED',lambda w:update_json(w,'z_family','epoch',sqlite3.connect(w/'LIVE.sqlite').execute('select epoch from z_family').fetchone()[0],'created_models',lambda a:a.pop(),wherecol='epoch')),
 ('MODEL_REHASHED',family_rehash),
 ('BAD_DERIVATION',lambda w:update_json(w,'z_family','epoch',sqlite3.connect(w/'LIVE.sqlite').execute('select epoch from z_family').fetchone()[0],'derivation',lambda a:a.update(source='PRIVATE_POLICY'),wherecol='epoch')),
 ('MISSING_OBSERVATION',lambda w:update_json(w,'z_family','epoch',sqlite3.connect(w/'LIVE.sqlite').execute('select epoch from z_family').fetchone()[0],'observations',lambda a:a.pop(),wherecol='epoch')),
 ('EPOCH_REHASH',sql('UPDATE z_epoch SET revision=19')),
 ('PHYSICAL_REQUEST_COORD',sql("UPDATE z_paid SET coord='{}' WHERE id='Z:E2'")),
 ('CERTIFICATE_POLICY_RESEALED',forged_cert),
 ('CERTIFICATE_RESURRECTED',sql("UPDATE z_cert SET status='ACTIVE' WHERE kind='ALLOW'")),
 ('ISSUE_LABEL_TAMPER',sql("UPDATE z_issue SET label='DENY' WHERE id='Z:ISSUE:ALLOW'")),
 ('RECEIVER_LABEL',sql("UPDATE receiver SET label='DENY' WHERE id='Z:ISSUE:ALLOW'")),
 ('ACK_ERASED',sql("UPDATE effects SET ack=0 WHERE id='Z:ISSUE:ALLOW'")),
 ('POST_RESULT_TAMPER',sql("UPDATE z_post SET label='DENY' WHERE issue_id='Z:ISSUE:ALLOW'")),
 ('REVISION_STALE',sql("UPDATE z_issue SET revision=17 WHERE id='Z:ISSUE:ALLOW'")),
 ('ORPHAN_DELIVERY',sql("INSERT INTO receiver VALUES('Z:BOGUS','fake_epoch','ALLOW')")),
 ('FINAL_FENCE_REOPENED',sql("UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")),
 ('WIRE_RESIGNED',alter_wire),
 ('READY_SHA',lambda w:modify_json_file(w/'SYNTH_SESSION'/'READY.json',lambda a:a.update(service_sha256='0'*64))),
 ('RUN_REPORT_FALSE',lambda w:modify_json_file(w/'REPORT_C5Z.json',lambda a:a.update(generated_models=251)))
]

def run(work,code,parent):
    with contextlib.redirect_stdout(io.StringIO()):baseline=audit(work,code,parent)
    results=[]
    for name,fn in CASES:
        with tempfile.TemporaryDirectory(prefix='P1_C5Z_MUT_') as tmp:
            w=Path(tmp)/'work'
            # Parent is always read-only; copied work can be mutated freely.
            shutil.copytree(work,w)
            fn(w)
            try:
                with contextlib.redirect_stdout(io.StringIO()):audit(w,code,parent)
                raise AssertionError('STOP_C5Z_NEGATIVE_ACCEPTED_'+name)
            except AssertionError as exc:
                if str(exc).startswith('STOP_C5Z_NEGATIVE_ACCEPTED_'):raise
                reason=str(exc)
                if not reason.startswith('AUDIT_C5Z_'):raise
                results.append({'case':name,'rejected':True,'reason':reason})
    output={'status':'PASS_C5Z_SEMANTIC_MUTATIONS_REJECTED','count':len(results),
        'baseline':baseline['status'],'cases':results,
        'rehashed_semantic_cases':['PAID_RESPONSE_RESEALED','MODEL_REHASHED',
             'CERTIFICATE_POLICY_RESEALED','WIRE_RESIGNED']}
    print(json.dumps(output,sort_keys=True))
    return output

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    for f in ('work','code','parent'):ap.add_argument('--'+f,required=True)
    x=ap.parse_args();run(Path(x.work),Path(x.code),Path(x.parent))
