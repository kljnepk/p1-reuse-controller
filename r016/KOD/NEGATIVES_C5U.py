"""Mutate isolated copies only. Scope of resealing is explicit per test."""
from pathlib import Path
import hashlib,hmac,json,shutil,sqlite3,tempfile

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sql(w,s,args=()):
    c=sqlite3.connect(w/'LIVE.sqlite');c.execute(s,args);c.commit();c.close()
def query(w,s,args=()):
    c=sqlite3.connect(w/'LIVE.sqlite');c.row_factory=sqlite3.Row;r=[dict(x) for x in c.execute(s,args)];c.close();return r

def proposal(w,edit):
    p=json.loads((w/'PROPOSAL.json').read_text());edit(p)
    (w/'PROPOSAL.json').write_text(js(p)+'\n')
    sql(w,'update recovery_proposals set proposal_json=?,proposal_sha=?',(js(p),dg(p)))
    sql(w,"update events set detail=? where op='U_PLAN_FROZEN'",(js(p),))
def graph(w,edit):
    r=query(w,"select g.* from graph_proofs g join certificates c on c.id=g.cert_id where c.revision=8 and c.label='ALLOW'")[0]
    p=json.loads(r['proof_json']);edit(p)
    sql(w,'update graph_proofs set proof_json=?,proof_sha=? where cert_id=?',(js(p),dg(p),r['cert_id']))
def event_swap(w,op1,rid1,op2,rid2):
    a=query(w,'select * from events where op=? and rid=?',(op1,rid1))[0]
    b=query(w,'select * from events where op=? and rid=?',(op2,rid2))[0]
    sql(w,'update events set op=?,rid=?,detail=? where seq=?',(b['op'],b['rid'],b['detail'],a['seq']))
    sql(w,'update events set op=?,rid=?,detail=? where seq=?',(a['op'],a['rid'],a['detail'],b['seq']))
def signed_bad_label(w):
    p=w/'SESSION_RECOVERY/API.jsonl';api=[json.loads(l) for l in p.read_text().splitlines()]
    key=bytes.fromhex(json.loads((p.parent/'EXPIRED_KEY.json').read_text())['key_hex'])
    for item in api:
        if item['request']['request_id']=='U:VALIDATE_ALLOW':
            r=item['response'];r['label']='DENY'
            r['mac']=hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
            sql(w,"update paid set label='DENY',receipt=? where id='U:VALIDATE_ALLOW'",(js({'request':item['request'],'response':r}),))
    p.write_text(''.join(js(x)+'\n' for x in api))
def child_or(w):
    r=query(w,"select * from children where revision=8 and label='ALLOW'")[0];p=json.loads(r['condition']);p['op']='OR'
    obj={k:(p if k=='condition' else r[k]) for k in ('family_id','epoch','revision','label','condition','source_id','source_sha')}
    new=dg(obj)
    sql(w,'update children set id=?,condition=? where id=?',(new,js(p),r['id']))
    sql(w,'update child_certificates set child_id=? where child_id=?',(new,r['id']))
    sql(w,'update effect_kinds set evidence_id=? where evidence_id=?',(new,r['id']))
def effect_reseal(w):
    rid='U:REUSE_ALLOW';sql(w,"update effects set label='DENY' where id=?",(rid,));sql(w,"update receiver set label='DENY' where id=?",(rid,))
    e=query(w,'select * from effects where id=?',(rid,))[0]
    payload={k:json.loads(e[k]) if k=='coord' else e[k] for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
    sql(w,'update delivery_receipts set payload=?,sha256=? where id=?',(js(payload),dg(payload),rid))
def remove_evidence(w):
    r=query(w,'select * from family_versions where revision=8')[0];ev=json.loads(r['evidence']);ev.remove('EMPTY_PAID')
    sql(w,'update family_versions set evidence=? where id=?',(js(ev),r['id']))
def reject_hash(w):
    r=query(w,"select * from events where op='U_RECOVERY_REJECTED' and rid='STALE_EVIDENCE'")[0];d=json.loads(r['detail']);d['state_sha256']='0'*64
    sql(w,'update events set detail=? where seq=?',(js(d),r['seq']))
def duplicate_effect(w):
    c=sqlite3.connect(w/'LIVE.sqlite');r=list(c.execute("select * from effects where id='U:REUSE_ALLOW'").fetchone());r[0]='U:DUPLICATE'
    c.execute('insert into effects values(?,?,?,?,?,?,?,?,?,?)',r);c.commit();c.close()

def run_negatives(work,code,parent,parent_s,parent_h,parent_o,check):
    specs=[
      ('REMOVE_ORIGINAL_EMPTY_COUNTEREXAMPLE',lambda w:sql(w,"delete from paid where id='EMPTY_PAID'"),'SQL alteration'),
      ('CHANGE_ORIGINAL_PREFIX',lambda w:sql(w,"update events set detail='{}' where seq=1"),'SQL alteration'),
      ('REFINEMENT_ORACLE_INJECTION',lambda w:proposal(w,lambda p:p['grammar'].update(combined_thresholds=[61])),'proposal hash, file and event recomputed'),
      ('OMIT_COUNTEREXAMPLE_IN_PROPOSAL',lambda w:proposal(w,lambda p:p['evidence'].remove('EMPTY_PAID')),'proposal hash, file and event recomputed'),
      ('RESTORE_COARSE_H',lambda w:proposal(w,lambda p:p.update(models=[{'id':'R_65_60','kind':'REL','b':65,'t':60}])),'proposal hash, file and event recomputed'),
      ('MOVE_PROSPECTIVE_VALIDATION',lambda w:proposal(w,lambda p:p['validation_points']['ALLOW'].update(credit=28)),'proposal hash, file and event recomputed'),
      ('SIGNED_VALIDATION_LABEL',signed_bad_label,'expired HMAC and paid receipt recomputed; raw origin retained'),
      ('PAID_VALIDATION_LABEL',lambda w:sql(w,"update paid set label='DENY' where id='U:VALIDATE_ALLOW'"),'SQL alteration'),
      ('VALIDATION_BINDING_HASH',lambda w:sql(w,"update recovery_bindings set validation_sha=?",('0'*64,)),'SQL alteration'),
      ('MISSING_RECOVERY_BINDING',lambda w:sql(w,'delete from recovery_bindings'),'SQL alteration'),
      ('MISSING_FAMILY_EVIDENCE',remove_evidence,'family evidence alteration'),
      ('WRONG_EMPTY_PARENT',lambda w:sql(w,"update family_versions set parent_id='NOT_THE_EMPTY_PARENT' where revision=8"),'SQL alteration'),
      ('RANGE_WIDEN_REHASH',lambda w:graph(w,lambda p:p['box']['balance'].__setitem__(1,71)),'proof hash recomputed, not all certificate links'),
      ('FLOW_REHASH',lambda w:graph(w,lambda p:p['edge_flows'][0].__setitem__(2,p['edge_flows'][0][2]+1)),'proof hash recomputed, not all certificate links'),
      ('CHILD_OR_REHASH',child_or,'child hash and direct child links recomputed'),
      ('OLD_CERTIFICATE_EPOCH',lambda w:sql(w,"update certificates set epoch='OLD' where revision=8"),'SQL alteration'),
      ('ACTIVE_CERT_AFTER_SHUTDOWN',lambda w:sql(w,"update certificates set status='ACTIVE' where revision=8"),'SQL alteration'),
      ('EARLY_PUBLICATION',lambda w:event_swap(w,'S_FAMILY_PUBLISHED',query(w,'select id from family_versions where revision=8')[0]['id'],'S_ISSUE_DENIED','U:AFTER_VALIDATION_NO_CERT'),'event order swapped, contiguous sequence retained'),
      ('WRONG_EFFECT_RESEALED_RECEIVER',effect_reseal,'effect, receiver payload and receipt hash coherently changed'),
      ('OLD_EFFECT_EPOCH',lambda w:sql(w,"update effects set epoch='OLD' where id='U:REUSE_ALLOW'"),'SQL alteration'),
      ('POST_CHECK_BEFORE_ISSUE',lambda w:event_swap(w,'S_ISSUE_ISSUED','U:REUSE_ALLOW','PAID_ORIGIN','U:POST_ALLOW'),'event order swapped, contiguous sequence retained'),
      ('RECEIVER_RECEIPT_SHA',lambda w:sql(w,"update delivery_receipts set sha256=? where id='U:REUSE_ALLOW'",('0'*64,)),'SQL alteration'),
      ('FORGED_ROLLBACK_STATE',reject_hash,'well-formed state digest replaced'),
      ('FINAL_AUTHORITY_ACTIVE',lambda w:sql(w,"update fences set status='ACTIVE' where tenant='MESH_2'"),'SQL alteration'),
      ('OTHER_TENANT_CHANGED',lambda w:sql(w,"update fences set revision=revision+1 where tenant='MESH_1'"),'SQL alteration'),
      ('EXTRA_EFFECT',duplicate_effect,'additional SQL effect with unique request id'),
    ]
    results=[]
    with tempfile.TemporaryDirectory(prefix='P1_C5U_NEGATIVE_') as td:
        target=Path(td)/'WORK'
        for name,change,scope in specs:
            if target.exists():shutil.rmtree(target)
            shutil.copytree(work,target);change(target)
            try:check(target,code,parent,parent_s,parent_h,parent_o,deep=False)
            except (AssertionError,ValueError) as e:results.append({'mutation':name,'rejected':True,'reason':str(e),'reseal_scope':scope})
            else:raise AssertionError('C5U_MUTATION_NOT_REJECTED_'+name)
    return results
