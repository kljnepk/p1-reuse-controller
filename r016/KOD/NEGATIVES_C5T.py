"""Forensic semantic mutations on disposable copies, never on original results.
Resealed variants regenerate affected family/child/certificate/receiver digests.
HMAC variants use EXPIRED keys disclosed after the workers terminated.
"""
from __future__ import annotations
import copy,hashlib,hmac,json,shutil,sqlite3,tempfile
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def load(p):return json.loads(Path(p).read_text())

def all_rows(c,table):return [dict(x) for x in c.execute('SELECT * FROM '+table)]
def maprefs(value,mapping):
    if isinstance(value,str):return mapping.get(value,value)
    if isinstance(value,list):return [maprefs(x,mapping) for x in value]
    if isinstance(value,dict):return {k:maprefs(v,mapping) for k,v in value.items()}
    return value

def reseal(c):
    families=all_rows(c,'family_versions');fm={}
    for v in families:
        o={k:json.loads(v[k]) if k in ('models','g1','sources','evidence') else v[k] for k in ('epoch','revision','h_sha','models','g1','sources','evidence','parent_id')}
        o['h_sha']=dg(o['models']);o['parent_id']=fm.get(o['parent_id'],o['parent_id']);new=dg(o);fm[v['id']]=new
        c.execute('UPDATE family_versions SET id=?,parent_id=?,h_sha=? WHERE id=?',(new,o['parent_id'],o['h_sha'],v['id']))
    for old,new in fm.items():
        c.execute('UPDATE children SET family_id=? WHERE family_id=?',(new,old));c.execute('UPDATE certificates SET repair_sha=? WHERE repair_sha=?',(new,old))
        c.execute('UPDATE fences SET repair_sha=? WHERE repair_sha=?',(new,old))
    cm={}
    for ch in all_rows(c,'children'):
        co={k:json.loads(ch[k]) if k=='condition' else ch[k] for k in ('family_id','epoch','revision','label','condition','source_id','source_sha')}
        new=dg(co);cm[ch['id']]=new;c.execute('UPDATE children SET id=? WHERE id=?',(new,ch['id']))
    for old,new in cm.items():
        c.execute('UPDATE child_certificates SET child_id=? WHERE child_id=?',(new,old));c.execute('UPDATE effect_kinds SET evidence_id=? WHERE evidence_id=?',(new,old))
    certmap={}
    for cert in all_rows(c,'certificates'):
        ch=c.execute('SELECT c.* FROM children c JOIN child_certificates l ON c.id=l.child_id WHERE l.cert_id=?',(cert['id'],)).fetchone()
        v=c.execute('SELECT * FROM family_versions WHERE id=?',(ch['family_id'],)).fetchone()
        gr=c.execute('SELECT * FROM graph_proofs WHERE cert_id=?',(cert['id'],)).fetchone();m=json.loads(gr['proof_json']);mh=dg(m)
        claim={'child_id':ch['id'],'family_id':v['id'],'tenant':'MESH_2','epoch':cert['epoch'],'revision':cert['revision'],
          'label':cert['label'],'box':json.loads(cert['box']),'lo':cert['lo'],'hi':cert['hi'],'h_sha':v['h_sha'],
          'worker_sha':cert['worker_sha'],'program_sha':cert['program_sha'],'graph_proof_sha':mh,
          'source_id':ch['source_id'],'source_receipt_sha':ch['source_sha'],'g1_sha':dg(json.loads(v['g1']))}
        new=dg(claim);old=cert['id'];certmap[old]=new
        c.execute('UPDATE certificates SET id=?,h_sha=? WHERE id=?',(new,v['h_sha'],old))
        c.execute('UPDATE graph_proofs SET cert_id=?,proof_sha=? WHERE cert_id=?',(new,mh,old))
        c.execute('UPDATE child_certificates SET cert_id=? WHERE cert_id=?',(new,old))
        c.execute('UPDATE effects SET cert_id=?,h_sha=? WHERE cert_id=?',(new,v['h_sha'],old))
    mapping={**fm,**cm,**certmap}
    for e in all_rows(c,'events'):
        d=maprefs(json.loads(e['detail']),mapping);rid=mapping.get(e['rid'],e['rid'])
        if e['op']=='S_FAMILY_PUBLISHED':
            v=c.execute('SELECT * FROM family_versions WHERE id=?',(rid,)).fetchone()
            d['object']={k:json.loads(v[k]) if k in ('models','g1','sources','evidence') else v[k] for k in ('epoch','revision','h_sha','models','g1','sources','evidence','parent_id')}
        if e['op']=='S_CHILD_ON':
            ch=c.execute('SELECT * FROM children WHERE id=?',(rid,)).fetchone();v=c.execute('SELECT * FROM family_versions WHERE id=?',(ch['family_id'],)).fetchone()
            cert=c.execute('SELECT * FROM certificates WHERE id=?',(d['certificate'],)).fetchone();gr=c.execute('SELECT * FROM graph_proofs WHERE cert_id=?',(cert['id'],)).fetchone()
            d['claim'].update(child_id=rid,family_id=v['id'],h_sha=v['h_sha'],source_id=ch['source_id'],source_receipt_sha=ch['source_sha'],graph_proof_sha=gr['proof_sha'],g1_sha=dg(json.loads(v['g1'])))
        if e['op'] in ('Q_RECEIVER_COMMITTED','Q_ACK_COMMITTED'):
            eff=c.execute('SELECT * FROM effects WHERE id=?',(rid,)).fetchone()
            p={k:json.loads(eff[k]) if k=='coord' else eff[k] for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')};d['payload_sha256']=dg(p)
        c.execute('UPDATE events SET rid=?,detail=? WHERE seq=?',(rid,js(d),e['seq']))
    for r in all_rows(c,'delivery_receipts'):
        eff=c.execute('SELECT * FROM effects WHERE id=?',(r['id'],)).fetchone()
        p={k:json.loads(eff[k]) if k=='coord' else eff[k] for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
        c.execute('UPDATE delivery_receipts SET payload=?,sha256=? WHERE id=?',(js(p),dg(p),r['id']))

def change_event(c,op,rid,fn):
    e=c.execute('SELECT seq,detail FROM events WHERE op=? AND rid=?',(op,rid)).fetchone();d=json.loads(e['detail']);fn(d)
    c.execute('UPDATE events SET detail=? WHERE seq=?',(js(d),e['seq']))

def run_negatives(work,code,parent,ph,po,checker):
    names=['PAID_LABEL','OBS_SURVIVORS','FAMILY_SINGLETON_RESEAL','FAMILY_REINTRODUCED_RESEAL','FAMILY_FUTURE_EVIDENCE_RESEAL',
      'FAMILY_G1_WIDEN_RESEAL','CHILD_ANY_H_RESEAL','CHILD_SOURCE_SWAP_RESEAL','CHILD_ACTIVE_AFTER_OFF','CERT_ACTIVE_AFTER_OFF',
      'DENY_UPPER_RESEAL','FLOW_RESEAL','EFFECT_LABEL_RESEAL','FALLBACK_DISGUISED_AS_REUSE','CANCELLED_AS_ACK','RECEIVER_LABEL',
      'PREPARATION_EPOCH','CONTROL_CLASS_CHANGED','FAULT_RETURN_RESEAL','FAULT_OBSERVATION_RESEAL','FAULT_PID_RESEAL',
      'DUPLICATE_PROCESS_PID','DIVERGENCE_WRONG_REASON','FINAL_AUTHORITY_ACTIVE','OLD_OFF_NEW_ON_REORDERED',
      'ACK_BEFORE_FAMILY_CHANGE','SELECT_EARLIER_HMAC','SELECT_ILLEGAL_LATE_HMAC','SELECT_STALE_EPOCH_HMAC',
      'MISSING_DELIVERY_RECEIPT','ORPHAN_RECEIVER','CERT_WRONG_EPOCH_RESEAL',
      'GRAMMAR_REINTRODUCE_TRUE_RESEAL','EMPTY_MODELS_RESEAL','EMPTY_EVIDENCE_OMITTED_RESEAL','EMPTY_STATE_ACTIVE',
      'EMPTY_NEW_CHILD_DECLARED','EMPTY_NO_CANCEL','EMPTY_BLOCKED_NEW_ISSUE','EMPTY_PAID_AS_CERTIFIED',
      'EMPTY_HMAC_LABEL','RESURRECTION_ERROR_ERASED']
    results=[]
    for name in names:
        with tempfile.TemporaryDirectory(prefix='P1_C5T_NEG_') as td:
            temp=Path(td)/'WORK';shutil.copytree(work,temp);c=sqlite3.connect(temp/'LIVE.sqlite');c.row_factory=sqlite3.Row
            resealed=False;hm=False
            if name=='PAID_LABEL':c.execute("UPDATE paid SET label='DENY' WHERE id='E1_SOURCE'")
            elif name=='OBS_SURVIVORS':c.execute("UPDATE observations SET after_h='[]' WHERE seq=0")
            elif name.startswith('FAMILY_'):
                v=c.execute('SELECT * FROM family_versions ORDER BY revision').fetchall()[1 if name=='FAMILY_REINTRODUCED_RESEAL' else 0]
                if name in ('FAMILY_SINGLETON_RESEAL','FAMILY_REINTRODUCED_RESEAL'):
                    hs=json.loads(v['models']);hs=hs[:1] if name=='FAMILY_SINGLETON_RESEAL' else sorted(hs+[{'id':'R_65_62','kind':'REL','b':65,'t':62}],key=lambda h:h['id'])
                    c.execute('UPDATE family_versions SET models=? WHERE id=?',(js(hs),v['id']))
                elif name=='FAMILY_FUTURE_EVIDENCE_RESEAL':c.execute('UPDATE family_versions SET evidence=? WHERE id=?',(js(json.loads(v['evidence'])+['POST:ROLLBACK']),v['id']))
                else:
                    g=json.loads(v['g1']);g['balance'][0]=62;c.execute('UPDATE family_versions SET g1=? WHERE id=?',(js(g),v['id']))
                resealed=True
            elif name in ('CHILD_ANY_H_RESEAL','CHILD_SOURCE_SWAP_RESEAL'):
                ch=c.execute("SELECT * FROM children WHERE label='ALLOW' ORDER BY revision").fetchone()
                if name=='CHILD_ANY_H_RESEAL':
                    obj=json.loads(ch['condition']);obj['op']='OR';c.execute('UPDATE children SET condition=? WHERE id=?',(js(obj),ch['id']))
                else:
                    src=c.execute("SELECT receipt FROM paid WHERE id='E2_REFERENCE'").fetchone()[0]
                    c.execute("UPDATE children SET source_id='E2_REFERENCE',source_sha=? WHERE id=?",(dg(json.loads(src)),ch['id']))
                resealed=True
            elif name=='CHILD_ACTIVE_AFTER_OFF':c.execute("UPDATE children SET status='ACTIVE' WHERE rowid=1")
            elif name=='CERT_ACTIVE_AFTER_OFF':c.execute("UPDATE certificates SET status='ACTIVE' WHERE rowid=1")
            elif name in ('DENY_UPPER_RESEAL','FLOW_RESEAL'):
                row=c.execute('SELECT g.* FROM graph_proofs g JOIN certificates c ON c.id=g.cert_id WHERE c.label=? ORDER BY c.revision',('DENY' if name.startswith('DENY') else 'ALLOW',)).fetchone();m=json.loads(row['proof_json'])
                if name.startswith('DENY'):m['upper']['balance']=64
                else:m['edge_flows'][0][2]+=1
                c.execute('UPDATE graph_proofs SET proof_json=? WHERE cert_id=?',(js(m),row['cert_id']));resealed=True
            elif name=='EFFECT_LABEL_RESEAL':c.execute("UPDATE effects SET label='DENY' WHERE id='RID:DEDUP'");resealed=True
            elif name=='FALLBACK_DISGUISED_AS_REUSE':c.execute("UPDATE effect_kinds SET kind='CERTIFIED_NONEXACT' WHERE id='RID:DIVERGENCE'")
            elif name=='CANCELLED_AS_ACK':c.execute("UPDATE effects SET status='ACKED',ack=1 WHERE id='RID:PENDING'")
            elif name=='RECEIVER_LABEL':c.execute("UPDATE receiver SET label='DENY' WHERE id='RID:DEDUP'")
            elif name=='PREPARATION_EPOCH':c.execute("UPDATE preparations SET epoch='forged' WHERE id='RID:NEW_FAMILY'")
            elif name=='CONTROL_CLASS_CHANGED':c.execute("UPDATE fences SET revision=3 WHERE tenant='MESH_1'")
            elif name in ('FAULT_RETURN_RESEAL','FAULT_OBSERVATION_RESEAL','FAULT_PID_RESEAL'):
                directory=temp/'FAULTS/AFTER_RECEIVER_COMMIT';p=directory/'KILL_RESULT.json';f=load(p)
                if name=='FAULT_RETURN_RESEAL':f['returncode']=0
                elif name=='FAULT_OBSERVATION_RESEAL':f['before']['receiver']=0
                else:
                    f['pid']+=1000000;f['marker']['pid']=f['pid'];(directory/'READY.json').write_text(js(f['marker'])+'\n')
                p.write_text(js(f)+'\n')
                change_event(c,'Q_PROCESS_SIGKILL','RID:DURABLE_KILL',lambda d:d.update(record_sha256=dg(f),pid=f['pid'],returncode=f['returncode']));resealed=True
            elif name=='DUPLICATE_PROCESS_PID':
                rows=[r for r in all_rows(c,'events') if r['op']=='S_ACTOR_FINISHED' and r['rid']=='RID:DEDUP' and json.loads(r['detail'])['role']=='issue'];d=json.loads(rows[1]['detail']);d['pid']=json.loads(rows[0]['detail'])['pid'];c.execute('UPDATE events SET detail=? WHERE seq=?',(js(d),rows[1]['seq']))
            elif name=='DIVERGENCE_WRONG_REASON':change_event(c,'S_ISSUE_DENIED','RID:DIVERGENCE',lambda d:d.update(reason='OUTSIDE_CERTIFIED_REGION'))
            elif name=='FINAL_AUTHORITY_ACTIVE':c.execute("UPDATE fences SET status='ACTIVE' WHERE tenant='MESH_2'")
            elif name in ('OLD_OFF_NEW_ON_REORDERED','ACK_BEFORE_FAMILY_CHANGE'):
                f=c.execute('SELECT id FROM family_versions WHERE revision=2').fetchone()[0]
                a=c.execute("SELECT seq FROM events WHERE op='S_OLD_CHILDREN_OFF' AND rid=?",(f,)).fetchone()[0]
                b=a+1 if name=='OLD_OFF_NEW_ON_REORDERED' else c.execute("SELECT seq FROM events WHERE op='Q_ACK_COMMITTED' AND rid='RID:DURABLE_KILL'").fetchone()[0]
                c.execute('UPDATE events SET seq=-1 WHERE seq=?',(a,));c.execute('UPDATE events SET seq=? WHERE seq=?',(a,b));c.execute('UPDATE events SET seq=? WHERE seq=-1',(b,))
            elif name.startswith('SELECT_'):
                folder='E2' if name=='SELECT_STALE_EPOCH_HMAC' else 'E1'
                rid={'SELECT_EARLIER_HMAC':'R_DEMAND_ONLY','SELECT_ILLEGAL_LATE_HMAC':'DELTA_BAL','SELECT_STALE_EPOCH_HMAC':'R_STALE_E1'}[name]
                p=temp/'SESSIONS'/folder/'API.jsonl';items=[json.loads(s) for s in p.read_text().splitlines()];item=next(v for v in items if v['request']['request_id']==rid);r=item['response']
                if name=='SELECT_STALE_EPOCH_HMAC':
                    old=[json.loads(s) for s in (temp/'SESSIONS/E1/API.jsonl').read_text().splitlines()];rr=next(v['response'] for v in old if v['request']['request_id']=='R_DEMAND_ONLY');r['selection']=rr['selection'];r.update(kind='ORIGIN',mode='CP3',checkpoint_id=rr['checkpoint_id'])
                else:
                    stage=2 if name=='SELECT_EARLIER_HMAC' else 3;cp=next(v for v in r['selection']['catalog'] if v['stage_index']==stage)
                    r['selection']['selected']=cp['checkpoint_id'];r.update(mode='CP'+str(stage),checkpoint_id=cp['checkpoint_id'])
                key=bytes.fromhex(load(temp/'SESSIONS'/folder/'EXPIRED_KEY.json')['key_hex']);r['mac']=hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
                p.write_text(''.join(js(v)+'\n' for v in items));c.execute('UPDATE selections SET response=?,response_sha=? WHERE id=?',(js(r),dg(r),rid))
                c.execute('UPDATE paid SET receipt=? WHERE id=?',(js({'request':item['request'],'response':r}),rid));hm=True
            elif name=='MISSING_DELIVERY_RECEIPT':c.execute("DELETE FROM delivery_receipts WHERE id='RID:DEDUP'")
            elif name=='ORPHAN_RECEIVER':c.execute("INSERT INTO receiver VALUES('INJECTED','bad','ALLOW')")
            elif name=='CERT_WRONG_EPOCH_RESEAL':c.execute("UPDATE certificates SET epoch='wrong' WHERE rowid=1");resealed=True
            elif name=='GRAMMAR_REINTRODUCE_TRUE_RESEAL':
                def alter(d):
                    d['spec']['combined_thresholds'].append(61);d['sha256']=dg(d['spec'])
                change_event(c,'T_GRAMMAR_FROZEN','COARSE_EVEN_T_V1',alter);resealed=True
            elif name in ('EMPTY_MODELS_RESEAL','EMPTY_EVIDENCE_OMITTED_RESEAL'):
                v=c.execute('SELECT * FROM family_versions WHERE revision=6').fetchone()
                if name=='EMPTY_MODELS_RESEAL':c.execute('UPDATE family_versions SET models=? WHERE id=?',(js([{'id':'R_65_60','kind':'REL','b':65,'t':60}]),v['id']))
                else:c.execute('UPDATE family_versions SET evidence=? WHERE id=?',(js([r for r in json.loads(v['evidence']) if r!='EMPTY_PAID']),v['id']))
                resealed=True
            elif name=='EMPTY_STATE_ACTIVE':
                c.execute("UPDATE family_versions SET status='ACTIVE' WHERE revision=6")
                v=c.execute('SELECT id FROM family_versions WHERE revision=6').fetchone()[0]
                change_event(c,'S_FAMILY_PUBLISHED',v,lambda d:d.update(state='ACTIVE'));resealed=True
            elif name=='EMPTY_NEW_CHILD_DECLARED':
                v=c.execute('SELECT id FROM family_versions WHERE revision=6').fetchone()[0]
                cert=c.execute("SELECT id FROM certificates WHERE revision=5 AND label='ALLOW'").fetchone()[0]
                change_event(c,'S_FAMILY_PUBLISHED',v,lambda d:d.update(children={'ALLOW':cert}));resealed=True
            elif name=='EMPTY_NO_CANCEL':c.execute("UPDATE effects SET status='PENDING' WHERE id='RID:EMPTY_PENDING'")
            elif name=='EMPTY_BLOCKED_NEW_ISSUE':
                c.execute("UPDATE events SET op='S_ISSUE_ISSUED' WHERE op='S_ISSUE_DENIED' AND rid='RID:EMPTY_BLOCKED'")
            elif name=='EMPTY_PAID_AS_CERTIFIED':c.execute("UPDATE effect_kinds SET kind='CERTIFIED_NONEXACT' WHERE id='RID:EMPTY'")
            elif name=='EMPTY_HMAC_LABEL':
                p=temp/'SESSIONS/E2/API.jsonl';items=[json.loads(s) for s in p.read_text().splitlines()]
                it=next(x for x in items if x['request']['request_id']=='EMPTY_PAID');r=it['response'];r['label']='ALLOW'
                key=bytes.fromhex(load(temp/'SESSIONS/E2/EXPIRED_KEY.json')['key_hex'])
                r['mac']=hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
                p.write_text(''.join(js(x)+'\n' for x in items))
                c.execute("UPDATE paid SET label='ALLOW',receipt=? WHERE id='EMPTY_PAID'",(js({'request':it['request'],'response':r}),))
                change_event(c,'PAID_ORIGIN','EMPTY_PAID',lambda d:d.update(label='ALLOW'));hm=True
            elif name=='RESURRECTION_ERROR_ERASED':change_event(c,'T_RESURRECTION_REJECTED','STALE_PUBLISH',lambda d:d.update(reason='PASS'))
            else:raise AssertionError('UNKNOWN_NEGATIVE_'+name)
            if resealed and not name.startswith('FAULT_'):reseal(c)
            c.commit();c.close()
            try:checker(temp,code,parent,ph,po,finite=False)
            except AssertionError as exc:
                msg=str(exc)
                if not msg.startswith(('AUDIT_C5T_','AUDIT_GRAPH_C5R_','AUDIT_SELECT_C5R_')):raise
                results.append({'mutation':name,'rejected':True,'reason':msg,'resealed_records':resealed,'resealed_expired_hmac':hm})
            else:raise AssertionError('C5T_FORGERY_ACCEPTED_'+name)
    if len(results)!=42:raise AssertionError('C5T_NEGATIVE_COUNT')
    return results
