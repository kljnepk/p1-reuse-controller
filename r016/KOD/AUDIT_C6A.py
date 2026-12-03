"""Offline independent C6A audit. Does not import RUN_C6A, SYNTH_C5Z,
PROVE_C5Y, DELIVERY_C5S or issuing gate. Reconstructs H candidates,
paid graph results, checks CP suffix, family/child/cert lineage, durable
receiver, SIGKILL and immutable parent prefix. Not a formal concurrency proof.
"""
from __future__ import annotations
import argparse, ast, hashlib, itertools, json, sqlite3, tempfile, zipfile, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5X import materialize,ek,primal
from AUDIT_C5Z import constructed,select,predicate,domain,agreed,old_family

PARENT='P1_R070C6A_C5Z_CONSTRUCTIVE_GRAMMAR_SYNTH_R001_20261031'
PARENT_SHA='d14dca918a07f60568626f9391a2b8196e22f8ac2ceeeca3144805fba04d4625'
G1={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
A_BOX={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
D_BOX={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
AX=('balance','credit','amount')

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(o):return hashlib.sha256(js(o).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(cond,tag):
    if not cond:raise AssertionError('AUDIT_C6A_'+tag)
def rows(c,sql,params=()):return [tuple(r) for r in c.execute(sql,params)]
def pts(b):
    for a,c,d in itertools.product(*(range(b[k][0],b[k][1]+1) for k in AX)):
        yield {'balance':a,'credit':c,'amount':d,'vip':True}
def pred(h,p):return predicate(h,p)
def label(policy,p):
    return 'ALLOW' if (p['vip'] is True and p['balance']>=policy['balance_floor'] and
       p['balance']+p['credit']-p['amount']>=policy['combined_floor'] and
       p['credit']>=policy['credit_floor']) else 'DENY'
def source_policy(path):
    t=ast.parse(Path(path).read_text());x=[ast.literal_eval(n.value) for n in ast.walk(t)
           if isinstance(n,ast.Assign) and any(isinstance(k,ast.Name) and k.id=='private' for k in n.targets)]
    ck(len(x)==1 and x[0]['fixture_id']=='C5Y_CREDIT_INTERACTION','SOURCE_POLICY_AST')
    return x[0]

def parent_read(parent):
    ck(sha(parent.read_bytes())==PARENT_SHA,'PARENT_ARCHIVE_SHA')
    with zipfile.ZipFile(parent) as z:
        prefix=PARENT+'/';names=z.namelist();ck(z.testzip() is None,'PARENT_CRC')
        man=json.loads(z.read(prefix+'MANIFEST_RESULT_SHA256.json'))
        ck(len(man)==270 and len(names)==271 and set(names)==
           {prefix+k for k in man}|{prefix+'MANIFEST_RESULT_SHA256.json'},'PARENT_MANIFEST_SCOPE')
        data={}
        for k,v in man.items():
            b=z.read(prefix+k)
            ck(len(b)==v['bytes'] and sha(b)==v['sha256'],'PARENT_MEMBER_'+k)
            data[k]=b
        ck(json.loads(data['DOKUMENTACJA/NATIVE_STATUS.json'])['status']==
           'PASS_NATIVE_BOUNDED_C5Z_CONSTRUCTIVE_GRAMMAR','PARENT_NATIVE_STATUS')
    return data

def audit(work,code,parent):
    work=Path(work);code=Path(code)
    p=parent_read(Path(parent))
    for name,b in p.items():
        if name.startswith('KOD/'):
            ck((code/name[4:]).read_bytes()==b,'PARENT_CODE_'+name[4:])
    old_db=work/'__AUDIT_PARENT.sqlite'
    ck(not old_db.exists(),'NO_TEMP_PARENT_COLLISION')
    try:
        old_db.write_bytes(p['WYNIKI/WORK/LIVE.sqlite'])
        old=sqlite3.connect(old_db);old.row_factory=sqlite3.Row
        c=sqlite3.connect(work/'LIVE.sqlite');c.row_factory=sqlite3.Row
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        prefix=rows(old,'SELECT * FROM events ORDER BY seq')
        ck(len(prefix)==414,'PARENT_EVENTS_EXPECTED')
        ck(prefix==rows(c,'SELECT * FROM events WHERE seq<=? ORDER BY seq',(len(prefix),)),
           'PARENT_EVENT_PREFIX')
        before=rows(old,"SELECT * FROM fences WHERE tenant='MESH_1'")
        ck(before==rows(c,"SELECT * FROM fences WHERE tenant='MESH_1'"),'CONTROL_TENANT_ISOLATION')
        oldtables=[x[0] for x in old.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        mutable={'fences','events','effects','receiver','effect_kinds','delivery_receipts'}
        for t in oldtables:
            if t in mutable:continue
            ck(rows(old,'SELECT * FROM '+t)==rows(c,'SELECT * FROM '+t),'PARENT_TABLE_'+t)
        for t in ('effects','receiver','effect_kinds','delivery_receipts'):
            size=old.execute('SELECT count(*) FROM '+t).fetchone()[0]
            ck(rows(old,'SELECT * FROM '+t)==rows(c,'SELECT * FROM '+t+' ORDER BY rowid LIMIT ?', (size,)),
               'PARENT_EFFECT_TABLE_'+t)
        f=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
        ck(f['revision']==20 and f['status']=='OFF','FINAL_REVISION_OFF')
        report=json.loads((work/'REPORT_C6A.json').read_text())
        ck(report['parent_sha256']==PARENT_SHA and report['parent_events']==414 and
           report['parent_event_digest']==dg([list(r) for r in prefix]) and
           report['status']=='PASS_LOCAL_C6A_CONSTRUCTIVE_MULTIH_CP_ROTATE_CRASH','RUN_REPORT')
        ck(report['family_sizes']==[2,1] and report['generated_h']==252 and
           report['real_sigkill']==-9 and report['bounded_synthesis_refusal'],'REPORT_INVARIANTS')
        policy=source_policy(code/'SERVICE_C5Y.py')
        spec=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())['profile_definitions']['MESH_2']
        code_sha=sha((code/'SERVICE_C5Y.py').read_bytes())
        root=work/'C6A_ORIGIN_SESSION'
        ready=json.loads((root/'READY.json').read_text());end=json.loads((root/'END.json').read_text())
        epoch=dg({'nonce':ready['session_nonce'],'code':code_sha,'mode':'CREDIT_INTERACTION'})
        ck(ready['service_pid']==end['service_pid'] and ready['service_sha256']==end['code_sha']==code_sha and
           ready['trust']=='LOCAL_PINNED_PROCESS_NOT_REMOTE_ATTESTATION' and end['epoch']==epoch and
           end['exit']==0,'SOURCE_PROCESS')
        erows=list(c.execute('SELECT * FROM a_epoch'))
        ck(len(erows)==1 and erows[0]['epoch']==epoch and erows[0]['service_sha']==code_sha,'EPOCH_BIND')
        wire=[json.loads(x) for x in (root/'HTTP.jsonl').read_text().splitlines()]
        certs=[json.loads(x) for x in (root/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        paid=list(c.execute('SELECT * FROM a_paid ORDER BY rowid'))
        ck(len(paid)==19 and len(certs)==19 and len(wire)==report['http_events'],'WIRE_COUNT')
        ck([x['seq'] for x in wire]==list(range(1,len(wire)+1)),'WIRE_SEQUENCE')
        # independent origin value and primal-dual receipts; join to actual HTTP calls.
        for idx,r in enumerate(paid):
            pf=json.loads(r['payload']);point=json.loads(r['coord']);r0=pf['origin_receipt']
            ck(r['epoch']==epoch and r['receipt_sha']==dg(pf) and r['label']==pf['response']['result'],
               'PAID_ROW_SHA_'+r['id'])
            ck(pf['request']['tenant_id']=='MESH_2' and all(pf['request'][k]==point[k] for k in (*AX,'vip')),
               'PAID_REQUEST_COORD_'+r['id'])
            ck(pf['prepared']['request']==pf['request'] and pf['prepared']['opaque_payload']==point and
               pf['prepared']['side_effect_free'] is True,'PREPARED_REBOUND_'+r['id'])
            ck(r0==certs[idx] and pf['response']['receipt_id']==idx+1 and
               r0['request']==pf['request'] and r0['policy_sha256']==dg(policy) and
               r0['graph_sha256']==pf['prepared']['graph_sha256'],'PHYSICAL_RECEIPT_'+r['id'])
            ck(r0['final_label']==label(policy,point)==r['label'],'PRIVATE_LABEL_'+r['id'])
            g=materialize(spec,point)
            ck(sha(js(g).encode())==r0['graph_sha256'],'GRAPH_MATERIALIZE_SHA_'+r['id'])
            primal(g,r0)
            lo=r['seq_start']-1;hi=r['seq_end']
            segment=wire[lo:hi]
            expected=['normalize','context','prepare','opaque_origin']
            if r['reason']=='ADAPTIVE_CP1':expected=expected[1:]
            if r['reason']=='PHYSICAL_DISPUTE_CP2':expected=expected[2:]
            ck([x['service'] for x in segment]==expected,'PAID_SUFFIX_'+r['id'])
            ck(segment[-1]==pf['wire_event'] and segment[-1]['response']==pf['response'],
               'ORIGIN_HTTP_EVENT_'+r['id'])
        last=sum(1 for x in wire if x['service']=='opaque_origin')
        ck(last==19,'OPAQUE_TOTAL')
        for t in c.execute('SELECT * FROM a_cp'):
            s=json.loads(t['state']);ck(t['stage'] in (1,2) and t['epoch']==epoch and
               t['source_id']=='A:E1' and t['state_sha']==dg(s) and
               s['request']==json.loads(t['source_request']),'CHECKPOINT_SOURCE')
        ck(rows(c,'SELECT stage FROM a_cp ORDER BY stage')==[(1,),(2,)],'TWO_CHECKPOINTS')
        # Reconstruct H without SYNTH_C5Z implementation.
        observed=[]
        get=lambda rid: c.execute('SELECT * FROM a_paid WHERE id=?',(rid,)).fetchone()
        for rid in ('A:E1','A:E2'):
            r=get(rid);observed.append((json.loads(r['coord']),r['label']))
        ck(observed[0][1]=='ALLOW' and observed[1][1]=='DENY' and
           len([h for h in old_family() if all(predicate(h,q)==y for q,y in observed)])==0,
           'COLLISION_FALSE_OLD_H')
        models=constructed(observed)
        ck(len(models)==252,'INDEPENDENT_GRAMMAR_252')
        counts=[252]
        for i in range(7):
            pt=select(models,observed)
            row=get('A:PROBE:'+str(i))
            ck(pt==json.loads(row['coord']),'ADAPTIVE_QUERY_'+str(i))
            observed.append((pt,row['label']))
            models=[h for h in models if all(predicate(h,p)==y for p,y in observed)]
            counts.append(len(models))
        ck(counts==[252,126,63,33,16,8,4,2] and
           models==json.loads(c.execute('SELECT models FROM a_family WHERE revision=19').fetchone()[0]),
           'REV19_FAMILY_RECONSTRUCTED')
        rev19_obs=observed[:]
        for desired in ('ALLOW','DENY'):
            row=get('A:VALIDATE_19:'+desired);q=json.loads(row['coord'])
            ck(agreed(models,q)==row['label']==desired,'REV19_FRESH_VALIDATION_'+desired)
            observed.append((q,row['label']))
        ck(select(models,observed)==json.loads(get('A:CP2:DISCRIMINATE')['coord']),
           'REV20_CP2_ADAPTIVE_DISPUTE')
        disagreement=get('A:CP2:DISCRIMINATE')
        observed.append((json.loads(disagreement['coord']),disagreement['label']))
        shrunk=[h for h in models if all(predicate(h,p)==y for p,y in observed)]
        ck(len(shrunk)==1,'REV20_ONE_H')
        fams=list(c.execute('SELECT * FROM a_family ORDER BY revision'))
        ck(len(fams)==2 and [r['revision'] for r in fams]==[19,20] and
           all(r['status']=='REVOKED' and r['epoch']==epoch for r in fams),'FAMILY_HISTORY')
        ck(fams[0]['parent_id'] is None and fams[1]['parent_id']==fams[0]['id'],'FAMILY_PARENT_CAS')
        ck(json.loads(fams[0]['models'])==models and json.loads(fams[1]['models'])==shrunk,
           'H_FAMILY_CONTENT')
        ck(json.loads(fams[0]['observations'])==[list(v) for v in rev19_obs]+[[json.loads(get('A:VALIDATE_19:ALLOW')['coord']),'ALLOW'],
                     [json.loads(get('A:VALIDATE_19:DENY')['coord']),'DENY']], 'REV19_EVIDENCE')
        ck(json.loads(fams[1]['observations'])==[list(v) for v in observed],'REV20_EVIDENCE')
        ck(all(r['h_sha']==dg(json.loads(r['models'])) for r in fams),'FAMILY_DIGEST')
        ck(all(r['id']==dg({'epoch':epoch,'revision':r['revision'],'parent':r['parent_id'],
           'models':json.loads(r['models']),'evidence':json.loads(r['observations']),
           'reason':r['derivation']}) for r in fams),'FAMILY_ID_CONTENT')
        ck([r['reason'] for r in c.execute('SELECT * FROM a_denial ORDER BY rowid')]==
           ['CP_OLD_EPOCH_DENIED','STALE_FAMILY_CERT_OR_FENCE','STALE_FAMILY_CERT_OR_FENCE'],
           'NEGATIVE_RUNTIME_DENIALS')
        # Children carry concrete source labels, G1 AND all remaining H.
        children={r['id']:r for r in c.execute('SELECT * FROM a_child')}
        certmap={r['id']:r for r in c.execute('SELECT * FROM a_cert')}
        ck(len(children)==4 and len(certmap)==4 and
           all(r['status']=='REVOKED' for r in children.values()) and
           all(r['status']=='REVOKED' for r in certmap.values()),'CERTS_FINAL_REVOKED')
        proof_points=0
        for child in children.values():
            cond=json.loads(child['condition']);fam=next(x for x in fams if x['id']==child['family_id'])
            hs=json.loads(fam['models'])
            ck(cond=={'family':fam['id'],'epoch':epoch,'revision':fam['revision'],
               'label':child['label'],'G1':G1,'all_h':hs,'source_id':child['source_id'],
               'concrete_result':child['label']},'CHILD_AND_G1')
            ck(child['id']==dg(cond) and child['source_id'] in [r['id'] for r in paid] and
               get(child['source_id'])['label']==child['label'],'CHILD_SOURCE_ORIGIN')
        for certificate in certmap.values():
            pf=json.loads(certificate['proof']);box=json.loads(certificate['box'])
            family=next(f for f in fams if f['revision']==certificate['revision'])
            hs=json.loads(family['models']);lab=certificate['label']
            ck(certificate['epoch']==epoch and pf['epoch']==epoch and
               pf['revision']==family['revision'] and pf['label']==lab and
               pf['box']==box and pf['G1_sha256']==dg(G1) and
               pf['H_count']==len(hs) and pf['parent_native_sha256']==PARENT_SHA,
               'PROOF_IDENTITY')
            ck(pf['H_sha256']==dg([{'id':f'C_{h["b"]}_{h["t"]}_{h["q"]}',
                'kind':'REL_CREDIT','b':h['b'],'t':h['t'],'q':h['q']} for h in hs]) and
               certificate['id']==dg(pf),'PROOF_H_BIND')
            ck(pf['topology_sha256']==dg(spec) and pf['policy_sha256']==dg(policy)
               and pf['trusted_policy']==policy and pf['service_sha256']==code_sha,
               'PROOF_SERVICE_POLICY')
            ck(len(list(pts(box)))==8,'PROOF_BOX_COUNT')
            for q in pts(box):
                ck(all(G1[k][0]<=q[k]<=G1[k][1] for k in AX) and
                   all(predicate(h,q)==lab for h in hs) and label(policy,q)==lab,
                   'MATH_BOX_SCOPE_AND_CONSENSUS')
                proof_points+=1
            src=get(pf['source_id'])
            ck(src is not None and src['reason']=='PROOF_ANCHOR' and
               pf['source_receipt_sha']==src['receipt_sha'] and src['label']==lab,
               'PROOF_PHYSICAL_SOURCE')
            if lab=='ALLOW':
                lower={'balance':box['balance'][0],'credit':box['credit'][0],
                       'amount':box['amount'][1],'vip':True}
                ck(json.loads(src['coord'])==lower,'ALLOW_LOWER_ORIGIN')
                lo_flow=pf['lower_flow_witness']
                ck(lo_flow and lo_flow['graph']==materialize(spec,lower) and
                   lo_flow['max_flow']>=box['amount'][1], 'PRIMAL_WITNESS_MIN')
        issues={r['id']:r for r in c.execute('SELECT * FROM a_issue')}
        ck(set(issues)=={'A:REV19:DENY','A:REV19:PENDING','A:REV20:ALLOW','A:REV20:DENY'},
           'FOUR_ISSUED')
        effects={r['id']:r for r in c.execute("SELECT * FROM effects WHERE id LIKE 'A:%'")}
        ck(set(effects)==set(issues) and
           [(effects[r]['status'],effects[r]['ack']) for r in sorted(effects)]==
           [('ACKED',1),('CANCELLED',0),('ACKED',1),('ACKED',1)], 'EFFECT_STATES')
        parent_coords=set()
        for t in ('paid','w_paid','x_paid','y_paid','z_paid','w_issues','x_issue','y_issue','z_issue','effects'):
            for (coord,) in old.execute('SELECT coord FROM '+t):
                q=json.loads(coord);parent_coords.add(tuple(q[k] for k in AX))
        coords=[tuple(json.loads(r['coord'])[k] for k in AX) for r in issues.values()]
        ck(len(set(coords))==4 and all(p not in parent_coords for p in coords),'SEMANTIC_NOVEL_PARENT')
        for rid,r in issues.items():
            eff=effects[rid];cert=certmap[r['cert']]
            ck(r['epoch']==epoch and r['revision']==cert['revision']==eff['revision'] and
               r['label']==cert['label']==eff['label'] and eff['cert_id']==cert['id'],
               'ISSUE_EFFECT_CERT_SCOPE')
            box=json.loads(cert['box']);q=json.loads(r['coord'])
            ck(all(box[k][0]<=q[k]<=box[k][1] for k in AX),'ISSUE_BOX')
            ck(eff['h_sha']==dg([{'id':f'C_{h["b"]}_{h["t"]}_{h["q"]}',
                'kind':'REL_CREDIT','b':h['b'],'t':h['t'],'q':h['q']}
                for h in json.loads(next(f for f in fams if f['revision']==r['revision'])['models'])]),
                'EFFECT_H_SHA')
        # The origin must not have calculated a supposedly novel coordinate BEFORE
        # its authorization. Historical parent points were checked separately.
        ordered_new=[r for r in c.execute("SELECT seq,op,rid FROM events WHERE seq>? ORDER BY seq",(len(prefix),))]
        by_event={}
        for ev in ordered_new:
            by_event.setdefault((ev['op'],ev['rid']),[]).append(ev['seq'])
        for rid,issued in issues.items():
            issuance=by_event.get(('A_ISSUED_PENDING',rid),[])
            ck(len(issuance)==1,'ONE_ISSUE_EVENT_'+rid)
            issued_seq=issuance[0]
            pt=tuple(json.loads(issued['coord'])[k] for k in AX)
            for earlier in paid:
                cpt=tuple(json.loads(earlier['coord'])[k] for k in AX)
                if cpt==pt:
                    phys=by_event.get(('A_ORIGIN',earlier['id']),[])
                    ck(len(phys)==1 and phys[0]>issued_seq,'PAID_SEMANTIC_NOVEL_BEFORE_ISSUE_'+rid)
            if rid=='A:REV19:PENDING':
                cancel=by_event.get(('A_PENDING_CANCELLED',rid),[])
                ck(len(cancel)==1 and cancel[0]>issued_seq,'PENDING_CANCEL_AFTER_ISSUE')
                continue
            delivered=by_event.get(('Q_RECEIVER_COMMITTED',rid),[])
            check=by_event.get(('A_ORIGIN','A:POST:'+rid),[])
            ack=by_event.get(('Q_ACK_COMMITTED',rid),[])
            ck(len(delivered)==1 and len(check)==1 and len(ack)==1 and
               issued_seq<delivered[0]<ack[0]<check[0],
               'ISSUE_DELIVERY_ACK_POST_ORDER_'+rid)
        # No pre-existing or synthesized family state can resurrect a canceled effect.
        ck(by_event[('A_PENDING_CANCELLED','A:REV19:PENDING')][0] <
           by_event[('A_REAL_KILL_AND_RECONCILE','A:REV20:ALLOW')][0],
           'OLD_PENDING_BEFORE_NEW_CRASH_RECOVERY')
        ck(c.execute('SELECT count(*) FROM a_post').fetchone()[0]==3,'THREE_POST')
        for r in c.execute('SELECT * FROM a_post'):
            source=get(r['id']);issue=issues[r['issue_id']]
            ck(source is not None and source['receipt_sha']==r['receipt_sha'] and
               source['label']==r['label']==issue['label'] and
               json.loads(source['coord'])==json.loads(issue['coord']),
               'POST_REAL_ORIGIN_MATCH')
        for rid in ('A:REV19:DENY','A:REV20:ALLOW','A:REV20:DENY'):
            eff=effects[rid];recv=c.execute('SELECT * FROM receiver WHERE id=?',(rid,)).fetchone()
            receipt=c.execute('SELECT * FROM delivery_receipts WHERE id=?',(rid,)).fetchone()
            payload={k:(json.loads(eff[k]) if k=='coord' else eff[k]) for k in
                     ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
            ck(recv and receipt and recv['epoch']==epoch and recv['label']==eff['label'] and
               receipt['payload']==js(payload) and receipt['sha256']==dg(payload),
               'DURABLE_RECEIVER_SHA')
        ck(c.execute("SELECT count(*) FROM receiver WHERE id='A:REV19:PENDING'").fetchone()[0]==0,
           'CANCELLED_NO_DELIVERY')
        crash=list(c.execute('SELECT * FROM a_crash'))
        ck(len(crash)==1 and crash[0]['id']=='A:REV20:ALLOW' and crash[0]['returncode']==-9 and
           crash[0]['pre_ack']==crash[0]['receiver_durable']==crash[0]['after_ack']==1 and
           crash[0]['pid']>0,'REAL_SIGKILL_AND_RECONCILE')
        marker=json.loads((work/'KILL_READY.json').read_text())
        ck(marker['pid']==crash[0]['pid'] and marker['stage']=='AFTER_RECEIVER_COMMIT',
           'REAL_KILL_MARKER')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==old.execute('SELECT count(*) FROM receiver').fetchone()[0]+3,
           'NEW_RECEIVER_COUNT')
        ck(c.execute('SELECT count(*) FROM a_issue').fetchone()[0]==4,'FOUR_ISSUES')
        ck(report['physical_origin']==19 and report['novel_delivered']==3 and
           report['post_issue_matches']==3 and report['old_family_revoked'] and
           report['cancelled_pending_old']==1 and report['original_g1_unchanged'],
           'REPORT_COUNTS')
        result={'status':'PASS_INDEPENDENT_OFFLINE_C6A','parent_sha256':PARENT_SHA,
          'parent_events_immutable':len(prefix),'generated_candidates':252,
          'rev19_h':len(models),'rev20_h':len(shrunk),'family_revisions':[19,20],
          'physical_graph_origin':len(paid),'real_checkpoint_stages':[1,2],
          'physical_dispute_after_consensus':True,
          'scope_proof_points_checked':proof_points,'new_issued':len(issues),
          'durable_receiver_new':3,'pending_cancelled':1,'post_paid_matches':3,
          'sigkill_returncode':-9,'single_sqlite_ledger':True,
          'trust_scope':'PINNED_SINGLE_HOST_PRIVATE_POLICY_NOT_REMOTE_ATTESTATION_NOT_FULL_P1'}
        (work/'AUDIT_RESULT_C6A.json').write_text(js(result)+'\n')
        print(js(result),flush=True)
        old.close();c.close()
        return result
    finally:
        try:old_db.unlink(missing_ok=True)
        except Exception:pass

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
    a.add_argument('--parent',required=True);x=a.parse_args();audit(x.work,x.code,x.parent)
