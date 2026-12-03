"""C5U issuer: candidate, fresh validations, language identity and range proof all bind."""
from __future__ import annotations
import argparse,json,os,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from DELIVERY_C5S import connect,event,barrier,deliver,js,digest
from FAMILY_C5U import (dg,ck,inside,consensus,models_id,condition,family_from_paid,
    proof_validate,G1,bundle,graph,AX)

def step(db,role,rid,proof=None,coord=None):
    c=connect(db)
    try:
        c.execute('BEGIN IMMEDIATE')
        f=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
        status='DENIED';reason='NO_FENCE'
        if role=='revoke':
            if f is not None and f['status']=='ACTIVE':
                c.execute("UPDATE fences SET status='OFF',revision=revision+1 WHERE tenant='MESH_2'")
                c.execute("UPDATE family_versions SET status='REVOKED' WHERE status='ACTIVE'")
                c.execute("UPDATE children SET status='REVOKED' WHERE status='ACTIVE'")
                c.execute("UPDATE certificates SET status='REVOKED' WHERE status='ACTIVE'")
                c.execute("UPDATE effects SET status='CANCELLED' WHERE tenant='MESH_2' AND status='PENDING' AND id NOT IN (SELECT id FROM receiver)")
                status='REVOKED'
            else:status='ALREADY_OFF'
            reason='LOCAL_REUSE_AUTHORITY_OFF'
        elif role in ('issue','fallback'):
            q=coord;ck(type(q) is dict and set(q)==set(AX)|{'vip'} and q['vip'] is True and
                       all(type(q[k]) is int and 0<=q[k]<=10000 for k in AX),'COORD')
            old=c.execute('SELECT * FROM effects WHERE id=?',(rid,)).fetchone()
            if old:
                eid=proof if role=='issue' else 'PAID:'+str(proof)
                status='DUPLICATE' if old['coord']==js(q) and old['cert_id']==eid else 'DENIED';reason='IDEMPOTENCY'
            elif f is None or f['status'] not in (('ACTIVE','OFF_EMPTY_H') if role=='fallback' else ('ACTIVE',)):reason='FENCE_OFF'
            elif role=='fallback':
                p=c.execute('SELECT * FROM paid WHERE id=?',(proof,)).fetchone()
                if p is None or p['epoch']!=f['epoch'] or p['coord']!=js(q):reason='NO_CURRENT_PAID_RESULT'
                else:
                    c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
                        (rid,'MESH_2',f['epoch'],f['revision'],'PAID:'+proof,js(q),p['label'],'PENDING',0,f['h_sha']))
                    c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'PAID_ORIGIN',proof))
                    status='PAID_ISSUED';reason='FRESH_PHYSICAL_ORIGIN_NO_CLASS_REUSE'
            else:
                cert=c.execute('SELECT * FROM certificates WHERE id=?',(proof,)).fetchone()
                ver=c.execute('SELECT * FROM family_versions WHERE id=?',(f['repair_sha'],)).fetchone()
                if cert is None:reason='NO_CERTIFICATE'
                elif ver is None or ver['status']!='ACTIVE':reason='NO_ACTIVE_FAMILY'
                elif cert['status']!='ACTIVE':reason='OLD_CHILD_CERTIFICATE'
                elif (cert['epoch'],cert['revision'],cert['h_sha'],cert['repair_sha'])!=(f['epoch'],f['revision'],f['h_sha'],ver['id']):reason='STALE_FAMILY_EPOCH_REVISION'
                elif not inside(q,G1):reason='OUTSIDE_ORIGINAL_G1'
                else:
                    hs=json.loads(ver['models']);vote=consensus(hs,q)
                    if vote is None:reason='H_DIVERGENCE'
                    elif vote!=cert['label']:reason='H_SOURCE_RESULT_MISMATCH'
                    elif not inside(q,json.loads(cert['box'])):reason='OUTSIDE_CERTIFIED_REGION'
                    elif c.execute('SELECT 1 FROM paid WHERE coord=?',(js(q),)).fetchone():reason='NOT_NEW_SEMANTIC_STATE'
                    else:
                        try:
                            evidence=json.loads(ver['evidence']);ck(hs==sorted(family_from_paid(c,evidence),key=lambda h:h['id']),'FAMILY_FROM_REAL_EVIDENCE')
                            ck(models_id(hs)==f['h_sha'] and ver['h_sha']==f['h_sha'] and json.loads(ver['g1'])==G1,'FAMILY_HASH')
                            vo={k:json.loads(ver[k]) if k in ('models','g1','sources','evidence') else ver[k]
                                for k in ('epoch','revision','h_sha','models','g1','sources','evidence','parent_id')}
                            recovery=c.execute('SELECT * FROM recovery_bindings WHERE family_id=?',(ver['id'],)).fetchone()
                            ck(recovery,'RECOVERY_BINDING_REQUIRED')
                            from LANGUAGE_C5U import PLAN,COARSE,refine
                            proposal=c.execute('SELECT * FROM recovery_proposals WHERE id=?',('U:PROPOSAL',)).fetchone()
                            ck(proposal and dg(json.loads(proposal['proposal_json']))==proposal['proposal_sha']==recovery['proposal_sha'],'RECOVERY_PROPOSAL')
                            po=json.loads(proposal['proposal_json'])
                            ck(po['plan']==PLAN and po['grammar']==refine(COARSE) and recovery['language_sha']==dg(refine(COARSE)),'RECOVERY_LANGUAGE')
                            ck(dg(json.loads(recovery['validation_json']))==recovery['validation_sha'],'RECOVERY_VALIDATIONS_HASH')
                            for label,v in json.loads(recovery['validation_json']).items():
                                vr=c.execute('SELECT * FROM paid WHERE id=?',(v['id'],)).fetchone()
                                ck(vr and vr['epoch']==f['epoch'] and vr['label']==label and json.loads(vr['coord'])==v['coord']==po['validation_points'][label]
                                   and dg(json.loads(vr['receipt']))==v['receipt_sha'],'RECOVERY_VALIDATION_BIND')
                            ck(set(json.loads(recovery['validation_json']))=={'ALLOW','DENY'},'RECOVERY_VALIDATION_LABELS')
                            vo.update(language_sha=recovery['language_sha'],validation_sha=recovery['validation_sha'])
                            ck(dg(vo)==ver['id'],'VERSION_HASH')
                            current_ids=[r[0] for r in c.execute('SELECT id FROM paid ORDER BY rowid')]
                            ck(hs==sorted(family_from_paid(c,current_ids),key=lambda h:h['id']),'CURRENT_EVIDENCE_NOT_CONTRADICTED')
                            link=c.execute('SELECT child_id FROM child_certificates WHERE cert_id=?',(proof,)).fetchone();ck(link,'CHILD_LINK')
                            ch=c.execute('SELECT * FROM children WHERE id=?',(link[0],)).fetchone();ck(ch and ch['status']=='ACTIVE','CHILD_ACTIVE')
                            co=condition(hs,cert['label']);ck(json.loads(ch['condition'])==co,'UNANIMOUS_CHILD_CONJUNCTION')
                            obj={k:json.loads(ch[k]) if k=='condition' else ch[k] for k in
                                ('family_id','epoch','revision','label','condition','source_id','source_sha')}
                            ck(dg(obj)==ch['id'] and (ch['family_id'],ch['epoch'],ch['revision'],ch['label'])==
                               (ver['id'],f['epoch'],f['revision'],cert['label']),'CHILD_IDENTITY')
                            gr=c.execute('SELECT * FROM graph_proofs WHERE cert_id=?',(proof,)).fetchone();ck(gr,'MATH_PRESENT')
                            m=json.loads(gr['proof_json']);ck(dg(m)==gr['proof_sha'] and m['label']==cert['label'] and m['box']==json.loads(cert['box']),'MATH_BIND')
                            code=Path(__file__).resolve().parent;binding=bundle(code)
                            ck((cert['worker_sha'],cert['program_sha'])==(f['worker_sha'],f['program_sha']) and binding==f['program_sha'],'PROGRAM_BINDING')
                            protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());proof_validate(m,protocol,binding)
                            s=c.execute('SELECT * FROM paid WHERE id=?',(ch['source_id'],)).fetchone()
                            ck(s and s['epoch']==f['epoch'] and s['label']==ch['label'] and dg(json.loads(s['receipt']))==ch['source_sha'],'CONCRETE_SOURCE')
                            ck((gr['source_id'],gr['source_receipt_sha'])==(ch['source_id'],ch['source_sha']),'SOURCE_MATH_BIND')
                            expected={'child_id':ch['id'],'family_id':ver['id'],'tenant':'MESH_2','epoch':f['epoch'],'revision':f['revision'],
                                'label':cert['label'],'box':m['box'],'lo':cert['lo'],'hi':cert['hi'],'h_sha':f['h_sha'],
                                'worker_sha':f['worker_sha'],'program_sha':binding,'graph_proof_sha':gr['proof_sha'],
                                'source_id':ch['source_id'],'source_receipt_sha':ch['source_sha'],'g1_sha':dg(G1),
                                'language_sha':recovery['language_sha'],'validation_sha':recovery['validation_sha']}
                            ck(dg(expected)==proof,'CERTIFICATE_ID')
                            for endpoint in (cert['lo'],cert['hi']):
                                er=c.execute('SELECT * FROM paid WHERE id=?',(endpoint,)).fetchone()
                                ck(er and (er['epoch'],er['label'])==(f['epoch'],cert['label']),'BOUNDARY_EVIDENCE')
                            if cert['label']=='ALLOW':
                                lr=json.loads(c.execute('SELECT receipt FROM paid WHERE id=?',(cert['lo'],)).fetchone()[0])['response']
                                ck(lr['prepared']['flow_graph']==m['lower_graph'] and lr['origin_receipt']['edge_flows']==m['edge_flows'] and
                                   lr['origin_receipt']['max_flow']==m['flow_value'],'LOWER_FLOW_FROM_PAID_ORIGIN')
                            if cert['label']=='DENY':
                                anchors=[json.loads(c.execute('SELECT coord FROM paid WHERE id=?',(p,)).fetchone()[0]) for p in (cert['lo'],cert['hi'])]
                                ck(m['anchor_role']=='PAID_CONSENSUS_CHECKS_NOT_EXTREMA' and m['paid_anchors']==anchors and all(inside(a,m['box']) for a in anchors),'DENY_ANCHOR_BIND')
                            prep=c.execute('SELECT * FROM preparations WHERE id=?',(rid,)).fetchone();ck(prep,'PREPARATION_REQUIRED')
                            pr=json.loads(prep['response']);ck(prep['epoch']==f['epoch'] and prep['coord']==js(q) and dg(pr)==prep['response_sha'],'PREP_BIND')
                            ck(pr['epoch']==f['epoch'] and pr['program_sha']==binding and pr['coord']==q and pr['kind']=='PREPARED','PREP_EPOCH')
                            pp=pr['prepared'];ck(pp['flow_graph']==graph(protocol['profile_definitions']['MESH_2'],q) and
                                pp['opaque_payload']==q and all(pp['request'][k]==v for k,v in q.items()) and dg(pp)==pr['prepared_sha'],'PREP_GRAPH')
                            c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',
                                (rid,'MESH_2',f['epoch'],f['revision'],proof,js(q),cert['label'],'PENDING',0,f['h_sha']))
                            c.execute('INSERT INTO effect_kinds VALUES(?,?,?)',(rid,'CERTIFIED_NONEXACT',ch['id']))
                            status='ISSUED';reason='ALL_H_AGREE_SOURCE_AND_INDEPENDENT_RANGE_PROOF'
                        except (ValueError,KeyError,TypeError,IndexError) as e:reason='INVALID_EVIDENCE:'+str(e)
        else:raise ValueError('S_ROLE')
        event(c,'S_'+role.upper()+'_'+status,rid,{'reason':reason,'proof':proof,'coord':coord,
             'epoch':f['epoch'] if f else None,'revision':f['revision'] if f else None})
        c.execute('COMMIT');return {'status':status,'reason':reason,'effect_created':False}
    except BaseException:
        if c.in_transaction:c.execute('ROLLBACK')
        raise
    finally:c.close()

def execute(db,role,rid,proof=None,coord=None,pause=None,ready=None,go=None):
    ck(type(rid) is str and 0<len(rid)<200,'REQUEST_ID')
    if role=='deliver':res=deliver(db,rid,pause,ready,go)
    else:
        ck(pause in (None,'ISSUE_PREFLIGHT') and (pause is None or role=='issue'),'HOOK_ROLE')
        barrier('ISSUE_PREFLIGHT',pause,ready,go,rid);res=step(db,role,rid,proof,coord)
    c=connect(db);event(c,'S_ACTOR_FINISHED',rid,{'role':role,**res});c.close()
    return {**res,'pid':os.getpid()}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('db','role','rid'):p.add_argument('--'+k,required=True)
    for k in ('proof','coord','pause','ready','go','start'):p.add_argument('--'+k)
    a=p.parse_args()
    if a.start:
        until=time.monotonic()+30
        while not Path(a.start).exists():ck(time.monotonic()<until,'START_TIMEOUT');time.sleep(.01)
    print(js(execute(a.db,a.role,a.rid,a.proof,json.loads(a.coord) if a.coord else None,a.pause,a.ready,a.go)),flush=True)
