"""Called inside TWO independently executing native R068F origin/repair pipelines.

Each full worker physically executes paid selection/validation and its own E1/E2.
The hypothesis disagreement is tested on a paid full-origin face probe, not an
oracle import. Both workers prepare two live E2 before a CAS barrier; only the
winner is atomically admitted to common ledger/outbox. Loser never issues.
"""
from __future__ import annotations
import json,os,sys
from pathlib import Path

BRIDGE=Path(os.environ['P1_C4_BRIDGE_MODULES']).resolve(strict=True)
sys.path.insert(0,str(BRIDGE))
import RUN_R070C3A as A
sys.path.insert(0,str(BRIDGE.parent))
import CORE_R070C4A as C
AXES=('balance','credit','amount','vip')

def need(ok,name):
    if not ok:raise AssertionError('STOP_R070C4B_LIVE_'+name)

def save(p,x):Path(p).write_text(json.dumps(x,sort_keys=True,indent=2,ensure_ascii=False)+'\n')

def active_discriminator(h0,recovery,adapter,cfg,client,tenant,case,worker):
    """Preregister two paid-evidence-consistent hypotheses, query an unseen point.

    H1 = H0 with one unknown-point exception, which remains consistent with
    the entire pre-existing paid selection and validation. Its label is tested
    by a NEW physical HTTP origin call, not inferred from the oracle or heldout.
    """
    bounds=h0['patch_bounds'];shape=h0['shape']
    coords=[bounds['balance'][1],bounds['credit'][1],
            (bounds['amount'][0]+bounds['amount'][1])//2,True]
    axes=dict(zip(AXES,coords))
    need(shape in ('HOLE','ISLAND') and all(bounds[k][0]<=axes[k]<=bounds[k][1]
             for k in ('balance','credit','amount')),'H_EXPERIMENT_POINT')
    known=recovery['selection']+recovery['validation']
    need(all(tuple(q['request'][k] for k in AXES)!=tuple(coords) for q in known),
         'H_DIFFERENCE_WAS_ALREADY_PAID')
    h1=dict(language='BOX_MINUS_ONE_COUNTERHYPOTHESIS_V0',
            base_h0_sha256=A.hash_obj(h0),exception_point=axes,
            status='UNTESTED_UNTIL_ACTIVE_PAID_PROBE')
    tag=tenant+'::C4A_ACTIVE_H_PROBE_'+case+'_'+worker
    req=cfg.request(tenant,tag,coords)
    pre,trace,_=adapter.execute_to_pre_origin(req,mode=tag+'/PREPARE',store_checkpoints=True)
    need(pre['request']==req and len(trace)==3 and
         any(w['service']=='prepare' and w['status']==200 and w['response']==pre for w in client.wire),
         'H_PROBE_PREPARED_HTTP')
    before=len(client.wire)
    truth=adapter.execute_origin_from_prepared(pre,mode=tag+'/PAID_DISCRIMINATION')
    need(truth in ('ALLOW','DENY') and len(client.wire)==before+1,'H_PROBE_NOT_PAID')
    seq=len(client.wire);wit=client.wire[-1]
    need(wit['service']=='opaque_origin' and wit['status']==200 and
         wit['payload']['request']==req and wit['payload']['prepared']==pre and
         wit['response']['result']==truth,'H_PROBE_ORIGIN_WITNESS')
    h0pred='ALLOW' if shape=='HOLE' else 'DENY'
    h1pred='DENY' if shape=='HOLE' else 'ALLOW'
    need(truth==h0pred and truth!=h1pred,'H_NOT_DISCRIMINATED')
    active=dict(full_request=req,full_prepared=pre,pre_origin_trace=trace,
         origin_http_seq=seq,origin_witness=wit,paid_label=truth)
    discriminator=dict(kind='NEW_ACTIVE_PAID_ORIGIN_DISAGREEMENT',coordinates=axes,
         http_sequence=seq,origin_witness_sha256=A.hash_obj(wit),paid_origin_result=truth,
         h0_prediction=h0pred,h1_prediction=h1pred,
         prior_paid_selection_and_validation_excluded=True)
    return h1,discriminator,active

def propose_competing_repair(store,adapter,cfg,client,engine,case,cseed,se,new,center,output):
    tenant=os.environ['P1_C4_TENANT'];worker=os.environ['P1_C4_WORKER']
    need(worker in C.WORKERS and (tenant,case) in C.ROOTS and
         cseed['tenant_id']==tenant,'ROOT_ENV')
    db=Path(os.environ['P1_C4_DB']).resolve(strict=True)
    cp=new['cp'];e1id=new['original_e1']
    e1=store.get('executions',e1id)
    need(e1 and e1['source_kind']=='REAL_ORIGIN' and
         se['source_kind']=='REAL_ORIGIN' and se['request']==cseed and
         tuple(cseed[k] for k in AXES)==tuple(center),'REAL_ORIGIN_CHAIN')
    rows=store.conn.execute('SELECT checkpoint_id,stage_index,safe FROM checkpoints WHERE request_id=? ORDER BY stage_index',(e1id,)).fetchall()
    legal={ix:cid for cid,ix,safe in rows if safe==1 and ix in (1,2)}
    need(set(legal)=={1,2} and legal[2]==cp and legal[1]!=cp,'CP_ALTERNATIVE_AND_CHOSEN')
    # Stage 2 is the checkpoint used by the actual paid selection in native F.
    recovery=engine._e_row(cseed['request_id'])
    need(recovery is not None and len(recovery['selection'])==new['selected'] and
         len(recovery['validation'])==new['validated'],'RECOVERY_ROW_COUNTS')
    need(all(t['checkpoint_id']==cp and t['source_e1']==e1id for t in recovery['selection']),
         'PAID_SELECTION_DIFFERENT_CP')
    seq=se['origin_http_seq'];need(type(seq) is int and 1<=seq<=len(client.wire),'SEED_SEQ')
    w=client.wire[seq-1]
    need(w['service']=='opaque_origin' and w['status']==200 and
         w['payload']['request']==cseed and w['payload']['prepared']==se['prepared'] and
         w['response']['result']==se['result'],'PAID_E2_WITNESS')
    shape=new['hypothesis']['shape'];need(shape==('HOLE' if case=='HOLE_BOX_12' else 'ISLAND'),'SHAPE')
    h0=new['hypothesis']
    h1,discriminator,active_probe=active_discriminator(h0,recovery,adapter,cfg,client,tenant,case,worker)
    from HSPACE_R070C4C import paid_hspace_checkpoint_comparison
    hspace = paid_hspace_checkpoint_comparison(h0,h1,discriminator,recovery,
        store,adapter,cfg,client,tenant,case,worker,legal,e1,new,center,se)
    need(hspace['status']=='PAID_ORIGIN_HSPACE_CP1_CP2_VALIDATED', 'HSPACE_UNVERIFIED')
    local_revisions={store.get('classes',j)['revision'] for j in new['children']}
    need(len(local_revisions)==1 and len(new['children'])==3,'LOCAL_CHILDREN_REVISION')
    rev=next(iter(local_revisions));rid=C.root_id(tenant,case)
    scope=dict(tenant_id=tenant,policy_case=case,root_id=rid,worker_id=worker,
       node_version=cseed['node_version'],execution_context=cseed['execution_context'],
       topology_sha256=se['prepared']['topology_sha256'],original_e1=e1id,
       checkpoint_id=cp,repair_revision=rev,hypothesis_sha256=A.hash_obj(h0),
       hspace_revision_sha256=A.hash_obj(hspace['final_revision']),
       proof_type='EXACT_PAID_ORIGIN',origin_receipt_seq=seq,
       original_paid_e2=cseed['request_id'])
    sid=A.hash_obj(scope)
    issues=[]
    for i in range(2):
        key=tenant+'::C4A_'+case+'_'+worker+'_'+str(i)
        req=cfg.request(tenant,key,list(center))
        pre,trace,_=adapter.execute_to_pre_origin(req,mode=key+'/PREPARE',store_checkpoints=True)
        need(pre['request']==req and len(trace)==3 and
             pre['topology_sha256']==scope['topology_sha256'] and
             pre['opaque_payload']=={k:req[k] for k in AXES} and
             any(z['service']=='prepare' and z['response']==pre and z['status']==200
                 for z in client.wire),'PREPARED_HTTP')
        route=engine.route(pre)
        need(route['route']=='REUSE' and route['result']==se['result'] and
             engine._r068d_allowed(route,req),'STRICT_GUARD')
        cls=store.get('classes',route['class_id'])
        need(cls and cls['status']=='ACTIVE' and cls['revision']==route['class_revision']==rev and
             cls['stored_result']==se['result'] and
             all(req[k]==cseed[k] for k in AXES),'LIVE_CLASS_EXACT_POINT')
        proof=dict(proof_type='EXACT_PAID_ORIGIN',source_e1=e1id,checkpoint_id=cp,
          original_paid_e2=cseed['request_id'],origin_http_seq=seq,
          origin_witness_sha256=A.hash_obj(w),exact_coordinates=[req[k] for k in AXES],
          class_id=route['class_id'],class_revision=rev,
          request_sha256=A.hash_obj(req),prepared_sha256=A.hash_obj(pre),
          source_policy_version=req['node_version'],origin_result=se['result'])
        token=dict(request_id=key,request_sha256=A.hash_obj(req),
          prepared_sha256=A.hash_obj(pre),result=se['result'],class_id=route['class_id'],
          class_revision=rev,scope_id=sid,scope=scope,epoch=1,proof_sha256=A.hash_obj(proof),
          origin_receipt_seq=seq,source_type='R070C4A_LIVE_EXACT_PAID_WINNER_ONLY',
          source_request_id=cseed['request_id'])
        token['token_sha256']=A.hash_obj(token);A.check_token(token)
        lineage=dict(request_id=key,full_request=req,full_prepared=pre,
          pre_origin_trace=trace,source_e1_id=e1id,source_e1=e1,
          checkpoint_id=cp,paid_origin_e2=se,origin_witness=w,proof=proof,
          proposal=route,active_class=cls,selected=new['selected'],
          validated=new['validated'],hypothesis=h0,worker_id=worker,
          root_id=rid,original_wrong_issue_preserved=True)
        issues.append(dict(token=token,lineage=lineage))
    # Beyond the exact paid source, no inference-issued response: actual origin.
    outside=cfg.request(tenant,tenant+'::C4A_OUTSIDE_'+case+'_'+worker,[67,27,32,True])
    outside_pre,_,_=adapter.execute_to_pre_origin(outside,mode=outside['request_id']+'/PREPARE')
    prediction=engine.route(outside_pre)
    need(prediction['route']!='REUSE' or not engine._r068d_allowed(prediction,outside),
         'UNWITNESSED_H_REUSE')
    before=len(client.wire)
    outside_truth=adapter.execute_origin_from_prepared(outside_pre,mode=outside['request_id']+'/REAL_ORIGIN')
    need(outside_truth in ('ALLOW','DENY') and len(client.wire)==before+1 and
         client.wire[-1]['service']=='opaque_origin','OUTSIDE_ORIGIN')
    candidate=dict(proposal_id=rid+'::'+worker,root_id=rid,tenant_id=tenant,
       case=case,worker_id=worker,research_origin_chain=True,paid_hypothesis_disagreement=True,
       source_e1_id=e1id,source_e1=e1,paid_e2=se,chosen_checkpoint_id=cp,
       chosen_checkpoint_stage=2,alternative_checkpoint_id=legal[1],
       alternative_checkpoint_stage=1,origin_witness=w,
       origin_witness_sha256=A.hash_obj(w),local_repair_revision=rev,
       node_version=cseed['node_version'],execution_context=cseed['execution_context'],
       topology_sha256=se['prepared']['topology_sha256'],paid_selection=new['selected'],
       validation=new['validated'],h0=h0,h1=h1,discriminator=discriminator,
       active_probe=active_probe,
       hspace=hspace,
       issues=issues,outside_origin_http_seq=len(client.wire),outside_origin_result=outside_truth,
       historical_wrong_issue_preserved=True)
    C.ready(db,candidate)
    decision=C.race(db,candidate['proposal_id'])
    need(decision in ('WINNER','STALE_CAS'),'RACE_DECISION')
    if decision=='WINNER' and tenant=='MESH_1' and case=='HOLE_BOX_12':
        # Prior C4A contract: let the losing worker record STALE *before* OFF.
        import time as _time
        limit=_time.monotonic()+180
        while True:
            cc=A.conn(db)
            try:
                statuses=[z[0] for z in cc.execute(
                    'SELECT status FROM c4_proposals WHERE root_id=? ORDER BY worker_id',(rid,))]
            finally:cc.close()
            if sorted(statuses)==['STALE_CAS','WINNER']:break
            need(_time.monotonic()<limit,'C4E_CAS_BARRIER')
            _time.sleep(.04)
        from EMPTY_H_R070C4E import end as end_empty_h
        paid= end_empty_h(db,Path(os.environ['P1_C4C_RECEIVER']),rid,worker,
              hspace['live_lifecycle']['c4e_active_scope'],adapter,store,recovery,legal,e1,new,
              client,tenant,case,hspace['live_lifecycle'],h0,cfg)
        save(Path(output)/'C4E_LIVE_OBSERVATIONS.json',paid)
    save(Path(output)/'C4A_LIVE_OBSERVATIONS.json',dict(worker_id=worker,case=case,
        tenant_id=tenant,root_id=rid,proposal_id=candidate['proposal_id'],
        state=decision,source_e1_id=e1id,real_paid_selection=new['selected'],
        real_validation=new['validated'],paid_discriminator_seq=discriminator['http_sequence'],
        selected_checkpoint_id=cp,alternative_checkpoint_id=legal[1],
        two_new_prepared_e2=len(issues),issued_new_e2=2 if decision=='WINNER' else 0,
        outside_origin_seq=candidate['outside_origin_http_seq'],outside_origin_result=outside_truth))
    print('R070C4A_LIVE='+rid+'/'+worker+'/'+decision,flush=True)
