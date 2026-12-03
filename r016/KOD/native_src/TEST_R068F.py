"""Three preregistered physical loopback trials: two true multi-point boxes and
one deliberately nonrectangular cross. The learner never imports the oracle.
No claimed performance superiority; exact origin is still the admission gate.
"""
from __future__ import annotations
import argparse,importlib,json,traceback,hashlib,os
from pathlib import Path
HERE=Path(__file__).resolve().parent
import sys
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from WORKLOAD_R062A import make,arm_protocol,protocol,canon,RAW,network,sha
from COMMON_R064A import save
from OPAQUE_ORACLE_R068F import POLICIES,SEEDS,HELDOUT,fingerprint,pinned_protocol,held,physical_origin

# SHA of heldout definition must match the committed package; computed before HTTP.
def freeze(case):
    obj=dict(case=case,seed=list(SEEDS[case]),heldout=[list(x) for x in HELDOUT[case]])
    return hashlib.sha256(canon(obj).encode('utf-8')).hexdigest()

def run(out:Path,case:str):
    policy=POLICIES[case]
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as i0
    from EARLY_R067B import install as i1
    from DELAYED_R068A import install as i2
    from RECOVER_R068C import install as i3
    from GUARD_R068D import install as i4
    from MULTIREGION_R068E import install as i5
    from MULTIREGION_R068F import install as i6
    for f in (i0,i1,i2,i3,i4,i5,i6):f(rt)
    work=make()
    tenant=os.environ.get('P1_C3C_TENANT')
    assert tenant in ('MESH_1','MESH_2'),'R070C3C_UNPINNED_TENANT'
    task=dict(work['tasks'][0])
    task['id']=tenant
    # Two distinct, deterministically generated real topologies, same work size.
    # Matching raw coordinates make cross-tenant proof/context reuse an adversarial case.
    if tenant=='MESH_2':
        task['seed']=620203
        task['spec']=network(620203,task['layers'],task['width'])
        task['spec_sha256']=sha(task['spec'])
    assert task['spec_sha256']==sha(task['spec']) and task['requests']==work['tasks'][0]['requests']
    p=pinned_protocol(arm_protocol(task,protocol()),policy)
    # Package-defined challenge, policy and heldout commitment exists before services start.
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    save(out/'ORACLE_POLICY.json',policy)
    save(out/'ORACLE_COMMITMENT.json',dict(policy_sha256=fingerprint(policy),
         version=p['version'],side_effect_signature=p['side_effect_signature'],
         generation_before_http=True,heldout_sha256=freeze(case),
         scope='PREREGISTERED_SYNTHETIC_NO_UNKNOWN_REGION_CERTIFICATE'))
    running=[];svc=client=store=None
    try:
        cfg=rt.Configuration(p)
        svc=rt.Services(cfg,out/'ORIGIN_CERTIFICATES.jsonl')
        running=[rt.b.start_service(k,fn) for k,fn in
            (('normalize',svc.normalize),('context',svc.context),
             ('prepare',svc.prepare),('opaque_origin',lambda payload:physical_origin(svc,payload,policy)))]
        endpoints=rt.b.WorkflowEndpoints(*(s.url for s in running))
        client=rt.c.WireClient(out/'RAW_HTTP.jsonl',p['resources']['http_per_arm'])
        store=rt.c.Store(out/'authority.sqlite')
        adapter=rt.Adapter(cfg=cfg,endpoints=endpoints,client=client,store=store)
        engine=rt.Controller(store,adapter,p,replay='CHECKPOINT')
        engine.bootstrap(task['id'],'adaptive_single',task['id'])
        from RUN_R062A import audit_choice
        target=None
        for i,coords in enumerate(task['requests']):
            req=cfg.request(task['id'],task['id']+'-R'+str(i),coords)
            initial=store.branch_state(task['id']+('/ALLOW_FAMILY'
                if req['balance']>=req['amount'] else ''))=='INITIAL'
            engine.handle(req,audit=(audit_choice(req['request_id'],i) or initial),learn=True)
            exe=store.get('executions',req['request_id'])
            if held(req,policy) and req['request_id']==task['id']+'-R10':
                assert exe.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT' and exe['result']=='ALLOW'
                target=exe;break
        assert target,'R068F_NO_ORIGINAL_E2_REUSE'
        late=engine.verify_delayed(target['id'])
        assert late['status']=='MISMATCH_QUARANTINED' and late['repair']['status']=='OFF_EMPTY_H'
        orig=engine.recover_exception(target['id'])
        assert orig['status']=='ACTIVE_VALIDATED'
        prior=engine._recovery_row(target['id'])
        center=SEEDS[case]
        previous={tuple(x['request'][k] for k in RAW) for x in
                  prior['selection']+prior['validation']}
        assert center not in previous,'R068F_CHALLENGE_LEAKED_OLD_EVIDENCE'
        # Challenge coordinates were preregistered in the test-side package, never offered to learner.
        cseed=cfg.request(task['id'],task['id']+'::R068F_CHALLENGE_'+case,list(center))
        reply=engine.handle(cseed,audit=False,learn=False)
        se=store.get('executions',cseed['request_id'])
        assert reply['bypassed'] is False and se['source_kind']=='REAL_ORIGIN'
        assert se['result']==('ALLOW' if case=='HOLE_BOX_12' else 'DENY')
        new=engine.recover_multi_region(cseed['request_id'],target['id'])
        expected_shape='HOLE' if case=='HOLE_BOX_12' else 'ISLAND'
        expected_bounds={'balance':[54,55],'credit':[23,24],'amount':[29,31]} if expected_shape=='HOLE' \
                         else {'balance':[62,64],'credit':[21,23],'amount':[29,31]}
        expected_volume=12 if expected_shape=='HOLE' else 27
        assert new['status']=='ACTIVE_VALIDATED' and new['hypothesis']['shape']==expected_shape
        assert new['hypothesis']['patch_bounds']==expected_bounds,(new['hypothesis']['patch_bounds'],expected_bounds)
        assert new['hypothesis']['patch_volume']==expected_volume
        row=engine._e_row(cseed['request_id'])
        branch=store.get('branches',prior['branch'])
        assert branch['state']=='ACTIVE' and branch['r068e_language']['status']=='VALIDATED_FINITE_POINTS'
        assert len(new['children'])==3 and len(row['validation'])>=8
        assert store.get('executions',target['id'])['result']=='ALLOW'
        # Paid E2 and paid old witness must still be safely reusable.
        known=cfg.request(task['id'],task['id']+'::R068F_WITNESSED_'+case,list(center))
        ans=engine.handle(known,audit=False,learn=True)
        assert ans['bypassed'] and ans['primary_result']==se['result']
        old_known=next(v['request'] for v in prior['validation'] if v['truth']=='DENY' and
            all(orig['bounds'][k][0]<=v['request'][k]<=orig['bounds'][k][1]
                for k in ('balance','credit','amount')) and
            tuple(v['request'][k] for k in RAW)!=center)
        own=cfg.request(task['id'],task['id']+'::R068F_PRESERVED_'+case,[old_known[k] for k in RAW])
        assert engine.handle(own,audit=False,learn=True)['bypassed'],'LOST_EARLIER_PROOF'
        # Three independent guard negatives on the known paid point, before heldouts.
        chosen=next(store.get('classes',name) for name in new['children']
                    if rt.c.b.eval_relation(store.get('classes',name)['predicate'],known))
        route=dict(route='REUSE',class_id=chosen['class_id'],branch=chosen['branch'],
            class_revision=chosen['revision'],generation=chosen['generation'],
            source_execution_id=chosen['source_execution_id'],result=chosen['stored_result'])
        assert engine._r068d_allowed(route,known)
        assert not engine._r068d_allowed(dict(route,class_revision=route['class_revision']+1),known)
        assert not engine._r068d_allowed(route,dict(known,node_version='UNPINNED'))
        conn=store.conn
        try:
            conn.execute('BEGIN')
            changed=json.loads(canon(row));changed['seed']['result']='ALLOW' if se['result']=='DENY' else 'DENY'
            conn.execute('UPDATE p1_r068e_recoveries SET data_json=? WHERE id=?',
                         (canon(changed),cseed['request_id']))
            assert not engine._r068d_allowed(route,known),'FORGED_EVIDENCE_ACCEPTED'
        finally:conn.execute('ROLLBACK')
        assert engine._r068d_allowed(route,known)
        paid=previous|{center}|{tuple(e['request'][k] for k in RAW)
                   for e in row['selection']+row['validation']}
        heldout=[];hypothesis_errors=0;real_errors=0
        for j,coords in enumerate(HELDOUT[case],1):
            assert coords not in paid,'R068F_HELDOUT_LEAKED_TO_PAID_TRAIN_OR_VALIDATION:'+str(coords)
            uid=task['id']+'::R068F_HELDOUT_'+case+'_'+str(j)
            probe=cfg.request(task['id'],uid,list(coords))
            cl_ids=row['activated_children']
            matches=[store.get('classes',k) for k in cl_ids if
                     rt.c.b.eval_relation(store.get('classes',k)['predicate'],probe)]
            assert len(matches)<=1,'AMBIGUOUS_HYPOTHESIS'
            hlabel=matches[0]['stored_result'] if matches else None
            expected='DENY' if held(probe,policy) else 'ALLOW'
            reply=engine.handle(probe,audit=False,learn=False)
            obs=store.get('executions',uid)
            assert reply['bypassed'] is False and obs['source_kind']=='REAL_ORIGIN'
            assert obs['result']==expected and obs['origin_http_seq']
            if obs['result']!=expected:real_errors+=1
            if hlabel is not None and hlabel!=obs['result']:hypothesis_errors+=1
            heldout.append(dict(id=uid,coordinates=list(coords),origin_http_seq=obs['origin_http_seq'],
                 expected=expected,actual=obs['result'],hypothesis_prediction=hlabel,
                 mismatch=(hlabel is not None and hlabel!=obs['result'])))
        cx=list(store.conn.execute('SELECT id,data_json FROM p1_r068f_counterexamples'))
        branch_final=store.get('branches',prior['branch'])
        if case=='CROSS_ISLAND':
            assert len(cx)==1 and hypothesis_errors>=1
            assert branch_final['state']=='OFF_R068F_COUNTEREXAMPLE'
            assert all(store.get('classes',key)['status']=='QUARANTINED_R068F_COUNTEREXAMPLE'
                       for key in row['activated_children'])
            # After quarantine even a formerly paid point MUST return to origin.
            again=cfg.request(task['id'],task['id']+'::R068F_AFTER_QUARANTINE',list(center))
            ret=engine.handle(again,audit=False,learn=False)
            assert ret['bypassed'] is False
            again_ex=store.get('executions',again['request_id'])
            assert again_ex['source_kind']=='REAL_ORIGIN'
        else:
            assert len(cx)==0 and hypothesis_errors==0 and branch_final['state']=='ACTIVE'
        assert real_errors==0
        # R070C3B: transparent, versioned research hook; no preissue delivery.
        from LIVE_R070C4C import propose_competing_repair
        propose_competing_repair(store, adapter, cfg, client, engine, case, cseed, se, new, center, out)
        save(out/'R068F_REVIEW.json',dict(case=case,policy_sha256=fingerprint(policy),
             heldout_commitment=freeze(case),prior_recovery=target['id'],
             new_e2_real=se['id'],source_e1=new['original_e1'],legal_cp=new['cp'],
             hypothesis_at_promotion=new['hypothesis'],paid_selection=new['selected'],
             validation=new['validated'],patch_volume=expected_volume,heldout=heldout,
             wrong_issued=real_errors,hypothesis_errors=hypothesis_errors,
             branch_state_final=branch_final['state'],counterexample_count=len(cx),
             counterexample_id=cx[0][0] if cx else None,original_wrong_issue_preserved=True,
             witnessed_reuse=known['request_id'],prior_paid_reuse=own['request_id'],
             after_quarantine=task['id']+'::R068F_AFTER_QUARANTINE' if case=='CROSS_ISLAND' else None,
             caution='FINITE_BOX_DISCOVERY_NOT_CERTIFICATION; ZERO_UNSEEN_H_REUSE; NO_SPEED_BENCHMARK'))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        print('R068F_CASE='+case+'; SHAPE='+expected_shape+'; PATCH_VOLUME='+str(expected_volume)+
              '; PAID_SELECTION='+str(new['selected'])+'; VALIDATION='+str(new['validated'])+
              '; HELDOUT='+str(len(heldout))+'; HYPOTHESIS_ERRORS='+str(hypothesis_errors)+
              '; QUARANTINED='+str(len(cx))+'; WRONG_ISSUED='+str(real_errors),flush=True)
        return 0
    except BaseException:
        (out/'ERROR.txt').write_text(traceback.format_exc(),encoding='utf-8')
        traceback.print_exc()
        raise
    finally:
        if store:
            try:store.conn.execute('PRAGMA wal_checkpoint(TRUNCATE)');store.close()
            except Exception:pass
        if client:
            try:client.close()
            except Exception:pass
        for s in reversed(running):
            try:s.close()
            except Exception:pass
        if svc:
            try:svc.close()
            except Exception:pass

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--case',required=True,choices=sorted(POLICIES))
    a=p.parse_args();raise SystemExit(run(a.out,a.case))
