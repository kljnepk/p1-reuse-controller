"""Adversarial R068D: fixed hole or second exception against R068C H.
Policy is server only, controller still reads only real loopback HTTP.
"""
from __future__ import annotations
import argparse, importlib, json, pathlib, sys, traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from WORKLOAD_R062A import make,arm_protocol,protocol,canon,RAW
from COMMON_R064A import save
from OPAQUE_ORACLE_R068D import CHALLENGES,fingerprint,pinned_protocol,held,physical_origin
from RECOVER_R068C import box_match


def run(out:Path,case:str):
    policy=CHALLENGES[case]
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    from RECOVER_R068C import install as recover_install
    state_install(rt);early_install(rt);late_install(rt);recover_install(rt)
    work=make();task=work['tasks'][0];p=pinned_protocol(arm_protocol(task,protocol()),policy)
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    save(out/'ORACLE_POLICY.json',policy)
    save(out/'ORACLE_COMMITMENT.json',dict(policy_sha256=fingerprint(policy),
         version=p['version'],side_effect_signature=p['side_effect_signature'],
         scope='CONTRIVED_FIXED_SYNTHETIC_ORACLE; H_FAMILY_NOT_SUPPLIED_TO_LEARNER',
         generation_before_http=True))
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
        target=None;processed=0
        for i,coords in enumerate(task['requests']):
            req=cfg.request(task['id'],task['id']+'-R'+str(i),coords)
            initial=store.branch_state(task['id']+('/ALLOW_FAMILY'
                if req['balance']>=req['amount'] else ''))=='INITIAL'
            engine.handle(req,audit=(audit_choice(req['request_id'],i) or initial),learn=True)
            e=store.get('executions',req['request_id']);processed=i+1
            if held(req,policy) and req['request_id']=='MESH_1-R10':
                assert e.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT' and e['result']=='ALLOW'
                target=e;break
        assert target is not None,'NO_TARGET'
        old=store.get('executions',target['id']);old_cp=old['checkpoint_ids'][:]
        late=engine.verify_delayed(target['id'])
        assert late['status']=='MISMATCH_QUARANTINED' and late['repair']['status']=='OFF_EMPTY_H'
        assert store.get('branches',old['route']['branch'])['state']=='OFF_EMPTY_H'
        print('R068C_R068B_CONTRADICTION=PASS; SOURCE_E1='+old['route']['source_execution_id'],flush=True)
        outcome=engine.recover_exception(target['id'])
        assert outcome['status']=='ACTIVE_VALIDATED',outcome
        review=engine._recovery_row(target['id'])
        assert review['status']=='ACTIVE_VALIDATED'
        assert store.get('branches',old['route']['branch'])['state']=='ACTIVE'
        assert store.get('executions',target['id'])==old and old_cp==old['checkpoint_ids']
        assert len(outcome['children'])==3
        for child in outcome['children']:
            assert store.get('classes',child)['status']=='ACTIVE'
        # Challenge point frozen in policy BEFORE any HTTP.
        coords=(50,20,30,True) if case=='SINGLE_HOLE' else (62,22,30,True)
        seen={tuple(r['request'][k] for k in RAW) for r in review['selection']+review['validation']}
        assert coords not in seen,'CHALLENGE_POINT_ALREADY_USED_IN_TRAINING'
        req=cfg.request(task['id'],task['id']+'::R068D_'+case,list(coords))
        res=engine.handle(req,audit=False,learn=True)
        before=store.get('executions',req['request_id'])
        followup=engine.verify_delayed(req['request_id'])
        after=store.get('executions',req['request_id'])
        assert before==after,'PREVIOUSLY_ISSUED_ANSWER_WAS_REWRITTEN'
        assert followup['status']=='MISMATCH_QUARANTINED',followup
        branch=store.get('branches',target['route']['branch'])
        assert branch['state']=='OFF_R068C_NEW_CONTRADICTION',branch['state']
        assert not any(cl['status']=='ACTIVE' for cl in store.all('classes') if cl['branch']==branch['id'])
        if case=='SINGLE_HOLE':
            assert res['bypassed'] and before['result']=='DENY' and followup['truth']=='ALLOW',(res,followup)
        else:
            assert res['bypassed'] and before['result']=='ALLOW' and followup['truth']=='DENY',(res,followup)
        save(out/'R068D_REVIEW.json',dict(
            case=case,policy_sha256=fingerprint(policy),
            challenge_coordinates={k:req[k] for k in RAW},
            challenge_in_paid_training=False,
            original_recovery_status=outcome['status'],
            early_issued=before['result'],early_class=before['route']['class_id'],
            late_truth=followup['truth'],late_reference=followup['reference_id'],
            later_branch_state=branch['state'],
            actual_error_issued=True,
            original_e1=old['route']['source_execution_id'],
            old_error_persisted=True,
            conclusion='R068C_FINITE_VALIDATION_NOT_A_PROOF_FOR_ADVERSARIAL_SHAPES'))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        print('R068D_COUNTEREXAMPLE=PASS; CASE='+case+'; BOUNDS='+str(outcome['bounds'])+'; VOL='+str(outcome['volume'])+
              '; PAID_SELECTION='+str(outcome['selection'])+'; INDEPENDENT_VALIDATION='+
              str(outcome['validation'])+'; ISSUED_ERROR_PRESERVED=TRUE; LATE_CONTRADICTION=PASS',flush=True)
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
        for service in reversed(running):
            try:service.close()
            except Exception:pass
        if svc:
            try:svc.close()
            except Exception:pass

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--case',choices=sorted(CHALLENGES),required=True)
    args=parser.parse_args();raise SystemExit(run(args.out,args.case))
