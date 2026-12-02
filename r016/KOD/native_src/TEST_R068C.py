"""R068C targeted late contradiction -> paid H extension -> physical validation.

No winning rule enters controller. Oracle policy exists ONLY in the loopback server.
Full R068B core learning and failure retained before new R068C recovery.
"""
from __future__ import annotations
import argparse, importlib, json, pathlib, sys, traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from WORKLOAD_R062A import make,arm_protocol,protocol,canon,RAW
from COMMON_R064A import save
from OPAQUE_ORACLE_R068B import POLICY,fingerprint,pin_protocol,held,physical_origin
from RECOVER_R068C import box_match


def run(out:Path):
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    from RECOVER_R068C import install as recover_install
    state_install(rt);early_install(rt);late_install(rt);recover_install(rt)
    work=make();task=work['tasks'][0];p=pin_protocol(arm_protocol(task,protocol()))
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    save(out/'ORACLE_POLICY.json',POLICY)
    save(out/'ORACLE_COMMITMENT.json',dict(policy_sha256=fingerprint(),
         version=p['version'],side_effect_signature=p['side_effect_signature'],
         scope='CONTRIVED_FIXED_SYNTHETIC_ORACLE; H_FAMILY_NOT_SUPPLIED_TO_LEARNER',
         generation_before_http=True))
    running=[];svc=client=store=None
    try:
        cfg=rt.Configuration(p)
        svc=rt.Services(cfg,out/'ORIGIN_CERTIFICATES.jsonl')
        running=[rt.b.start_service(k,fn) for k,fn in
                 (('normalize',svc.normalize),('context',svc.context),
                  ('prepare',svc.prepare),('opaque_origin',lambda payload:physical_origin(svc,payload)))]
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
            if held(req):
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
        # Select previously unseen interior point. No oracle internals are used.
        seen={tuple(r['request'][k] for k in RAW) for r in review['selection']+review['validation']}
        unseen=None
        bounds=outcome['bounds']
        for balance in range(bounds['balance'][0],bounds['balance'][1]+1):
            for credit in range(bounds['credit'][0],bounds['credit'][1]+1):
                for amount in range(bounds['amount'][0],bounds['amount'][1]+1):
                    key=(balance,credit,amount,old['request']['vip'])
                    if key not in seen and key!=tuple(old['request'][k] for k in RAW):
                        unseen=key;break
                if unseen:break
            if unseen:break
        assert unseen is not None,'NO_UNSEEN_INTERIOR_POINT'
        req=cfg.request(task['id'],task['id']+'::R068C_FRESH_UNSEEN_DENY',list(unseen))
        res=engine.handle(req,audit=False,learn=True)
        assert res['bypassed'] and res['primary_result']=='DENY',res
        newer=store.get('executions',req['request_id'])
        assert newer.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT'
        assert not any(x['service']=='opaque_origin' and x['mode'].startswith(req['request_id'])
                       for x in client.wire),'EARLY_UNSEEN_PAID_ORIGIN_PREMATURELY'
        followup=engine.verify_delayed(req['request_id'])
        assert followup['status']=='VERIFIED_MATCH' and followup['truth']=='DENY',followup
        assert len(newer['checkpoint_ids'])==2 and 'prepared' not in newer
        assert store.get('executions',target['id'])==old
        save(out/'R068C_REVIEW.json',dict(status='PASS_LIMITED_BOUNDED_EXCEPTION_REPAIR',
             scope='ONE_DISCLOSED_SYNTHETIC_AXIS_ALIGNED_ORACLE_NOT_EXTERNAL_BENCHMARK',
             original_late_execution=target['id'],prior_wrong_result=old['result'],
             real_reference_result=late['truth'],previously_issued_error=True,
             original_e1=old['route']['source_execution_id'],original_e1_checkpoint=review['original_e1_checkpoint'],
             old_early_checkpoint_ids=old_cp,late_reference_id=late['reference_id'],
             repaired_cycle=outcome['cycle'],active_children=outcome['children'],
             learned_bounds=bounds,volume=outcome['volume'],
             paid_selection_probe_count=outcome['selection'],
             independent_validation_count=outcome['validation'],
             heldout_new_request={k:req[k] for k in RAW},
             heldout_new_execution=req['request_id'],
             heldout_early_result=res['primary_result'],heldout_late_result=followup['truth'],
             heldout_late_reference=followup['reference_id'],
             origin_commitment_sha256=fingerprint(),
             limitation='LOCAL BOX ASSUMPTION, FINITE VALIDATION, OTHER FUTURE CONTRADICTIONS FAIL CLOSED',
             no_claim_general_completeness=True,not_external_benchmark=True))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        print('R068C_BOUNDED_H=PASS; BOUNDS='+str(bounds)+'; VOL='+str(outcome['volume'])+
              '; PAID_SELECTION='+str(outcome['selection'])+'; INDEPENDENT_VALIDATION='+
              str(outcome['validation'])+'; FRESH_EARLY_DENY=PASS; LATE_VERIFY=PASS',flush=True)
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
    args=parser.parse_args();raise SystemExit(run(args.out))
