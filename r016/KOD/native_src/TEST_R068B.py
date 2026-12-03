"""R068B deterministic targeted contradictory real loopback oracle experiment.

Outputs a truthfully limited conclusion: contradictory reference and fail-closed
H exhaustion; no claim of a successful full repair. Uses no HTTP outside loopback.
"""
from __future__ import annotations
import argparse, hashlib, importlib, json, sys, traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from WORKLOAD_R062A import make,arm_protocol,protocol,canon,RAW
from COMMON_R064A import save
from OPAQUE_ORACLE_R068B import POLICY, fingerprint, pin_protocol, held, physical_origin


def run(out:Path):
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    state_install(rt);early_install(rt);late_install(rt)
    work=make();task=work['tasks'][0];p=pin_protocol(arm_protocol(task,protocol()))
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    save(out/'ORACLE_POLICY.json',POLICY)
    save(out/'ORACLE_COMMITMENT.json',dict(policy_sha256=fingerprint(),
        version=p['version'],side_effect_signature=p['side_effect_signature'],
        scope='CONTRIVED_FIXED_ORACLE_CONTRADICTION; NOT_EXTERNAL_INDEPENDENT_DATA',
        generation_before_http=True))
    running=[];svc=client=store=None
    try:
        cfg=rt.Configuration(p)
        svc=rt.Services(cfg,out/'ORIGIN_CERTIFICATES.jsonl')
        running=[rt.b.start_service(k,fn) for k,fn in (
            ('normalize',svc.normalize),('context',svc.context),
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
            initial=(store.branch_state(task['id']+('/ALLOW_FAMILY'
                if req['balance']>=req['amount'] else ''))=='INITIAL')
            engine.handle(req,audit=(audit_choice(req['request_id'],i) or initial),learn=True)
            execution=store.get('executions',req['request_id']);processed=i+1
            if held(req):
                assert execution.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT',(
                    'POLICY_COUNTEREXAMPLE_NOT_EARLY',i,execution.get('execution_kind'))
                assert execution['result']=='ALLOW','SELECTED_EARLY_NOT_ALLOW'
                target=execution;break
        assert target is not None,'NO_FROZEN_HOLDOUT_COUNTEREXAMPLE_IN_STREAM'
        pre=store.get('executions',target['id'])
        old_cp=pre['checkpoint_ids'][:];old_route=pre['route'];wire_before=len(client.wire)
        old_class=store.get('classes',old_route['class_id']);branch=store.get('branches',old_route['branch'])
        assert old_class['generation']>0 and branch['state']=='ACTIVE'
        assert not any(held(w['payload']['request']) for w in client.wire
                       if w['service']=='opaque_origin'),'HOLDOUT_ALREADY_REVEALED_DURING_TRAINING'
        source=store.get('executions',old_route['source_execution_id'])
        assert source['source_kind']=='REAL_ORIGIN' and len(source['checkpoint_ids'])==3
        outcome=engine.verify_delayed(target['id'])
        review=engine._review(target['id']);after=store.get('executions',target['id'])
        refs=client.wire[wire_before:]
        assert [x['service'] for x in refs]==['normalize','context','prepare','opaque_origin'],refs
        assert refs[-1]['response']['result']=='DENY' and outcome['truth']=='DENY',outcome
        assert outcome['status']=='MISMATCH_QUARANTINED' and outcome['previously_issued_error'],outcome
        assert review['reference_http_seq']==refs[-1]['seq']
        assert before_equal(pre,after) and old_cp==after['checkpoint_ids'],'ORIGINAL_EARLY_REWRITTEN'
        assert len(after['checkpoint_ids'])==2 and 'prepared' not in after
        reference=store.get('executions',outcome['reference_id'])
        assert len(reference['checkpoint_ids'])==3 and set(old_cp).isdisjoint(reference['checkpoint_ids'])
        assert store.get('classes',old_route['class_id'])['status']!='ACTIVE','STALE_CLASS_REACTIVATED'
        live_branch=store.get('branches',old_route['branch'])
        assert live_branch['state']!='ACTIVE','QUARANTINE_WAS_BYPASSED'
        assert not engine._early_route(pre['routing_view']),'WRONG_REUSE_AFTER_CONTRADICTION'
        assert engine._review(target['id'])['status']=='MISMATCH_QUARANTINED'
        try:engine.verify_delayed(target['id'])
        except rt.c.Refusal as exc:assert 'LATE_REFERENCE_ALREADY_REQUESTED' in str(exc)
        else:raise AssertionError('DUPLICATE_REFERENCE_ACCEPTED')
        assert reference['request']['request_id'] != pre['request']['request_id']
        assert all(reference['request'][f]==pre['request'][f] for f in RAW)
        assert reference['request']['node_version']==pre['request']['node_version']
        assert reference['request']['execution_context']==pre['request']['execution_context']
        save(out/'R068B_REVIEW.json',dict(status='PASS_REAL_SYNTHETIC_CONTRADICTION_FAIL_CLOSED',
             scope='TARGETED_FROZEN_SYNTHETIC_ORACLE_NOT_EXTERNAL_BENCHMARK',
             processed_requests=processed,late_execution=target['id'],original_result=pre['result'],
             true_origin_result=reference['result'],source_e1=source['id'],
             source_checkpoint_ids=source['checkpoint_ids'],old_cp=old_cp,
             reference_cp=reference['checkpoint_ids'],reference_id=reference['id'],
             late_wire_seqs=[x['seq'] for x in refs],branch_after=live_branch['state'],
             old_class_status=store.get('classes',old_route['class_id'])['status'],
             repair=outcome.get('repair'),previously_issued_error=True,
             policy_sha256=fingerprint(),no_full_repair_claim=True))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        print('R068B_CONTRADICTION=PASS; TARGET='+target['id']+
              '; ORIGIN=DENY; PRIOR_EARLY=ALLOW; BRANCH='+live_branch['state']+
              '; REPAIR='+str(outcome.get('repair')),flush=True)
        return 0
    except BaseException:
        (out/'ERROR.txt').write_text(traceback.format_exc(),encoding='utf-8')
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

def before_equal(a,b):return canon(a)==canon(b)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args();raise SystemExit(run(args.out))
