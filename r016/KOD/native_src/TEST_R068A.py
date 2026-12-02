"""R068A: offline and paid REAL loopback delayed-reference integration test.

No historical benchmark runs. The loopback test bootstraps new empty P1 model
and stops once it has two EARLY cases on the same learned class. References
run through genuine independent normalize/context/prepare/origin services.
"""
from __future__ import annotations
import argparse, importlib, json, sys, tempfile, traceback, sqlite3
from pathlib import Path
HERE = Path(__file__).resolve().parent
FROZEN = HERE / 'frozen'
sys.path[:0] = [str(HERE), str(FROZEN)]
from WORKLOAD_R062A import canon, make, arm_protocol, RAW
from COMMON_R064A import save


def offline_tests():
    import ast
    src=(HERE/'DELAYED_R068A.py').read_text(encoding='utf-8')
    ast.parse(src)
    for required in ('EARLY_WAS_FALSIFIED','LATE_REFERENCE_ALREADY_REQUESTED',
                     'CLASS_REVISION_OR_STATE_CHANGED','NO_LEGAL_REAL_E1_CHECKPOINT',
                     'NOT_A_FULL_REAL_REFERENCE','NOT_A_COMPATIBLE_REFERENCE_CONTEXT',
                     'MISMATCH_QUARANTINED','PENDING_LATE_REFERENCE',
                     'previously_issued_error','REFERENCE_ID_NON_SEMANTIC_NOT_CERTIFIED'):
        assert required in src, required
    from WORKER_R067B import transform
    frozen=(FROZEN/'RUN_R062A.py').read_text()
    assert transform(frozen,'OPT').count('_R067_INSTALL') == 0
    assert transform(frozen,'EARLY').count('_R067_INSTALL') == 1
    print('R068A_OFFLINE_STRUCTURE=PASS; 12 CHECKS', flush=True)
    return 12


def integration(out: Path, max_requests=192, scenario='positive'):
    from WORKLOAD_R062A import protocol
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    state_install(rt)
    early_install(rt)
    old, new=late_install(rt)
    assert hasattr(new,'verify_delayed') and not hasattr(old,'verify_delayed')
    task=make()['tasks'][0];p=arm_protocol(task,protocol())
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    running=[];svc=client=store=None;observed=[]
    try:
        cfg=rt.Configuration(p)
        svc=rt.Services(cfg,out/'ORIGIN_CERTIFICATES.jsonl')
        def origin_fn(payload):
            if scenario == 'refusal' and '::R068A_REAL_REFERENCE' in payload['request']['request_id']:
                raise rt.c.Refusal('R068A_SIMULATED_ORIGIN_REFUSAL')
            return svc.origin(payload)
        running=[rt.b.start_service(k,fn) for k,fn in (
            ('normalize',svc.normalize),('context',svc.context),
            ('prepare',svc.prepare),('opaque_origin',origin_fn))]
        ep=rt.b.WorkflowEndpoints(*(s.url for s in running))
        client=rt.c.WireClient(out/'RAW_HTTP.jsonl',p['resources']['http_per_arm'])
        store=rt.c.Store(out/'authority.sqlite')
        adapter=rt.Adapter(cfg=cfg,endpoints=ep,client=client,store=store)
        engine=rt.Controller(store,adapter,p,replay='CHECKPOINT')
        engine.bootstrap(task['id'],'adaptive_single',task['id'])
        from RUN_R062A import audit_choice
        byclass={};chosen=[]
        for i,coords in enumerate(task['requests'][:max_requests]):
            r=cfg.request(task['id'],task['id']+'-R'+str(i),coords)
            initial=store.branch_state(task['id']+('/ALLOW_FAMILY' if r['balance']>=r['amount'] else ''))=='INITIAL'
            result=engine.handle(r,audit=(audit_choice(r['request_id'],i) or initial),learn=True)
            e=store.get('executions',r['request_id'])
            if e.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT':
                chosen.append(e['id'])
                byclass.setdefault(e['route']['class_id'], []).append(e['id'])
            if (scenario == 'positive' and any(len(x)>=2 for x in byclass.values())) or (scenario == 'refusal' and chosen):break
        else:raise AssertionError('NO_REQUIRED_EARLY_CASES')
        classid = (next(k for k,v in byclass.items() if len(v)>=2) if scenario == 'positive'
                   else next(iter(byclass)))
        first=byclass[classid][0]
        second=byclass[classid][1] if scenario=='positive' else None
        before=store.get('executions',first)
        cp_before=list(before['checkpoint_ids'])
        before_ref=len(client.wire)
        def must_refuse(call,marker):
            try: call()
            except rt.c.Refusal as e:
                assert marker in str(e), str(e)
            else:raise AssertionError('EXPECTED_REFUSAL:'+marker)
        if scenario=='refusal':
            must_refuse(lambda:engine.verify_delayed(first),'HTTP_NON_200')
            assert store.get('classes',classid)['status']=='QUARANTINED_LATE_REFERENCE_FAILURE'
            assert engine._review(first)['status']=='FAILED_CLOSED'
            assert not engine._early_route(before['routing_view'])
            assert store.get('executions',first)==before
            assert store.conn.execute('SELECT COUNT(*) FROM p1_executions WHERE id=?',
                                      (first+'::R068A_REAL_REFERENCE',)).fetchone()[0]==0
            print('R068A_REAL_HTTP_REFUSAL_FAIL_CLOSED=PASS',flush=True)
            save(out/'R068A_REVIEW.json',dict(status='PASS_EXPECTED_REAL_HTTP_REFUSAL_FAIL_CLOSED',
                 first=first,original_cp=cp_before,review=engine._review(first)['status'],
                 original_early_execution_unchanged=True))
            store.export_events(out/'EVENTS.jsonl')
            return 0
        # Refuse config drift before any new reference or evidence is written.
        original_pin=engine._cfg_pin
        engine._cfg_pin='EXPLICIT_BAD_PIN'
        must_refuse(lambda:engine.verify_delayed(first),'QUALIFIED_CONFIGURATION_CHANGED')
        engine._cfg_pin=original_pin
        assert engine._review(first) is None and len(client.wire)==before_ref
        outcome=engine.verify_delayed(first)
        assert outcome['status']=='VERIFIED_MATCH' and not outcome['changed_family'],outcome
        after=store.get('executions',first)
        assert after==before and after['checkpoint_ids']==cp_before
        assert [q['service'] for q in client.wire[before_ref:]]==[
            'normalize','context','prepare','opaque_origin']
        ref=store.get('executions',outcome['reference_id'])
        assert ref['source_kind']=='REAL_ORIGIN' and len(ref['checkpoint_ids'])==3
        assert ref['origin_http_seq']==len(client.wire)
        assert all(ref['request'][n]==before['request'][n] for n in RAW)
        assert all(ref['request'][n]==before['request'][n] for n in
                   ('tenant_id','node_version','execution_context'))
        assert ref['request']['request_id']!=before['request']['request_id']
        assert store.get('classes',classid)['status']=='ACTIVE'
        assert engine._review(first)['status']=='VERIFIED_MATCH'
        must_refuse(lambda:engine.verify_delayed(first),'LATE_REFERENCE_ALREADY_REQUESTED')
        must_refuse(lambda:engine.verify_delayed(second),'CLASS_REVISION_OR_STATE_CHANGED')
        assert engine._review(second) is None
        # Fresh remaining request, if any, with unchanged route revision.
        print('R068A_LATE_REAL_POSITIVE=PASS; tested_requests='+str(i+1)+
              '; early_reuses='+str(len(chosen))+'; distinct_ref_http=4',flush=True)
        # Independent physical certificate check. Controller never receives it.
        from REFERENCE_R062A import verify,graph,maxflow
        receipts=[json.loads(x) for x in (out/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines() if x]
        witness=next(v for v in receipts if v['receipt']==client.wire[-1]['response']['receipt_id'])
        actual_graph=graph(task['spec'],[ref['request'][n] for n in RAW])
        truth_flow=verify(actual_graph,witness)
        assert truth_flow==maxflow(actual_graph)
        assert ('ALLOW' if truth_flow>=ref['request']['amount'] else 'DENY')==ref['result']
        assert witness['graph_sha256']==ref['prepared']['graph_sha256']
        print('R068A_CERT_INDEPENDENT=PASS; matching_flow_and_origin',flush=True)
        # Negative: a still-pending review cannot be used as an ACTIVE route.
        # Simulate a crash-safe pending marker on a different new EARLY request
        # without invoking any HTTP; class is disabled, not reopened automatically.
        pending_cls=store.get('classes',classid)
        with store.tx():
            pending_cls['status']='PENDING_LATE_REFERENCE'
            pending_cls['revision']+=1
            store.put('classes',classid,pending_cls)
        assert store.get('classes',classid)['status']!='ACTIVE'
        assert not engine._early_route(before['routing_view'])
        print('R068A_CRASH_PENDING_FAIL_CLOSED=PASS',flush=True)
        save(out/'R068A_REVIEW.json',dict(status='PASS_LIMITED_DELAYED_POSITIVE_AND_FAIL_CLOSED',
             requests_processed=i+1,early_count=len(chosen),first_verified=first,
             stale_rejected=second,independent_reference=ref['id'],
             original_early_cp=cp_before,reference_cp=ref['checkpoint_ids'],
             new_http=4,origin_result=ref['result'],
             certified_maxflow=truth_flow,scope='TESTED_POSITIVE_REFERENCE; NO_REAL_MISMATCH_CYCLE'))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        return 0
    except Exception:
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


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--out',type=Path)
    ap.add_argument('--offline-only',action='store_true')
    ap.add_argument('--scenario',choices=('positive','refusal'),default='positive')
    args=ap.parse_args()
    offline_tests()
    if not args.offline_only:
        if args.out is None:ap.error('--out is required')
        raise SystemExit(integration(args.out,scenario=args.scenario))
