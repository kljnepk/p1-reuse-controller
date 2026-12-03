"""R068E genuine loopback HTTP/SQLite continuation of R068B->C->D.
Two frozen opaque policies are confined to server and independent test assertions.
Controller never imports OPAQUE_ORACLE_R068D or hardcoded target shape.
"""
from __future__ import annotations
import argparse,importlib,json,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
import sys
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from WORKLOAD_R062A import make,arm_protocol,protocol,canon,RAW
from COMMON_R064A import save
from OPAQUE_ORACLE_R068D import CHALLENGES,fingerprint,pinned_protocol,held,physical_origin

# Preregistered heldout coordinates; not passed to learner.
FROZEN_HELDOUT={case:((53,24,31,True),(54,21,29,True)) for case in CHALLENGES}

def run(out:Path,case:str):
    policy=CHALLENGES[case]
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    from RECOVER_R068C import install as recover_install
    from GUARD_R068D import install as guard_install
    from MULTIREGION_R068E import install as multiregion_install
    for install in (state_install,early_install,late_install,recover_install,guard_install,multiregion_install):install(rt)
    work=make();task=work['tasks'][0]
    p=pinned_protocol(arm_protocol(task,protocol()),policy)
    out.mkdir(parents=True,exist_ok=False)
    save(out/'PROTOCOL.json',p)
    save(out/'ORACLE_POLICY.json',policy)
    save(out/'ORACLE_COMMITMENT.json',dict(policy_sha256=fingerprint(policy),
         version=p['version'],side_effect_signature=p['side_effect_signature'],
         generation_before_http=True,scope='FROZEN_SYNTHETIC_VERSIONED; NO_ORACLE_CODE_IN_LEARNER'))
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
            e=store.get('executions',req['request_id'])
            if held(req,policy) and req['request_id']=='MESH_1-R10':
                assert e.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT' and e['result']=='ALLOW'
                target=e;break
        assert target is not None,'NO_ORIGINAL_TRUE_E2_REUSE'
        late=engine.verify_delayed(target['id'])
        assert late['status']=='MISMATCH_QUARANTINED' and late['repair']['status']=='OFF_EMPTY_H'
        original=engine.recover_exception(target['id'])
        assert original['status']=='ACTIVE_VALIDATED'
        original_row=engine._recovery_row(target['id'])
        # New challenger was fixed before the first HTTP but not offered to H.
        coords=(50,20,30,True) if case=='SINGLE_HOLE' else (62,22,30,True)
        prior=set(tuple(x['request'][k] for k in RAW)
                  for x in original_row['selection']+original_row['validation'])
        assert coords not in prior,'CHALLENGE_LEAKED_INTO_PREVIOUS_TRAIN'
        cseed=cfg.request(task['id'],task['id']+'::R068E_CHALLENGE_'+case,list(coords))
        reply=engine.handle(cseed,audit=False,learn=False)
        se=store.get('executions',cseed['request_id'])
        assert reply['bypassed'] is False and se['source_kind']=='REAL_ORIGIN'
        assert se['result']==('ALLOW' if case=='SINGLE_HOLE' else 'DENY')
        new=engine.recover_multi_region(cseed['request_id'],target['id'])
        assert new['status']=='ACTIVE_VALIDATED' and new['hypothesis']['shape']==(
            'HOLE' if case=='SINGLE_HOLE' else 'ISLAND')
        assert new['hypothesis']['patch_bounds']=={k:[v,v] for k,v in zip(RAW[:3],coords[:3])}
        row=engine._e_row(cseed['request_id'])
        branch=store.get('branches',original_row['branch'])
        assert branch['state']=='ACTIVE' and branch['r068e_language']['status']=='VALIDATED_FINITE_POINTS'
        assert len(new['children'])==3 and len(row['validation'])>=8
        assert all(store.get('classes',id)['status']=='ACTIVE' for id in new['children'])
        assert store.get('executions',target['id'])['result']=='ALLOW', 'OLD_ISSUED_ERROR_WIPED'
        # Exactly paid challenge E2 can now be reused; an UNSEEN request cannot.
        known=cfg.request(task['id'],task['id']+'::R068E_WITNESSED_'+case,list(coords))
        known_ans=engine.handle(known,audit=False,learn=True)
        assert known_ans['bypassed'] and known_ans['primary_result']==se['result'],known_ans
        # Original R068C certified points should remain eligible when consistent.
        old_known=next(v['request'] for v in original_row['validation'] if v['truth']=='DENY' and
                       all(original['bounds'][k][0]<=v['request'][k]<=original['bounds'][k][1]
                           for k in ('balance','credit','amount')) and
                       tuple(v['request'][k] for k in RAW)!=coords)
        own=cfg.request(task['id'],task['id']+'::R068E_PRESERVED_'+case,[old_known[k] for k in RAW])
        assert engine.handle(own,audit=False,learn=True)['bypassed'],'LOST_OLD_WITNESS'
        all_paid=prior|{coords}|set(tuple(e['request'][k] for k in RAW)
                                   for e in row['selection']+row['validation'])
        # Publicly frozen at test construction, but hidden from the learner.
        heldout=[]
        for i,unknown in enumerate(FROZEN_HELDOUT[case],1):
            assert unknown not in all_paid,'R068E_HELDOUT_CONTAMINATED'
            uq=cfg.request(task['id'],task['id']+'::R068E_UNPAID_'+case+'_'+str(i),list(unknown))
            una=engine.handle(uq,audit=False,learn=False)
            unexe=store.get('executions',uq['request_id'])
            assert not una['bypassed'] and unexe['source_kind']=='REAL_ORIGIN'
            assert unexe['result']==('DENY' if held(uq,policy) else 'ALLOW')
            heldout.append(dict(id=uq['request_id'],coordinates=list(unknown),
                                origin_http_seq=unexe['origin_http_seq'],label=unexe['result']))
        # Negative controls apply to guard function, never contaminate immutable artifacts.
        chosen=next(store.get('classes',x) for x in new['children']
                    if rt.c.b.eval_relation(store.get('classes',x)['predicate'],known))
        route=dict(route='REUSE',class_id=chosen['class_id'],branch=chosen['branch'],
                   class_revision=chosen['revision'],generation=chosen['generation'],
                   source_execution_id=chosen['source_execution_id'],result=chosen['stored_result'])
        assert engine._r068d_allowed(route,known)
        wrong_revision=dict(route,class_revision=route['class_revision']+1)
        assert not engine._r068d_allowed(wrong_revision,known)
        fakeversion=dict(known,node_version='UNPINNED')
        assert not engine._r068d_allowed(route,fakeversion)
        conn=store.conn
        try:
            conn.execute('BEGIN')
            tampered=json.loads(canon(row));tampered['seed']['result']='ALLOW' if se['result']=='DENY' else 'DENY'
            conn.execute('UPDATE p1_r068e_recoveries SET data_json=? WHERE id=?',
                         (canon(tampered),cseed['request_id']))
            assert not engine._r068d_allowed(route,known),'DB_TAMPER_ACCEPTED'
        finally:conn.execute('ROLLBACK')
        assert engine._r068d_allowed(route,known),'ROLLBACK_FAILED'
        save(out/'R068E_REVIEW.json',dict(case=case,policy_sha256=fingerprint(policy),
             prior_recovery=target['id'],new_e2_real=se['id'],source_e1=new['original_e1'],
             legal_cp=new['cp'],status=new['status'],hypothesis=new['hypothesis'],
             paid_selection=new['selected'],validation=new['validated'],
             previously_issued_error_preserved=True,early_reused_paid=known['request_id'],
             prior_paid_reused=own['request_id'],unknown_origin_id=heldout[0]['id'],
             unknown_coords=heldout[0]['coordinates'],heldout_results=heldout,negative_controls=3,negative_controls_pass=True,
             wrong_issued_after_guard=0,
             caveat='PAID POINTS ONLY. Region H has no proof for unseen coordinates. No speed benchmark.'))
        store.export_events(out/'EVENTS.jsonl')
        store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        print('R068E_CASE='+case+'; SHAPE='+new['hypothesis']['shape']+
              '; E1_CP='+new['cp']+'; SELECTED='+str(new['selected'])+
              '; VALIDATED='+str(new['validated'])+
              '; PAID_REUSE=PASS; UNSEEN_ORIGIN=PASS; NEGATIVES=3/3; WRONG_ISSUED=0',flush=True)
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
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--case',choices=sorted(CHALLENGES),required=True)
    args=p.parse_args();raise SystemExit(run(args.out,args.case))
