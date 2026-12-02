"""Isolated (no HTTP) tests for the new bounded language and fail-closed guards."""
from __future__ import annotations
import argparse,importlib,json,shutil,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/'frozen')]
from RECOVER_R068C import box_match,box_relation
from AUDIT_R068C import eval_node


def main(root):
    result=json.loads((root/'R068C_REVIEW.json').read_text())
    bounds=result['learned_bounds'];raw=(('balance',range(48,58)),('credit',range(18,28)),('amount',range(27,34)))
    import itertools
    n=0
    for b,c,a,v in itertools.product(*[r for _,r in raw],(False,True)):
        req={'balance':b,'credit':c,'amount':a,'vip':v}
        assert eval_node(box_relation(bounds,True),req)==box_match(req,bounds,True)
        n+=1
    print('R068C_BOUNDED_LANGUAGE_UNIT=PASS; POINTS='+str(n),flush=True)
    rt=importlib.import_module('RUNTIME_R062A')
    from STATE_READ_R064A import install as state_install
    from EARLY_R067B import install as early_install
    from DELAYED_R068A import install as late_install
    from RECOVER_R068C import install as recover_install
    state_install(rt);early_install(rt);late_install(rt);recover_install(rt)
    with tempfile.TemporaryDirectory(prefix='p1_r068c_unit_') as temp:
        base=Path(temp);shutil.copyfile(root/'authority.sqlite',base/'copy.sqlite')
        conf=rt.Configuration(json.loads((root/'PROTOCOL.json').read_text()))
        cl=rt.c.WireClient(base/'DRY_WIRE.jsonl',1600)
        db=rt.c.Store(base/'copy.sqlite')
        ep=rt.b.WorkflowEndpoints(*['http://127.0.0.1:1/'+n for n in ('normalize','context','prepare','opaque_origin')])
        adapter=rt.Adapter(cfg=conf,endpoints=ep,client=cl,store=db)
        engine=rt.Controller(db,adapter,conf.p,replay='CHECKPOINT')
        ident=result['original_late_execution']
        try:
            engine.recover_exception(ident)
        except rt.c.Refusal as exc:
            assert 'RECOVERY_ALREADY_STARTED' in str(exc),exc
        else:raise AssertionError('DUPLICATE_RECOVERY_WAS_ACCEPTED')
        print('R068C_DUPLICATE_RECOVERY=REJECTED',flush=True)
        try:
            engine.verify_delayed(ident)
        except rt.c.Refusal as exc:
            assert 'LATE_REFERENCE_ALREADY_REQUESTED' in str(exc),exc
        else:raise AssertionError('DUPLICATE_LATE_REFERENCE_WAS_ACCEPTED')
        print('R068C_DUPLICATE_FEEDBACK=REJECTED',flush=True)
        original_source=conf.p['side_effect_signature']
        conf.p['side_effect_signature']='mutated-without-pin'
        try:
            e=db.get('executions',result['heldout_new_execution'])
            engine._check_context(e['request'],dict(e['context_binding'],
                  request=e['request'],topology=engine._pin[e['request']['tenant_id']]['topology']))
        except rt.c.Refusal as exc:
            assert 'CONFIGURATION_DRIFT' in str(exc),exc
        else:raise AssertionError('STALE_CONFIG_ACCEPTED')
        conf.p['side_effect_signature']=original_source
        print('R068C_CONTEXT_DRIFT=REJECTED',flush=True)
        # Research-only forced future-mismatch handler: must disable, not invent H.
        before=db.get('branches',result['original_late_execution'].rsplit('-',1)[0]+'/ALLOW_FAMILY')
        assert before['state']=='ACTIVE'
        ref=db.get('executions',result['late_reference_id'])
        outcome=engine.update_family(before['id'],ref,'ISOLATED_NEGATIVE_GUARD_TEST')
        assert outcome['status']=='OFF_R068C_NEW_CONTRADICTION'
        after=db.get('branches',before['id'])
        assert after['state']=='OFF_R068C_NEW_CONTRADICTION'
        assert all(r['status']!='ACTIVE' for r in db.all('classes') if r['branch']==before['id'])
        print('R068C_SUBSEQUENT_MISMATCH_FAIL_CLOSED=PASS',flush=True)
        db.close();cl.close()
    return 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    args=p.parse_args();raise SystemExit(main(args.path))
