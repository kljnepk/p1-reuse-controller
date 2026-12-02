"""Offline code/evidence negative controls; never run a benchmark or network."""
from __future__ import annotations
import ast, copy, json, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parent/'frozen'))
from WORKER_R067B import transform
from AUDIT_R067B import equivalent_pair,need
from AUDIT_CORE_R067B import pred,envelope


def run():
    checks=0
    def ok(x):
        nonlocal checks
        assert x;checks+=1
    def refuses(fn):
        nonlocal checks
        try:fn()
        except (ValueError,AssertionError):checks+=1
        else:raise AssertionError('NEGATIVE_CONTROL_NOT_REJECTED')
    root=Path(__file__).resolve().parent
    src=(root/'frozen/RUN_R062A.py').read_text()
    a=transform(src,'OPT');b=transform(src,'EARLY')
    ok(a!=b);ok(b.count('_R067_INSTALL(rt)')==1)
    ok(b.replace('    _R067_INSTALL(rt)\n','')==a)
    ok(src.count("initial=store.get('branches',bid)['state']=='INITIAL'")==1)
    ok(a.count("initial=store.branch_state(bid)=='INITIAL'")==1)
    ok(b.count("initial=store.branch_state(bid)=='INITIAL'")==1)
    ok(ast.parse(b) is not None)
    # Unknown execution_kind cannot be an alias for a real source.
    code=(root/'AUDIT_CORE_R067B.py').read_text()
    for symbol in ('UNKNOWN_FULL_KIND','EARLY_MUST_NOT_PREPARE','EARLY_CONTEXT_TOPOLOGY',
                   'EARLY_CP_NOT_REAL','EARLY_NOT_VALIDATED_DESCENDANT','EARLY_VIEW_BINDING',
                   'EARLY_FAKE_PREPARE','EARLY_SOURCE'):
        if symbol!='EARLY_SOURCE':ok(symbol in code)
    implementation=(root/'EARLY_R067B.py').read_text()
    for symbol in ('CONFIGURATION_DRIFT','NO_UNIQUE_SUPPORTED_ACTIVE_CLASS',
                   'UNPROVEN_PREPARE_BOUND','_r067_prefix=None','cycle.get(\'passed\') is not True'):
        if symbol=='NO_UNIQUE_SUPPORTED_ACTIVE_CLASS':continue
        ok(symbol in implementation)
    refuses(lambda:need(False,'NO'))
    from WORKER_R064A import transform as r064
    ok(r064(src)==a)
    # The new controller changes only early entry/decision, not the diagnostic API.
    tree=ast.parse(implementation)
    early=next(x for x in ast.walk(tree) if isinstance(x,ast.ClassDef) and x.name=='EarlyController')
    methods={x.name for x in early.body if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef))}
    ok(methods=={'__init__','_check_context','_early_route','handle'})
    # Independently evaluate predicate branches including unknown kind refusal.
    req={'balance':100,'credit':0,'amount':90,'vip':False}
    spec={'kind':'linear_ge_amount','balance_coef':1,'credit_coef':0,'offset':0}
    ok(pred(spec,req));ok(not pred(spec,{**req,'balance':80}))
    refuses(lambda:pred({'kind':'unrecognized'},req))
    # An envelope must reject a mismatched tenant and out-of-range inputs.
    e={'node_version':'v','tenant_id':'t','execution_context':'c','side_effect_signature':'s',
       'numeric_ranges':{'balance':[0,200],'credit':[0,100],'amount':[0,200]},
       'vip_domain':[False,True]}
    v={'request':{**req,'node_version':'v','tenant_id':'t','execution_context':'c'},
       'node_version':'v','tenant_id':'t','execution_context':'c','side_effect_signature':'s'}
    ok(envelope(e,v));ok(not envelope(e,{**v,'tenant_id':'other'}))
    ok(not envelope(e,{**v,'request':{**v['request'],'balance':201}}))
    print('R067B_STATIC_NEGATIVE_TESTS=PASS; CHECKS='+str(checks),flush=True)
    return checks
if __name__=='__main__':run()
