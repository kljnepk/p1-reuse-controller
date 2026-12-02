#!/usr/bin/env python3
"""Cold task: frozen baseline or one precisely declared state-read optimisation."""
from __future__ import annotations
import argparse, ast, importlib, sys, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
FROZEN=HERE/'frozen'
sys.path.insert(0,str(HERE))
from COMMON_R064A import sha, save, need


def transform(source):
    anchor='    import RUNTIME_R062A as rt\n'
    old="initial=store.get('branches',bid)['state']=='INITIAL'"
    new="initial=store.branch_state(bid)=='INITIAL'"
    need(source.count(anchor)==source.count(old)==1,'RUNNER_ANCHORS_CHANGED')
    changed=source.replace(anchor,anchor+'    _R064_INSTALL(rt)\n').replace(old,new)
    # Undo just the declared call and field-read replacement. All other AST
    # nodes must be bytecode-input equivalent (ignoring source locations).
    class Undo(ast.NodeTransformer):
        calls=0
        fields=0
        def visit_Expr(self,node):
            call=node.value
            if isinstance(call,ast.Call) and isinstance(call.func,ast.Name) and call.func.id=='_R064_INSTALL':
                self.calls+=1
                need(ast.dump(call,include_attributes=False)==ast.dump(ast.parse('_R064_INSTALL(rt)').body[0].value,include_attributes=False),'WRONG_INSTALL_CALL')
                return None
            return self.generic_visit(node)
        def visit_Call(self,node):
            if isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=='store' and node.func.attr=='branch_state':
                self.fields+=1
                need(ast.dump(node,include_attributes=False)==ast.dump(ast.parse('store.branch_state(bid)').body[0].value,include_attributes=False),'WRONG_STATE_PROJECTION')
                return ast.parse("store.get('branches',bid)['state']").body[0].value
            return self.generic_visit(node)
    u=Undo();restored=u.visit(ast.parse(changed))
    need(u.calls==u.fields==1 and ast.dump(restored,include_attributes=False)==ast.dump(ast.parse(source),include_attributes=False),'UNDECLARED_RUNNER_CHANGE')
    return changed


def run(out,task,version):
    need(task in (0,1) and version in ('BASE','OPT'),'UNDECLARED_ARM')
    sys.path.insert(0,str(FROZEN)); old=importlib.import_module('RUN_R062A')
    source=(FROZEN/'RUN_R062A.py').read_text(encoding='utf-8')
    captured={}
    def hook(rt):
        # Included in the task timer, not a free warmed-up optimiser.
        from STATE_READ_R064A import install
        original, opt=install(rt);captured['store_type']=opt
        captured['inherited_methods']=all(getattr(opt,n) is getattr(original,n) for n in
            ('get','all','put','tx','emit','snapshot','add_checkpoint','get_checkpoint','checkpoints_for_request','close'))
    changed=source
    if version=='OPT':
        changed=transform(source)
        old.__dict__['_R064_INSTALL']=hook
        exec(compile(changed,str(FROZEN/'RUN_R062A.py'),'exec'),old.__dict__)
    started=time.monotonic();rc=2
    try:
        rc=old.arm_run(out,task,'P1_SINGLE')
    finally:
        if out.is_dir():
            typ=captured.get('store_type');inst=getattr(typ,'last_instance',None)
            stats=dict(inst.state_read_stats) if inst is not None else None
            save(out/'WORKER_META_R064A.json',dict(version=version,task_index=task,
                returncode=rc,worker_seconds=time.monotonic()-started,
                original_runner_sha256=sha(source.encode()),active_runner_sha256=sha(changed.encode()),
                ast_only_two_declared_changes=(version=='OPT'),
                core_store_methods_inherited=captured.get('inherited_methods',True),
                state_read=stats,profiler_enabled=False,
                cache_entries=(len(inst._state_cache) if inst else 0),
                cache_characters=(inst._state_chars if inst else 0)))
    print('R064A_ARM='+str(task+1)+'/'+version+'; STATUS='+('COMPLETE' if rc==0 else 'PARTIAL'),flush=True)
    return rc


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--task',type=int,required=True);p.add_argument('--version',choices=('BASE','OPT'),required=True);a=p.parse_args()
    raise SystemExit(run(a.out,a.task,a.version))
