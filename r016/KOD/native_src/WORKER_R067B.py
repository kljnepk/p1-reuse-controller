#!/usr/bin/env python3
"""One cold R064A OPT or R067B EARLY arm; never loads historical execution state."""
from __future__ import annotations
import argparse, importlib, sys, time, ast
from pathlib import Path
HERE=Path(__file__).resolve().parent; FROZEN=HERE/'frozen'
sys.path.insert(0,str(HERE))
from COMMON_R064A import sha,save,need
from WORKER_R064A import transform as r064_transform


def transform(src,kind):
    changed=r064_transform(src)
    if kind=='EARLY':
        anchor='    _R064_INSTALL(rt)\n'
        need(changed.count(anchor)==1,'R067_PATCH_ANCHOR_NOT_UNIQUE')
        changed=changed.replace(anchor,anchor+'    _R067_INSTALL(rt)\n')
        # Removal of the sole EXTRA call must recreate exact R064A OPT source.
        need(changed.replace('    _R067_INSTALL(rt)\n','')==r064_transform(src),
             'UNDECLARED_R067_CHANGE')
    need(kind in ('OPT','EARLY'),'UNKNOWN_KIND')
    return changed


def run(out,task,kind):
    need(task in (0,1) and kind in ('OPT','EARLY'),'UNDECLARED_ARM')
    sys.path.insert(0,str(FROZEN))
    runner=importlib.import_module('RUN_R062A')
    source=(FROZEN/'RUN_R062A.py').read_text(encoding='utf-8')
    changed=transform(source,kind)
    captured={}
    def install_r064(rt):
        from STATE_READ_R064A import install
        orig,opt=install(rt)
        captured['optimized_store']=opt
        captured['store_methods_inherited']=all(getattr(opt,n) is getattr(orig,n) for n in (
            'get','all','put','tx','emit','snapshot','add_checkpoint','get_checkpoint',
            'checkpoints_for_request','close'))
    def install_r067(rt):
        from EARLY_R067B import install
        oa,oc,a,ctl=install(rt)
        captured['adapter_class']=a;captured['controller_class']=ctl
        captured['original_adapter']=oa;captured['original_controller']=oc
    runner.__dict__['_R064_INSTALL']=install_r064
    if kind=='EARLY':runner.__dict__['_R067_INSTALL']=install_r067
    exec(compile(changed,str(FROZEN/'RUN_R062A.py'),'exec'),runner.__dict__)
    started=time.monotonic();rc=2
    try:rc=runner.arm_run(out,task,'P1_SINGLE')
    finally:
        if out.is_dir():
            store_cls=captured.get('optimized_store')
            store_inst=getattr(store_cls,'last_instance',None)
            stats=(dict(store_inst.state_read_stats) if store_inst is not None else None)
            # Initial Controller state not tracked across worker -> infer from DB evidence offline.
            save(out/'WORKER_META_R067B.json',dict(kind=kind,task_index=task,returncode=rc,
                 worker_seconds=time.monotonic()-started,original_runner_sha256=sha(source.encode()),
                 active_runner_sha256=sha(changed.encode()),r064_state_read=stats,
                 r064_core_store_methods_inherited=captured.get('store_methods_inherited'),
                 r067_only_declared_extra_call=(kind=='EARLY'),profiler_enabled=False,
                 cold_initial_state=True))
    print('R067B_ARM='+str(task+1)+'/'+kind+'; STATUS='+('COMPLETE' if rc==0 else 'PARTIAL'),flush=True)
    return rc

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--task',type=int,required=True);p.add_argument('--kind',choices=('OPT','EARLY'),required=True)
    a=p.parse_args();raise SystemExit(run(a.out,a.task,a.kind))
