"""Outside the timed series, count every reconstruction regardless of its call site."""
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import OLD_HARNESS,canonical,check,digest,requests,workdir,workers

def instrument(code,work):
    sys.path.insert(0,str(code))
    import OUTCOMES_C81 as outcome
    import CONTROLLER_C81 as runtime
    from client import serve
    reads={'existing':0,'client':0,'initial_builds':0,'inside_stored':0}
    old_by_id={rid:0 for rid,_ in requests()}
    inside_lookup=False
    in_stored=False
    old_get=runtime.Controller.result
    old_build=outcome.build
    old_stored=outcome.stored
    def result(self,ident):
        nonlocal inside_lookup
        inside_lookup=True
        try:
            return old_get(self,ident)
        finally:
            inside_lookup=False
    def build(db,row):
        reads['inside_stored' if in_stored else 'initial_builds']+=1
        return old_build(db,row)
    def stored(db,row):
        nonlocal in_stored
        checked='client' if inside_lookup else 'existing'
        reads[checked]+=1
        if checked=='existing':
            old_by_id[row['id']]+=1
        in_stored=True
        try:
            return old_stored(db,row)
        finally:
            in_stored=False
    runtime.Controller.result=result
    runtime.build=outcome.build=build
    runtime.stored=outcome.stored=stored
    serve(code,work,'P1','all_stops')
    check(reads['client']+reads['existing']==reads['inside_stored'],'count all underlying rebuilds')
    (work/'counts.json').write_text(canonical(dict(reads,old_by_id=old_by_id)))

def count_both(base,codes,oracle,inventory,parent):
    from audit import audit
    proof={}
    for tag in ('R006','R007'):
        code=codes[tag]
        work=base/('count-'+tag)
        cfg,job=workdir(work,'all_stops')
        print('R007 odrębne zliczanie odbudowy dowodów '+tag,flush=True)
        with workers(code,work,cfg['schema'],job):
            with (work/'counter.log').open('wb') as log:
                p=subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'count_work.py'),str(code),str(work)],
                                 stdout=log,stderr=subprocess.STDOUT,timeout=1800)
            if p.returncode:
                raise RuntimeError((work/'counter.log').read_text()[-2800:])
        record,_,trace=audit(work,'P1','all_stops',oracle,inventory)
        check(record==parent['semantics']['P1'] and trace==parent['traces']['P1'],'unchanged trace with counter')
        result=json.loads((work/'counts.json').read_text())
        check(result['initial_builds']==result['client']==55,'all first publications and client reads audited')
        check(result['existing']==sum(result['old_by_id'].values())==(1485 if tag=='R006' else 0),'old-result recount')
        proof[tag]=result
    return proof

if __name__=='__main__':
    instrument(Path(sys.argv[1]),Path(sys.argv[2]))
