"""Exercise the persisted planning and payment entry points in the actual R004 and R005 code."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
OLD=ROOT/'POMIARY'/'RDZEN_R004'/'ZRODLA_ROZNICOWE'
IDENT='checkpoint-comparison'


def old_code(folder):
    manifest=json.loads((OLD/'INDEKS.json').read_text())
    if len(manifest)!=650:
        raise ValueError('incomplete R004 source list')
    for name,h in manifest.items():
        patch=OLD/name
        source=patch if patch.is_file() else ROOT/'KOD'/name
        data=source.read_bytes()
        if hashlib.sha256(data).hexdigest()!=h:
            raise ValueError('R004 code mismatch '+name)
        path=folder/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
    return folder


def compare(folder):
    sys.path.insert(0,str(ROOT/'CI_GIT'))
    from run_ci import workers
    # Intentionally local import: both versions receive the exact R004 parser and schema.
    sys.path.insert(0,str(ROOT/'RDZEN_R004'))
    from study_design import contract,coord
    from RUNTIME_C71 import call
    result={}
    original=old_code(folder/'kod_r004')
    point=coord(alias=1,separate=1,negative=1,exponent=1)
    for name,code in [('R004',original),('R005',ROOT/'KOD')]:
        work=folder/('porownanie_'+name);work.mkdir()
        spec=contract('relation')
        (work/'PUBLIC_CONTRACT.json').write_text(json.dumps(spec))
        (work/'INPUT.json').write_text(json.dumps(point))
        def step(action):
            command=[sys.executable,'-I','-B','-S',str(HERE/'proba_poprzednia.py'),str(code),str(work),action]
            p=subprocess.run(command,capture_output=True,text=True,timeout=60)
            if p.returncode:
                raise ValueError(action+' '+p.stderr[-1400:])
            return json.loads(p.stdout)
        with workers(code,work,spec['schema'],{'source':str(ROOT/'RDZEN_R004/vendor/argparse_cpython.py')}) as (ready,tokens):
            before=step('plan')
            call(ready['B'],'/advance',{'token':tokens['B']})
            attempts=[step('pay'),step('pay')]
        with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as db:
            wires=[(r[0],json.loads(r[1])['checkpoint']['id'].rsplit('/',1)[-1]) for r in db.execute(
                "select status,body from wire where path='/origin' order by seq") if json.loads(r[1])['id']==IDENT]
            observations=[json.loads(r[0]) for r in db.execute('select receipt from origins where id=?',(IDENT,))]
        if name=='R004':
            if attempts!=['REFUSED_STALE','REFUSED_STALE'] or wires!=[(409,'CP2'),(409,'CP2')] or observations:
                raise ValueError('R004 comparison drift')
        else:
            if attempts!=['DENY','DENY'] or wires!=[(409,'CP2'),(200,'CP1')] or len(observations)!=1 or observations[0]['replay']['stage']!=1:
                raise ValueError('R005 comparison drift')
        if before!='CP2':
            raise ValueError('unmatched starting state')
        result[name]={'initial_plan':before,'returns':attempts,'target_wire':wires,'physical_observations':len(observations),
                      'arguments':observations[0]['argv'] if observations else None}
    return result


if __name__=='__main__':
    code,work=map(Path,sys.argv[1:3]);sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    c=Controller(code,work)
    try:
        c.init()
        point=json.loads((work/'INPUT.json').read_text())
        if sys.argv[3]=='plan':
            plan=c.j.prepare(IDENT,point,'DELTA_SUBSET')
            out=plan['checkpoint']['id'].rsplit('/',1)[-1]
        else:
            try:
                out=c.paid(IDENT,point,'DELTA_SUBSET')
            except AssertionError as e:
                if '70_HTTP_409' not in str(e) or '70_CHECKPOINT_VERSION_CONTEXT' not in str(e):
                    raise
                out='REFUSED_STALE'
        print(json.dumps(out))
    finally:
        c.close()
