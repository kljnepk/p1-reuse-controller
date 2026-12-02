"""Run today's default controller against the original R010 native per-case evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'RDZEN_R010'))
import pomiar as earlier

PARENT_RESULT='P1_RDZEN_R010_WYNIK_20261121T164256Z_c01081ffd6.zip'
PARENT_ARCHIVE_SHA='ea379c8fce271a1b1f95a3e48864139023203f05efb93fdd8e7621c1b3d4cf94'
PARENT_PACKAGE_SHA='2b1bf674b9e433a98e90210db546829ae3ce68c559bc99b3554da246d8c23f96'


def native():
    path=ROOT/'POMIARY/RDZEN_R011'/PARENT_RESULT
    earlier.check(earlier.digest(path.read_bytes())==PARENT_ARCHIVE_SHA,'archive R010')
    with ZipFile(path) as z:
        raw=z.read('WYNIK_NATYWNY.json');rec=json.loads(z.read('ODBIOR_NATYWNY.json'))
        report=json.loads(raw)
    earlier.check(rec['package_sha256']==PARENT_PACKAGE_SHA and rec['native_sha256']==earlier.digest(raw) and
                  rec['release']==report['release']=='P1_RDZEN_R010' and rec['environment']==report['environment'] and
                  rec['environment']['host']=='Darwin','native lineage')
    return report


def run_case(work,code,name):
    question,cfg,items=earlier.inputs(name)
    cohort=earlier.HELD.get(name,0)
    work.mkdir()
    earlier.gtfs.cohort_code(ROOT/'KOD',code,cohort)
    (work/'PUBLIC_CONTRACT.json').write_text(earlier.canonical(cfg))
    feed=ROOT/'POMIAR_R006/GTFS.zip'
    job=dict(profile='gtfs_R006',question=question,feed=str(feed),folder=str(work/'PRIVATE'))
    with earlier.gtfs.workers(code,work,cfg['schema'],job):
        subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'RDZEN_R010/pomiar.py'),'_client',str(code),str(work),'R010',name],
                       check=True,stdout=subprocess.DEVNULL,timeout=1200)
    calc,inventory=earlier.gtfs.oracle_for_next(feed,cohort) if cohort else earlier.gtfs.audit.read_source(feed)
    with patch.object(earlier.gtfs.audit,'requests',return_value=items):
        sem,_,_=earlier.gtfs.audit.audit(work,'P1',question,calc,inventory)
    early,certs=earlier.early_and_scope(work,sem,'R010')
    ledger=earlier.gtfs.ledger(work,sem,items)
    return dict(verified=sem['verified'],wrong_initial=sum(e[1]=='INITIAL_Y1' for e in sem['wrong_effects']),
                wrong_after=sum(e[1]=='YCHILD' for e in sem['wrong_effects']),wrong_effects=sem['wrong_effects'],
                early_correct=sum(a==b for _,a,b,_,_ in early),early_wrong=sum(a!=b for _,a,b,_,_ in early),
                early=early,origins=sem['origins'],wire=sem['wire'],target_modes=sem['target_modes'],
                labels_sha256=sem['labels_digest'],final_mode=sem['final_mode'],certificates=certs,
                repairs=ledger['repairs'],outcomes=[[r['id'],r['label'],r['status']] for r in sem['results']])


def compare(name,old_code=None):
    reference=native()['phases'][name]
    with tempfile.TemporaryDirectory(prefix='p1-r011-poprzednie-') as td:
        base=Path(td)
        if name in earlier.PROFILES:
            test=run_case(base/'work',base/'kod',name)
            reference=reference['arms']['R010']
        else:
            dest=base/'wynik.json'
            args=(['przejscie.py','--rodzic',str(old_code)] if name=='przejscie' else ['regresja_r010.py','--profil',name])
            subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'RDZEN_R010'/args[0]),*args[1:],'--wynik',str(dest)],check=True)
            test=json.loads(dest.read_text())
    earlier.check(earlier.canonical(test)==earlier.canonical(reference),'parity with archived native R010, '+name)
    return dict(scenario=name,match_darwin_sha=earlier.digest(earlier.canonical(test).encode()))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--profil',required=True);p.add_argument('--rodzic',type=Path)
    p.add_argument('--wynik',type=Path,required=True);a=p.parse_args()
    earlier.gtfs.save(a.wynik,compare(a.profil,a.rodzic))
    print('R011_DOMYSLNY_ZGODNY='+a.profil,flush=True)
