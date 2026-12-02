"""Run the opt-in R011 trial and the R010 compatibility checks on this host."""
import argparse
import importlib.util
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protokol import ROOT, EVIDENCE, ARMS, SCENARIOS, SPEC_SHA, check, canonical, digest
from wnioski import summary
from rodzic import restore
from domyslny import native as parent_native, PARENT_RESULT, PARENT_ARCHIVE_SHA, PARENT_PACKAGE_SHA
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from host_r007b import host_identity
from progress_r007b import Progress, atomic

RELEASE='P1_RDZEN_R011'
HISTORY=('jedno_pole','dwa_pola','dwa_pola_zakres','stare_postoje','stary_filtr','kontrast','relacja','limit7',
         'nowe_10_12','nowe_13_15','przejscie','pliki','parser')
PHASES=(*SCENARIOS,'bramy',*('r010_'+n for n in HISTORY))


def ref():
    previous=parent_native()
    check(set(previous['phases'])==set(HISTORY),'original acceptance coverage')
    return json.loads((EVIDENCE/'ODBIOR.json').read_text())


def phase_ok(name,data,refs):
    check(name in PHASES and digest(canonical(data).encode())==refs[name],'dane etapu '+name)
    if name in SCENARIOS:
        arms=data['arms']
        check(data['profile']==name and set(arms)==set(ARMS) and data['requests']==22 and
              all(r['verified']==22 for r in arms.values()) and len({r['labels_sha'] for r in arms.values()})==1,
              'three complete and independently checked methods')
        check(arms['R011']['held_read_during_training']==0,'unread holdout before deployment')
    elif name=='bramy':
        check(data['real_sigkills']==3 and data['unobserved_endpoint_refused'] and data['foreign_binding_refused'],'gates')
    else:
        check(data['scenario']==name[5:],'default case identity')


def qualify(record):
    refs=ref()
    check(record['release']==RELEASE and record['protocol_sha256']==SPEC_SHA and
          record['parent_archive_sha256']==PARENT_ARCHIVE_SHA and record['parent_package_sha256']==PARENT_PACKAGE_SHA and
          set(record['phases'])==set(refs)==set(PHASES),'release and complete phases')
    for name in PHASES:
        phase_ok(name,record['phases'][name],refs)
    check(record['summary']==summary(record['phases']),'independent primary totals and threshold replay')
    return record


def older_sources(parent,destination):
    spec=importlib.util.spec_from_file_location('r010_restore_exact_r009',parent/'RDZEN_R010/poprzednie_r010.py')
    loader=importlib.util.module_from_spec(spec);spec.loader.exec_module(loader)
    return loader.restore(destination)


def measure(output,state):
    refs=ref()
    progress=Progress(state)
    results={}
    with progress.locked(),tempfile.TemporaryDirectory(prefix='p1-r011-odbior-') as td:
        base=Path(td);parent=restore(base/'R010',False)
        old_code=older_sources(parent,base/'R009')
        archived=base/'R010_Darwin.json'
        with ZipFile(EVIDENCE/PARENT_RESULT) as z:
            archived.write_bytes(z.read('WYNIK_NATYWNY.json'))
        subprocess.run([sys.executable,'-I','-B','-S',str(parent/'RDZEN_R010/run.py'),'--sprawdz',str(archived)],check=True)
        for name in PHASES:
            progress.phase=name
            result=progress.load('phases',name,lambda x:phase_ok(name,x,refs))
            if result is None:
                print('R011_TEST='+name,flush=True)
                target=base/(name+'.json')
                if name in SCENARIOS:
                    args=['pomiar.py','--rodzic',str(parent/'KOD'),'--profil',name]
                elif name=='bramy':
                    args=['bramy.py','--rodzic',str(parent/'KOD')]
                else:
                    args=['domyslny.py','--rodzic',str(old_code),'--profil',name[5:]]
                subprocess.run([sys.executable,'-I','-B','-S',str(HERE/args[0]),*args[1:],'--wynik',str(target)],check=True)
                result=json.loads(target.read_text());phase_ok(name,result,refs)
                progress.save('phases',name,result)
            else:
                print('R011_WZNOWIONO='+name,flush=True)
            results[name]=result
        env=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version)
        native=dict(release=RELEASE,environment=env,host_identity=host_identity(),kernel=platform.release(),
                    interpreter=str(Path(sys.executable).resolve()),protocol_sha256=SPEC_SHA,
                    parent_package_sha256=PARENT_PACKAGE_SHA,parent_archive_sha256=PARENT_ARCHIVE_SHA,
                    phases=results,summary=summary(results))
        qualify(native);atomic(output,native)


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    choice=ap.add_mutually_exclusive_group(required=True)
    choice.add_argument('--sprawdz',type=Path);choice.add_argument('--wynik',type=Path)
    ap.add_argument('--stan',type=Path)
    a=ap.parse_args()
    if a.sprawdz:
        qualify(json.loads(a.sprawdz.read_text()))
    else:
        check(a.stan is not None,'katalog postępu')
        measure(a.wynik,a.stan)
