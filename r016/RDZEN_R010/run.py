"""Execute and qualify all native R010 measurements, with per-phase resumption."""
import argparse
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(HERE),str(ROOT/'RDZEN_R007')]
from pomiar import SPEC, PROFILES, EVIDENCE, check, gtfs, canonical, digest
from poprzednie_r010 import restore
from host_r007b import host_identity
from progress_r007b import Progress, atomic

PHASES=(*PROFILES,'przejscie','pliki','parser')
RELEASE='P1_RDZEN_R010'
AUDIT_SHA='788a1f91cf9f36a0eb7cf33fcedcacb3c69c7da7fddbe63670e45912c61c0f01'
PROTOCOL_SHA='1765e7a52533681e638cc50e4adbc8e1c9c4ebfbd0585147a9d65a6ad59bd075'
PARENT_RESULT='P1_RDZEN_R009_WYNIK_20261121T150551Z_ee1d8210b7.zip'
PARENT_RESULT_SHA='1fee78fe541ba7283d90b29ddd123dbd248d29e8fb9d9644aee30d916e415fbc'


def environment():
    return dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version)


def reference():
    check(digest((EVIDENCE/'PROTOKOL.json').read_bytes())==PROTOCOL_SHA,'frozen protocol')
    check(digest((EVIDENCE/'P1_R009_AUDYT_1-15.zip').read_bytes())==AUDIT_SHA,'audited R009 archive')
    with ZipFile(EVIDENCE/'P1_R009_AUDYT_1-15.zip') as z:
        prior=json.loads(z.read('WYNIK_AUDYTU.json'))['identity']
    ref=json.loads((EVIDENCE/'ODBIOR_R009_IMAC.json').read_text())
    native_zip=EVIDENCE/PARENT_RESULT
    check(digest(native_zip.read_bytes())==PARENT_RESULT_SHA,'archive from iMac')
    with ZipFile(native_zip) as z:
        check(json.loads(z.read('ODBIOR_NATYWNY.json'))==ref and
              digest(z.read('WYNIK_NATYWNY.json'))==ref['native_sha256'],'receipt from iMac')
    check(ref['package_sha256']==prior['expected_package_sha256'] and ref['native_sha256']==prior['native_json_sha256']
          and ref['release']=='P1_RDZEN_R009' and ref['environment']['host']=='Darwin','parent native source')
    return json.loads((EVIDENCE/'ODBIOR.json').read_text())


def phase_ok(name,value,ref):
    check(name in PHASES and digest(canonical(value).encode())==ref[name],'zmiana danych etapu '+name)
    if name in PROFILES:
        arms=value['arms'];check(set(arms)==set(SPEC['methods']),'arms')
        check(value['profile']==name and len({r['labels_sha256'] for r in arms.values()})==1 and
              all(r['verified']==value['requests'] for r in arms.values()),'same verified outputs')
        check(arms['R010']['wrong_after']==0 and arms['INDEX']['wrong_initial']==arms['INDEX']['wrong_after']==0,
              'post-repair or direct error')
    elif name=='przejscie':
        check(value['real_sigkills']==6 and value['foreign_binding_refused'],'recovery')
    elif name=='pliki':
        check(value['replacement']['old_revoked_before_new'] and value['active']['model_counts']==[8,4,2,1],'file regression')
    elif name=='parser':
        check(len(value)==3 and all(r['verified']==41 and r['wrong_after']==0 for r in value.values()),'parser regression')


def totals(phases):
    out={}
    for method in SPEC['methods']:
        arms=[phases[n]['arms'][method] for n in PROFILES]
        out[method]={k:sum(r[k] for r in arms) for k in ('verified','wrong_initial','wrong_after','early_correct','early_wrong')}
        out[method]['target']=sum(r['origins']['TARGET'] for r in arms)
    return out


def qualify(value):
    ref=reference()
    check(value['release']==RELEASE and set(value['phases'])==set(PHASES)==set(ref) and
          value['protocol_sha256']==PROTOCOL_SHA and value['audit_sha256']==AUDIT_SHA,'release and phases')
    for n in PHASES:
        phase_ok(n,value['phases'][n],ref)
    a,b=(value['phases'][n] for n in ('nowe_10_12','nowe_13_15'))
    check(a['rank_group']==[10,11,12] and b['rank_group']==[13,14,15] and
          not ({r['trip'] for r in a['catalog']}&{r['trip'] for r in b['catalog']}),'held cohorts')
    check(value['summary']==totals(value['phases']),'totals')
    return value


def measure(path,storage):
    ref=reference()
    progress=Progress(storage)
    results={}
    with progress.locked(),tempfile.TemporaryDirectory(prefix='p1-r010-odbior-') as td:
        base=Path(td);parent=restore(base/'R009')
        for name in PHASES:
            progress.phase=name
            def validate(data):
                phase_ok(name,data,ref)
            result=progress.load('phases',name,validate)
            if result is None:
                print('R010_TEST='+name,flush=True)
                out=base/(name+'.json')
                if name in PROFILES:
                    args=['pomiar.py','--rodzic',str(parent),'--profil',name]
                elif name=='przejscie':
                    args=['przejscie.py','--rodzic',str(parent)]
                else:
                    args=['regresja_r010.py','--profil',name]
                subprocess.run([sys.executable,'-I','-B','-S',str(HERE/args[0]),*args[1:],'--wynik',str(out)],check=True)
                result=json.loads(out.read_text());validate(result);progress.save('phases',name,result)
            else:
                print('R010_WZNOWIONO='+name,flush=True)
            results[name]=result
        native=dict(release=RELEASE,environment=environment(),host_identity=host_identity(),kernel=platform.release(),
                    interpreter=str(Path(sys.executable).resolve()),protocol_sha256=PROTOCOL_SHA,audit_sha256=AUDIT_SHA,
                    phases=results,summary=totals(results))
        qualify(native);atomic(path,native)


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
