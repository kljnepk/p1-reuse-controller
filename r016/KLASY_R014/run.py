"""Run the combined acceptance on one release, keep raw local evidence and repeat the parent workloads."""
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
sys.path.insert(0,str(HERE))
from design import CODE,E,ROOT,SPEC_SHA,check,digest,encoded
from evidence_r014 import verify
from cached_reply import verify_cached,PROTOCOL_SHA as SUPPLEMENT_SHA
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from progress_r007b import Progress,atomic
from host_r007b import host_identity

RELEASE='P1_KLASY_R014';PARENT='P1_WARTOSC_R013'
PARENT_ZIP='P1_WARTOSC_R013_WYNIK_20261121T233335Z_a83dff88ea.zip'
NATIVE_SHA='1c96b0c1388a5386716cbcd08166504dd980dd894076caeb6b5e968adae49dcb'
NATIVE_JSON='13480f0c98c1f780882b7c23d137c99a43dc51b030fb3d83c4b451c2a6ce5e11'
PACKAGE_SHA='55fb340b9b78bd1038782fbe442e36f4b6a151333b41eb17bfb5d08fa6dc5393'
MANIFEST_SHA='e04b4f9ca23269c6ed08cdb4e8f803a2f1a1222194f29525bbe3066db1cf1c63'
CLAIMS_SHA='283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e'
SCENARIOS=('ordinary','mirror_held','before')
PHASES=SCENARIOS+('odpowiedz','bramy','punkty','regresja_R013')

def stamp(data):
    return digest(encoded(data).encode('utf-8'))

def inherited():
    path=E/PARENT_ZIP
    check(digest(path.read_bytes())==NATIVE_SHA,'suma ZIP iMaca R013')
    with ZipFile(path) as z:
        check(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'kompletność odbioru')
        raw=z.read('WYNIK_NATYWNY.json');receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
    data=json.loads(raw)
    check(receipt['native_sha256']==NATIVE_JSON==digest(raw) and data['environment']['host']=='Darwin' and
          data['environment']==receipt['environment'] and receipt['active_files']==666 and receipt['release']==data['release']==PARENT
          and receipt['package_sha256']==PACKAGE_SHA,'pochodzenie wyniku R013')
    check(digest((CODE/'AS_FILED_SOURCE_C6L.txt').read_bytes())==CLAIMS_SHA,'tekst zastrzeżeń')
    return raw

def restore_parent(folder):
    backup=E/'R013';raw=(backup/'MANIFEST.json').read_bytes()
    check(digest(raw)==MANIFEST_SHA,'źródłowy manifest R013');folder.mkdir()
    for name,expected in json.loads(raw)['files'].items():
        source=backup/name
        if not source.is_file():
            source=ROOT/name
        data=source.read_bytes();check(digest(data)==expected,'odtworzenie R013 '+name)
        dest=folder/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
    (folder/'MANIFEST.json').write_bytes(raw)

def previous_record(observed,old):
    check(observed['release']==old['release']==PARENT and observed['phases']==old['phases'] and
          observed['summary']==old['summary'] and len(old['phases'])==11,'regresja względem fizycznego przebiegu R013')
    return dict(phase_sha256={k:stamp(v) for k,v in observed['phases'].items()},summary=observed['summary'])

def portable(name,data):
    if name in SCENARIOS or name=='odpowiedz':
        check(stamp(data['evidence'])==data['evidence_sha256'],'integralność lokalnego śladu '+name)
        expected=verify_cached(data['evidence']) if name=='odpowiedz' else verify(name,data['evidence'])
        check(data['portable']==expected,'wynik z fizycznego śladu '+name)
        return data['portable']
    return data

def phase_check(name,data,refs,old):
    check(stamp(portable(name,data))==refs[name],'wzorzec wykonania '+name)
    if name=='regresja_R013':
        check(data==previous_record(old,old),'wszystkie wcześniejsze próby R013')
    elif name=='punkty':
        check(data['prior_models']==8 and data['after_models']==4 and set(data['votes'])=={'ALLOW','DENY'} and
              data['effects_at_disagreement']==0 and data['new_children']==data['old_children_revoked']==2,'wymiana rodziny')
    elif name=='bramy':
        check(data['shared']['duplicate_deliveries']==data['shared']['new_calls_to_republish']==0 and
              data['migration']['byte_identical'] and data['real_sigkills']==3,'lokalna trwałość i migracja')

def summary(phases):
    a,b,c=[phases[n]['portable'] for n in SCENARIOS]
    return dict(profiles={n:phases[n]['portable'] for n in SCENARIOS},
                sampled_requests=a['requests']+b['requests'],sampled_correct=a['correct']+b['correct'],
                healthy_early=a['healthy_before_during_after']+b['healthy_before_during_after'],
                healthy_during_repairs=sum(int(v['healthy_during']) for v in (a,b)),
                sampled_initial_wrong=a['initial_wrong']+b['initial_wrong'],
                sampled_after_wrong=a['after_wrong']+b['after_wrong'],prechecked_initial_wrong=c['initial_wrong'],
                prechecked_after_wrong=c['after_wrong'],target_calls=[v['target_calls'] for v in (a,b,c)],
                cached_client=phases['odpowiedz']['portable'],file_disagreement=phases['punkty'],replayed_r013_phases=len(phases['regresja_R013']['phase_sha256']),
                dedicated_new_sigkills=len(SCENARIOS)+phases['odpowiedz']['portable']['local_sigkills']+phases['bramy']['real_sigkills']+phases['punkty']['clarification_sigkill'],
                dedicated_parent_sigkills=phases['regresja_R013']['summary']['real_sigkills'],
                claims_source_sha256=CLAIMS_SHA,scope='one_host_one_shared_parser_declared_disjoint_selector')

def qualify(record,old):
    refs=json.loads((E/'ODBIOR.json').read_text())
    check(record['release']==RELEASE and record['parent_native_sha256']==NATIVE_SHA and record['parent_package_sha256']==PACKAGE_SHA
          and record['protocol_sha256']==SPEC_SHA and record['supplement_protocol_sha256']==SUPPLEMENT_SHA and set(record['phases'])==set(refs)==set(PHASES),'tożsamość R014')
    for n in PHASES:
        phase_check(n,record['phases'][n],refs,old)
    check(record['summary']==summary(record['phases']),'podsumowanie z dowodów')

def command(script,*args):
    subprocess.run([sys.executable,'-I','-B','-S',str(script),*map(str,args)],check=True)

def run(path,state):
    raw=inherited();old=json.loads(raw);refs=json.loads((E/'ODBIOR.json').read_text())
    prog=Progress(state);phases={}
    with prog.locked(),tempfile.TemporaryDirectory(prefix='p1-r014-odbior-') as td:
        base=Path(td);parent=base/'R013';prior=base/'wynik_z_imaca.json'
        restore_parent(parent);prior.write_bytes(raw)
        command(parent/'WARTOSC_R013/run.py','--sprawdz',prior)
        for name in PHASES:
            prog.phase=name
            data=prog.load('phases',name,lambda v:phase_check(name,v,refs,old))
            if data is not None:
                print('R014_WZNOWIONO='+name,flush=True)
            else:
                print('R014_TEST='+name,flush=True);dest=base/(name+'.json')
                if name in SCENARIOS:
                    command(HERE/'scope_trial.py','--profil',name,'--wynik',dest)
                elif name=='regresja_R013':
                    command(ROOT/'WARTOSC_R013/run.py','--wynik',dest,'--stan',state/'regresja_R013')
                elif name=='odpowiedz':
                    command(HERE/'cached_reply.py','--wynik',dest)
                elif name=='bramy':
                    command(HERE/'gates_r014.py','--rodzic',parent,'--wynik',dest)
                else:
                    command(HERE/'claims.py','--wynik',dest)
                data=json.loads(dest.read_text())
                if name=='regresja_R013':
                    data=previous_record(data,old)
                phase_check(name,data,refs,old);prog.save('phases',name,data)
            phases[name]=data
        result=dict(release=RELEASE,environment=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version),kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),host_identity=host_identity(),
                    parent_native_sha256=NATIVE_SHA,parent_package_sha256=PACKAGE_SHA,protocol_sha256=SPEC_SHA,supplement_protocol_sha256=SUPPLEMENT_SHA,phases=phases,summary=summary(phases))
        qualify(result,old);atomic(path,result)

if __name__=='__main__':
    p=argparse.ArgumentParser();mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--wynik',type=Path);mode.add_argument('--sprawdz',type=Path);p.add_argument('--stan',type=Path)
    a=p.parse_args()
    if a.sprawdz:
        qualify(json.loads(a.sprawdz.read_text()),json.loads(inherited()))
    else:
        check(a.stan is not None,'katalog postępu');run(a.wynik,a.stan)
