"""Host-bound acceptance of the parser trial and its R011 lineage."""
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
from design import ROOT,EVIDENCE,PANELS,SPEC_SHA,SPEC,must,digest,encoded
from results import summary
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from progress_r007b import Progress,atomic
from host_r007b import host_identity

RELEASE='P1_PARSER_R012'
PARENT_ZIP='P1_RDZEN_R011_WYNIK_20261121T182438Z_56a7bb9b49.zip'
NATIVE_SHA='52ce4d463c812ba6dbc584a8fff5e6a5247bec0e8e2143908c87fe86380b613d'
PACKAGE_SHA='1fac869d12abd574eaadc912897e1f40f7ea9b801c46dc4f89118dcdb917cae5'
MANIFEST_SHA='ac41a21be64139f5b70c956cc3c2aefe59a875e0dc11ef0c514577a6810a609f'

def inherited():
    path=EVIDENCE/PARENT_ZIP
    must(digest(path.read_bytes())==NATIVE_SHA,'native R011 archive')
    with ZipFile(path) as z:
        must(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'R011 archive members')
        native=z.read('WYNIK_NATYWNY.json');receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
    old=json.loads(native)
    must(receipt['release']==old['release']=='P1_RDZEN_R011' and receipt['package_sha256']==PACKAGE_SHA and
         receipt['native_sha256']==digest(native) and receipt['environment']==old['environment'] and
         receipt['environment']['host']=='Darwin','R011 native receipt')
    raw=(EVIDENCE/'R011/MANIFEST.json').read_bytes()
    must(digest(raw)==MANIFEST_SHA,'R011 original manifest')
    files=json.loads(raw)['files']
    active={k:h for k,h in files.items() if k.startswith('KOD/')}
    real={p.relative_to(ROOT).as_posix() for p in (ROOT/'KOD').rglob('*')
          if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc'}
    must(real==set(active) and len(active)==receipt['active_files']==659 and
         all(digest((ROOT/k).read_bytes())==h for k,h in active.items()),'all original R011 core files')
    return native

def phase_check(name,data,refs):
    must(name in PANELS and data['profile']==name and digest(encoded(data).encode())==refs[name],'physical trace '+name)
    must(len(data['results'])==49 and data['training_novelty']==dict(held=48,p1_overlap=0,ddmin_overlap=0) and
         data['training_target']<=SPEC['budget']['training'] and data['total_target']<=SPEC['budget']['whole_panel'] and
         data['dd_training']<=SPEC['budget']['training'] and data['dd_total']<=SPEC['budget']['whole_panel'],'coverage and budget '+name)
    must(data['frozen']['p1']['state']=='ACTIVE' and data['repairs'][0]['stage']=='DONE' and
         data['minimal_reference']==data['minimal_from_p1_observations'] and
         data['minimal_reference']==[data['frozen']['dd']['minimal']],'actual diagnosis '+name)

def qualify(record):
    refs=json.loads((EVIDENCE/'ODBIOR.json').read_text())
    must(record['release']==RELEASE and record['parent_package_sha256']==PACKAGE_SHA and
         record['parent_native_sha256']==NATIVE_SHA and record['protocol_sha256']==SPEC_SHA and
         set(record['phases'])==set(refs)==set(PANELS),'release identity')
    for name in PANELS:
        phase_check(name,record['phases'][name],refs)
    must(record['summary']==summary(record['phases']),'summary from per-request evidence')

def run(path,state):
    parent=inherited()
    refs=json.loads((EVIDENCE/'ODBIOR.json').read_text())
    progress=Progress(state);phases={}
    with progress.locked(),tempfile.TemporaryDirectory(prefix='p1-r012-odbior-') as td:
        base=Path(td);prior=base/'R011_Darwin.json';prior.write_bytes(parent)
        subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'RDZEN_R011/run.py'),'--sprawdz',str(prior)],check=True)
        for name in PANELS:
            progress.phase=name
            data=progress.load('phases',name,lambda v:phase_check(name,v,refs))
            if data is None:
                print('R012_TEST='+name,flush=True)
                dest=base/(name+'.json')
                subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'experiment.py'),'--profil',name,'--wynik',str(dest)],
                               check=True)
                data=json.loads(dest.read_text());phase_check(name,data,refs);progress.save('phases',name,data)
            else:
                print('R012_WZNOWIONO='+name,flush=True)
            phases[name]=data
        record=dict(release=RELEASE,environment=dict(host=platform.system(),arch=platform.machine(),
                    python=platform.python_version(),sqlite=sqlite3.sqlite_version),kernel=platform.release(),
                    interpreter=str(Path(sys.executable).resolve()),host_identity=host_identity(),parent_native_sha256=NATIVE_SHA,
                    parent_package_sha256=PACKAGE_SHA,protocol_sha256=SPEC_SHA,phases=phases,summary=summary(phases))
        qualify(record);atomic(path,record)

if __name__=='__main__':
    p=argparse.ArgumentParser();x=p.add_mutually_exclusive_group(required=True)
    x.add_argument('--wynik',type=Path);x.add_argument('--sprawdz',type=Path)
    p.add_argument('--stan',type=Path);args=p.parse_args()
    if args.sprawdz:
        inherited();qualify(json.loads(args.sprawdz.read_text()))
    else:
        must(args.stan is not None,'checkpoint directory');run(args.wynik,args.stan)
