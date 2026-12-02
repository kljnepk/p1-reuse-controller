"""Reproduce the full-value acceptance on this host and preserve the exact R012 predecessor."""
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
from design import E,ROOT,SPEC_SHA,check,digest,encoded
from results import PHASES,LEGACY,REGRESSIONS,summary,semantic_check
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from progress_r007b import Progress,atomic
from host_r007b import host_identity

RELEASE='P1_WARTOSC_R013'
PARENT='P1_PARSER_R012'
PARENT_ZIP='P1_PARSER_R012_WYNIK_20261121T224206Z_566f10f645.zip'
NATIVE_SHA='4475f4b51fa1be245b50f2fa6b7ccdfcf4b359c0c633a98225e8ad1654c0ee9e'
PACKAGE_SHA='0acc38c81534076d9cc5c11ef3f9fbf3e5a11e9c833666c2963845f838509a93'
MANIFEST_SHA='61d2a2151724a901ca2328771a27ac27ea9f7acc2ece98b38d6bb5827d30ffa3'

def inherited():
    path=E/PARENT_ZIP
    check(digest(path.read_bytes())==NATIVE_SHA,'ZIP iMaca R012')
    with ZipFile(path) as arc:
        check(arc.testzip() is None and sorted(arc.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'pliki R012')
        native=arc.read('WYNIK_NATYWNY.json');receipt=json.loads(arc.read('ODBIOR_NATYWNY.json'))
    old=json.loads(native)
    check(receipt['native_sha256']==digest(native) and receipt['release']==old['release']==PARENT and
          receipt['environment']==old['environment'] and old['environment']['host']=='Darwin' and
          receipt['package_sha256']==PACKAGE_SHA and receipt['active_files']==659,'odbiór źródłowy R012')
    return native

def restore_parent(folder):
    archived=E/'R012'
    raw=(archived/'MANIFEST.json').read_bytes()
    check(digest(raw)==MANIFEST_SHA,'manifest R012')
    folder.mkdir()
    for name,expected in json.loads(raw)['files'].items():
        src=archived/name
        if not src.is_file():
            src=ROOT/name
        contents=src.read_bytes()
        check(digest(contents)==expected,'oryginał R012 '+name)
        target=folder/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(contents)
    (folder/'MANIFEST.json').write_bytes(raw)

def phase_check(name,data,refs,old):
    check(digest(encoded(data).encode())==refs[name],'ślad wykonania '+name)
    semantic_check(name,data)
    if name in LEGACY:
        check(data==old['phases'][name.removeprefix('legacy_')],'pełna zgodność z iMakiem R012')
    if name in REGRESSIONS:
        prior=ROOT/'POMIARY/RDZEN_R011/P1_RDZEN_R010_WYNIK_20261121T164256Z_c01081ffd6.zip'
        check(digest(prior.read_bytes())=='ea379c8fce271a1b1f95a3e48864139023203f05efb93fdd8e7621c1b3d4cf94','oryginał R010')
        with ZipFile(prior) as archive:
            native=archive.read('WYNIK_NATYWNY.json');receipt=json.loads(archive.read('ODBIOR_NATYWNY.json'))
            check(receipt['environment']['host']=='Darwin' and receipt['native_sha256']==digest(native) and
                  data==json.loads(native)['phases'][name.removeprefix('r010_')],'regresja względem fizycznego iMaca R010')

def qualify(record,old):
    refs=json.loads((E/'ODBIOR.json').read_text())
    check(record['release']==RELEASE and record['parent_package_sha256']==PACKAGE_SHA and
          record['parent_native_sha256']==NATIVE_SHA and record['protocol_sha256']==SPEC_SHA and
          set(record['phases'])==set(refs)==set(PHASES),'tożsamość R013')
    for name in PHASES:
        phase_check(name,record['phases'][name],refs,old)
    check(record['summary']==summary(record['phases']),'podsumowanie z poszczególnych żądań')

def run(path,state):
    native=inherited();old=json.loads(native)
    refs=json.loads((E/'ODBIOR.json').read_text())
    progress=Progress(state);phases={}
    def command(script,*args):
        subprocess.run([sys.executable,'-I','-B','-S',str(script),*map(str,args)],check=True)
    with progress.locked(),tempfile.TemporaryDirectory(prefix='p1-r013-odbior-') as tmp:
        base=Path(tmp);parent=base/'R012';prior=base/'R012_Darwin.json'
        restore_parent(parent);prior.write_bytes(native)
        command(parent/'PARSER_R012/run.py','--sprawdz',prior)
        for name in PHASES:
            progress.phase=name
            data=progress.load('phases',name,lambda v:phase_check(name,v,refs,old))
            if data is None:
                print('R013_TEST='+name,flush=True);dest=base/(name+'.json')
                if name in LEGACY:
                    command(ROOT/'PARSER_R012/experiment.py','--profil',name.removeprefix('legacy_'),'--wynik',dest)
                elif name in REGRESSIONS:
                    command(ROOT/'RDZEN_R010/regresja_r010.py','--profil',name.removeprefix('r010_'),'--wynik',dest)
                elif name=='bramy':
                    command(HERE/'gates.py','--rodzic',parent,'--wynik',dest)
                else:
                    command(HERE/'measure.py','--profil',name,'--wynik',dest)
                data=json.loads(dest.read_text());phase_check(name,data,refs,old);progress.save('phases',name,data)
            else:
                print('R013_WZNOWIONO='+name,flush=True)
            phases[name]=data
        record=dict(release=RELEASE,environment=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version),kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),
                    host_identity=host_identity(),parent_native_sha256=NATIVE_SHA,parent_package_sha256=PACKAGE_SHA,
                    protocol_sha256=SPEC_SHA,phases=phases,summary=summary(phases))
        qualify(record,old);atomic(path,record)

if __name__=='__main__':
    parser=argparse.ArgumentParser();mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--wynik',type=Path);mode.add_argument('--sprawdz',type=Path)
    parser.add_argument('--stan',type=Path);args=parser.parse_args()
    if args.sprawdz:
        qualify(json.loads(args.sprawdz.read_text()),json.loads(inherited()))
    else:
        check(args.stan is not None,'katalog etapów');run(args.wynik,args.stan)
