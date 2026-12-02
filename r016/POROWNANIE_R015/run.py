"""Host-native paired test and verification of current and preceding native evidence."""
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
from plan_r015 import E,ROOT,RELEASE,PLAN,PROTOCOL_SHA,PARENT_PACKAGE,PARENT_NATIVE,PARENT_JSON,PARENT_RESULT,PARENT_MANIFEST,check,identity,laboratory,sha,stamp,WORLDS
from blocks_r015 import block,check_block
from extra_r015 import SUPPLEMENT_SHA,extras,check_extras
from audit_r015 import summaries
sys.path.insert(0,str(ROOT/'RDZEN_R007'))
from progress_r007b import Progress,atomic
from host_r007b import host_identity

FIXTURE_SHA='9e53b8572c4c0ef40bdbfa8365b87f03b6f547086a7b47783b93c6010e3fd604'

def inherited():
    p=E/PARENT_RESULT
    check(sha(p.read_bytes())==PARENT_NATIVE,'ZIP iMaca R014')
    with ZipFile(p) as z:
        check(z.testzip() is None and sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'],'kompletność ZIP R014')
        raw=z.read('WYNIK_NATYWNY.json');receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
    old=json.loads(raw)
    check(sha(raw)==PARENT_JSON==receipt['native_sha256'] and receipt['package_sha256']==PARENT_PACKAGE and
          old['environment']==receipt['environment'] and old['environment']['host']=='Darwin' and
          receipt['active_files']==671 and receipt['release']==old['release']=='P1_KLASY_R014','pochodzenie R014')
    return raw

def check_sources():
    raw=(E/'R014/MANIFEST.json').read_bytes();check(sha(raw)==PARENT_MANIFEST,'poprzednia wersja')
    for name,h in json.loads(raw)['files'].items():
        saved=E/'R014'/name
        src=saved if saved.is_file() else ROOT/name
        check(sha(src.read_bytes())==h,'oryginał R014 '+name)
    return identity()

def order():
    return [(WORLDS[(i+j)%len(WORLDS)],i) for i in range(PLAN['blocks']) for j in range(len(WORLDS))]

def summary(blocks,extra):
    report=summaries(blocks)
    additional={k:{**{n:v for n,v in row['metrics'].items() if n!='per_request'},'elapsed_ns':row['evidence']['time']['total_ns']}
                for k,row in extra['measurements'].items()}
    return dict(worlds=report,supplement=additional,pauses={k:v['metrics'] for k,v in extra['pauses'].items()},
                blocks=len(blocks),timed_arms=len(blocks)*len(PLAN['methods']),requests_per_arm=24,
                original_parent_phases=7,original_r013_regressions=11)

def qualify(record):
    s=check_sources();raw=inherited()
    check(record['release']==RELEASE and record['parent_package_sha256']==PARENT_PACKAGE and record['parent_native_sha256']==PARENT_NATIVE and
          record['parent_json_sha256']==sha(raw) and record['core_digest']==s and record['fixture_sha256']==FIXTURE_SHA and
          record['protocol_sha256']==PROTOCOL_SHA and record['supplement_protocol_sha256']==SUPPLEMENT_SHA,'tożsamość R015')
    check(len(record['blocks'])==len(order()),'dwanaście bloków')
    for (world,index),data in zip(order(),record['blocks']):
        check_block(data,world,index,FIXTURE_SHA)
    check_extras(record['extra'],FIXTURE_SHA)
    check(record['summary']==summary(record['blocks'],record['extra']),'liczby z dzienników i zegarów')

def run(path,state):
    core=check_sources();prior=inherited();prog=Progress(state);blocks=[]
    with prog.locked(),tempfile.TemporaryDirectory(prefix='p1-r015-odbior-') as td:
        base=Path(td);code=base/'KOD';pin=laboratory(code)
        check(pin==FIXTURE_SHA,'dokładny adapter stanowiska')
        source=base/'R014_Darwin.json';source.write_bytes(prior)
        subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'KLASY_R014/run.py'),'--sprawdz',str(source)],check=True)
        for world,index in order():
            name=world+'_'+str(index);prog.phase=name
            data=prog.load('blocks',name,lambda x:check_block(x,world,index,pin))
            if data is None:
                data=block(code,pin,world,index)
                check_block(data,world,index,pin);prog.save('blocks',name,data)
            else:
                print('R015_WZNOWIONO='+name,flush=True)
            blocks.append(data)
        prog.phase='kolejnosc_i_odswiezanie'
        ex=prog.load('phases','dodatkowe',lambda d:check_extras(d,pin))
        if ex is None:
            ex=extras(code,pin);check_extras(ex,pin);prog.save('phases','dodatkowe',ex)
        record=dict(release=RELEASE,environment=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version),kernel=platform.release(),interpreter=str(Path(sys.executable).resolve()),host_identity=host_identity(),
                    parent_package_sha256=PARENT_PACKAGE,parent_native_sha256=PARENT_NATIVE,parent_json_sha256=PARENT_JSON,core_digest=core,
                    protocol_sha256=PROTOCOL_SHA,supplement_protocol_sha256=SUPPLEMENT_SHA,fixture_sha256=pin,blocks=blocks,extra=ex,summary=summary(blocks,ex))
        qualify(record);atomic(path,record)

if __name__=='__main__':
    ap=argparse.ArgumentParser();mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--wynik',type=Path);mode.add_argument('--sprawdz',type=Path);mode.add_argument('--raport',type=Path)
    ap.add_argument('--stan',type=Path);ap.add_argument('--md',type=Path);a=ap.parse_args()
    if a.wynik:
        check(a.stan is not None,'katalog wznowienia');run(a.wynik,a.stan)
    else:
        result=json.loads((a.raport or a.sprawdz).read_text());qualify(result)
        if a.raport:
            from report_r015 import render
            check(a.md is not None,'ścieżka raportu');a.md.write_text(render(result),encoding='utf-8')
