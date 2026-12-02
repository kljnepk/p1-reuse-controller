"""Run the acceptance on the installed, hash-pinned R016 with separate evidence per host."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import uuid
from zipfile import ZipFile, ZIP_DEFLATED

from raport import ROWS,render
from sciezka import need
import sciezka
import proby

PACKAGE='49f4083d855186d46a9bcf41736dd37e2dea0816cb1a5615ccb699c3588b1dd0'
MANIFEST='b5cf5fecaa47166a779abef695ecea61b86020e3adbe84423eeeeed2cd396f83'
MAC_ZIP='04e158507f45a79c63c1d5129289d9305a270019afec1111c866449bf68695ab'
MAC_JSON='755501e02b09a680eea84c561e41754de9a1b03c252f8126b5628f4474203202'
CLAIMS='283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e'
PHASES=('sciezka','ordinary','odpowiedz','pliki','proby','punkty')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return json.loads(path.read_bytes())

def encoded(data):
    return (json.dumps(data,sort_keys=True,ensure_ascii=False,indent=2)+'\n').encode('utf-8')

def runpy(script,*args):
    subprocess.run([sys.executable,'-I','-B','-S',str(script),*map(str,args)],check=True)

def identity(root):
    manifest=root/'MANIFEST.json'
    need(sha(manifest.read_bytes())==MANIFEST and sha((root/'P1_DLA_PROGRAMISTY.zip').read_bytes())==PACKAGE,'wydanie R016')
    files=read(manifest)['files']
    for name,pin in files.items():
        p=root/name
        need(p.is_file() and not p.is_symlink() and sha(p.read_bytes())==pin,'zmieniony plik '+name)
    for sub in {name.split('/')[0] for name in files if '/' in name}:
        unknown=[p for p in (root/sub).rglob('*.py') if p.relative_to(root).as_posix() not in files]
        need(not unknown,'dodatkowy kod w '+sub)
    core=sum(k.startswith('KOD/') for k in files)
    need(core==671 and sha((root/'KOD/AS_FILED_SOURCE_C6L.txt').read_bytes())==CLAIMS,'kod i zastrzeżenia')
    return dict(manifest_files=len(files),core_files=core,claims_sha256=CLAIMS,package_sha256=PACKAGE,manifest_sha256=MANIFEST)

def validate_mac(root,source,tmp):
    need(sha(source.read_bytes())==MAC_ZIP,'ZIP R016 z iMaca')
    with ZipFile(source) as z:
        need(sorted(z.namelist())==['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json'] and z.testzip() is None,'kompletność ZIP R016')
        raw=z.read('WYNIK_NATYWNY.json');rec=json.loads(z.read('ODBIOR_NATYWNY.json'))
    native=json.loads(raw)
    need(sha(raw)==MAC_JSON==rec['native_sha256'] and rec['environment']==native['environment']
         and native['environment']['host']=='Darwin' and rec['release']==native['release']=='P1_ODCZYT_R016'
         and rec['package_sha256']==PACKAGE and rec['active_files']==671,'pochodzenie R016')
    path=tmp/'mac.json';path.write_bytes(raw)
    runpy(root/'POMIAR_R016/run.py','--sprawdz',path)
    return native['summary']

def phase(root,scripts,temp,name):
    dest=temp/(name+'.json')
    if name in ('sciezka','proby'):
        runpy(scripts/(name+'.py'),root,dest)
    elif name=='ordinary':
        runpy(root/'KLASY_R014/scope_trial.py','--profil',name,'--wynik',dest)
    elif name=='pliki':
        runpy(root/'RDZEN_R010/regresja_r010.py','--profil','pliki','--wynik',dest)
    else:
        script='claims.py' if name=='punkty' else 'cached_reply.py'
        runpy(root/'KLASY_R014'/script,'--wynik',dest)
    return read(dest)

def assess(root,rows):
    sys.path.insert(0,str(root/'KLASY_R014'))
    from evidence_r014 import verify as verify_classes
    from cached_reply import verify_cached
    from design import digest,encoded as canonical
    out={}
    for name in PHASES:
        data=rows[name]
        if name in ('sciezka','proby'):
            module=sciezka if name=='sciezka' else proby
            out[name]=module.verify(data['evidence'])
            need(out[name]==data['summary'],'przeliczenie '+name)
        elif name in ('ordinary','odpowiedz'):
            ev=data['evidence']
            need(digest(canonical(ev).encode())==data['evidence_sha256'],'ślad '+name)
            obs=verify_classes('ordinary',ev) if name=='ordinary' else verify_cached(ev)
            ref=read(root/'POMIARY/KLASY_R014/LINUX'/(name+'.json'))['portable']
            need(obs==data['portable']==ref,'zaobserwowane zachowanie '+name)
            out[name]=obs
        else:
            rel='RDZEN_R010' if name=='pliki' else 'KLASY_R014'
            need(data==read(root/'POMIARY'/rel/'LINUX'/(name+'.json')),'wynik fizyczny '+name)
            out[name]=data
    return out

def write_file(path,data):
    path.parent.mkdir(exist_ok=True,parents=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        tmp=Path(stream.name)
        try:
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True);raise
    try:
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)

@contextmanager
def lock(path,mode):
    with path.open('a+b') as handle:
        fcntl.flock(handle,mode)
        yield

def record(ident,metrics,mac):
    need(set(metrics)==set(PHASES) and {int(row[0].split()[0]) for row in ROWS}==set(range(1,16)),'kompletność')
    return dict(audit='P1_R017_AUDYT_1-15',runtime='P1_ODCZYT_R016',environment=dict(system=platform.system(),arch=platform.machine(),
                python=platform.python_version()),identity=ident,mac_r016_zip_sha256=MAC_ZIP,mac_r016_summary=mac,
                phases=metrics,coverage=[dict(point=n,source=source,witness=w) for n,source,w in ROWS])

def archive(path,files):
    with ZipFile(path,'w',ZIP_DEFLATED) as z:
        for n,data in files.items(): z.writestr(n,data)
        z.writestr('SHA256.json',encoded({n:sha(data) for n,data in files.items()}))
    with ZipFile(path) as z:
        need(z.testzip() is None and all(sha(z.read(n))==pin for n,pin in json.loads(z.read('SHA256.json')).items()),'wynikowy ZIP')

def native(project,scripts,bundle,source):
    dev=project/'dla_programisty';active=dev/'AKTUALNE'
    need(active.is_dir(),'brak projektu R016')
    (project/'audyty').mkdir(exist_ok=True)
    with lock(dev/'.p1-aktualizacja.lock',fcntl.LOCK_SH),lock(project/'audyty/.p1-r017.lock',fcntl.LOCK_EX),tempfile.TemporaryDirectory(prefix='p1-r017-') as td:
        tmp=Path(td);root=active.resolve();ident=identity(root)
        previous=read(root/'ODBIOR_NATYWNY.json')
        evidence=root/'WYNIK_NATYWNY.json'
        need(previous['package_sha256']==PACKAGE and previous['native_sha256']==sha(evidence.read_bytes())
             and previous['release']=='P1_ODCZYT_R016','aktywny odbiór R016')
        runpy(root/'POMIAR_R016/run.py','--sprawdz',evidence)
        mac=validate_mac(root,source,tmp)
        rows={}
        for n in PHASES:
            print('R017_TEST='+n,flush=True)
            rows[n]=phase(root,scripts,tmp,n)
        result=record(ident,assess(root,rows),mac)
        md=render(result).encode('utf-8')
        files={'RAPORT.md':md,'WYNIK_R017.json':encoded(result),'R016_IMAC.zip':source.read_bytes(),
               'ZASTRZEZENIA_1-15.txt':(root/'KOD/AS_FILED_SOURCE_C6L.txt').read_bytes()}
        for n,data in rows.items():files['SLADY/'+n+'.json']=encoded(data)
        for n in ('audyt.py','sciezka.py','proby.py','raport.py'):files['KOD_AUDYTU/'+n]=(scripts/n).read_bytes()
        zp=tmp/'wynik.zip';archive(zp,files)
        need(active.resolve()==root and identity(root)==ident,'zmiana wersji podczas audytu')
        unique=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:10]
        out=project/'do_odeslania'/('P1_R017_AUDYT_WYNIK_'+unique+'.zip')
        data=zp.read_bytes()
        write_file(project/'narzedzia/P1_R017_AUDYT_1-15.pyz',bundle.read_bytes())
        write_file(out,data)
        write_file(dev/'audyty/P1_R017_AUDYT_1-15_WYNIK.zip',data)
        write_file(project/'audyty/P1_R017_AUDYT_1-15.md',md)
    print('R017_PUNKTY=15/15_W_ZAKRESIE_TESTOW\nP1_WERSJA_KODU=P1_ODCZYT_R016\nPACZKA_SHA256='+PACKAGE)
    print('R017_RAPORT='+str(project/'audyty/P1_R017_AUDYT_1-15.md')+'\nP1_WYNIK='+str(out),flush=True)
    if sys.platform=='darwin':
        subprocess.run(['/usr/bin/open','-R',str(out)],check=False)
