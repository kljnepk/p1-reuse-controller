from datetime import datetime,timezone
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
from zipfile import ZIP_DEFLATED,ZipFile
from polityka import verify as policy
from sql_trial import result_metrics,autonomous
from raport import report

ROOT_PIN='49f4083d855186d46a9bcf41736dd37e2dea0816cb1a5615ccb699c3588b1dd0'
MANIFEST='b5cf5fecaa47166a779abef695ecea61b86020e3adbe84423eeeeed2cd396f83'
NAMES=('simple','expanded','polityka','dostep')
def sha(b):return hashlib.sha256(b).hexdigest()
def same(a,b):
    return json.dumps(a,sort_keys=True,ensure_ascii=False)==json.dumps(b,sort_keys=True,ensure_ascii=False)
def check(ok,why):
    if not ok:raise ValueError('R018 '+why)
def encode(v):
    return (json.dumps(v,sort_keys=True,indent=2,ensure_ascii=False)+'\n').encode()
def collect(raw):
    sql={}
    for layout in ('simple','expanded'):
        r=raw[layout];data=r['data'];m=result_metrics(data);c=autonomous(layout)
        check(data['layout']==layout and same(m,r['summary']) and same(c,r['classic_active']),'SQL '+layout)
        check(m['models']==[([1,1 if layout=='simple' else 2,-1],0)] and m['P1_rule']['correct']==m['affine']['correct']==c['heldout']['correct']==198
              and m['exact']['abstain']==198 and m['early']==m['in_scope']==27 and m['wrong_early']==0 and m['initial']==1
              and m['origin_train']==71 and c['queries']==(11 if layout=='simple' else 10),'miary '+layout)
        sql[layout]=dict(summary=m,classic_active=c)
    pol=policy(raw['polityka']['rows'])
    check(same(pol,raw['polityka']['summary']),'tryby')
    wire=raw['polityka']['rows']['zmiana_long/P1_post3'];i=next(i for i,r in enumerate(wire['results']) if r['id']=='q03-long')
    during=[e for e in wire['wire'] if wire['cuts'][i-1]<e['seq']<=wire['cuts'][i]]
    check([(e['path'],e['q']['number']['zeros'],float.fromhex(e['value']['binary64'])) for e in during]==[('/origin',1,94.),('/commit',3,94.)]
          and during[0]['mode']=='GUARD_CANARY','co sprawdzono')
    off=raw['dostep']
    for k in ('DIRECT','P1_before','P1_post3','CACHE_fresh_seen'):
        d=off[k];ok=k=='CACHE_fresh_seen';events=d['wire']
        check(d['available']==ok and d['prior_exact']==d['fresh_executions']==0 and d['after_restore']==94 and d['sends']==int(ok)
              and d['failed_reads']==int(not ok) and d['delivered']==(94. if ok else None),'odcięcie od źródła '+k)
        if k.startswith('P1_'):
            check(any(e[0]=='/origin' and e[1]==409 and e[3]=='GUARD_CANARY' for e in events),'monitor w czasie odmowy')
    return {'sql':sql,'polityka':pol,'dostep':off}

def atomic(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:f.write(data);f.flush();os.fsync(f.fileno())
        except BaseException:tmp.unlink(missing_ok=True);raise
    try:os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)

def snapshot(root):
    pkg=root/'P1_DLA_PROGRAMISTY.zip';m=root/'MANIFEST.json'
    check(sha(pkg.read_bytes())==ROOT_PIN and sha(m.read_bytes())==MANIFEST,'wymagana paczka R016')
    files=json.loads(m.read_bytes())['files']
    for name,h in files.items():
        check(sha((root/name).read_bytes())==h,'źródło '+name)
    return [len(files),sum(name.startswith('KOD/') for name in files)]

def save(project,bundle,folder,repeat):
    dev=project/'dla_programisty';active=dev/'AKTUALNE'
    check(active.is_dir(),'brak zainstalowanej wersji R016')
    with (dev/'.p1-aktualizacja.lock').open('a+b') as lock,tempfile.TemporaryDirectory(prefix='p1-r018-pomiar-') as td:
        fcntl.flock(lock,fcntl.LOCK_SH)
        root=active.resolve();check(snapshot(root)==[2327,671],'manifest R016')
        work=Path(td);raw={}
        for n in NAMES:
            if repeat:
                p=work/(n+'.json')
                if n in ('simple','expanded'):args=['sql_trial.py',root,p,n]
                elif n=='dostep':args=['niedostepnosc.py',root,p]
                else:args=['polityka.py',root,p]
                print('R018_POMIAR='+n,flush=True)
                subprocess.run([sys.executable,'-I','-B','-S',str(folder/args[0]),*map(str,args[1:])],check=True)
            else:p=folder/'LINUX'/(n+'.json')
            raw[n]=json.loads(p.read_bytes())
        sums=collect(raw)
        if repeat:host=platform.system()+' '+platform.machine()+' / Python '+platform.python_version()
        else:
            frozen=json.loads((folder/'WYNIK_LINUX.json').read_bytes())
            check(same(sums,frozen['summary']),'wynik referencyjny')
            host=frozen['host']
        md=report(sums,host).encode()
        if not repeat:check(md==(folder/'RAPORT.md').read_bytes(),'raport referencyjny')
        dest=work/'dane.zip'
        with ZipFile(dest,'w',ZIP_DEFLATED) as z:
            files={'RAPORT.md':md,'WYNIK_R018.json':encode({'host':host,'summary':sums,'runtime_sha256':ROOT_PIN})}
            for n in NAMES:files['SLADY/'+n+'.json']=encode(raw[n])
            for p in folder.glob('*.py'):files['KOD_POMIARU/'+p.name]=p.read_bytes()
            for name,v in files.items():z.writestr(name,v)
            z.writestr('SHA256.json',encode({name:sha(v) for name,v in files.items()}))
        with ZipFile(dest) as z:
            check(z.testzip() is None and all(sha(z.read(n))==h for n,h in json.loads(z.read('SHA256.json')).items()),'ZIP')
        tag='NATYWNY_'+platform.system() if repeat else 'REFERENCJA_LINUX'
        name='P1_R018_'+tag
        ident=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8]
        result=project/'do_odeslania'/(name+'_'+ident+'.zip')
        body=dest.read_bytes()
        atomic(project/'narzedzia/P1_R018_DIAGNOZA.pyz',bundle.read_bytes())
        atomic(result,body)
        atomic(dev/'audyty'/(name+'.zip'),body)
        reportpath=project/'audyty'/(name+'.md')
        atomic(reportpath,md)
        print('R018_HOST_POMIARU='+host+'\nR018_RAPORT='+str(reportpath)+'\nP1_WYNIK='+str(result))
        if sys.platform=='darwin':subprocess.run(['/usr/bin/open','-R',str(result)],check=False)
