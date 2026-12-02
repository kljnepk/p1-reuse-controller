#!/usr/bin/env python3
"""Create-only install, bounded cold paired tasks, partial-result preservation."""
from __future__ import annotations
import hashlib,io,json,os,platform,shutil,signal,stat,subprocess,sys,tempfile,time,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='R064A_P1_STATE_READ_OPT_20261020_R001'
PREVIOUS='R063A_P1_COST_PROFILE_20261020_R001'
PREV_SHA='a6260bd53a50769da7a09a553a488bbef2ab0167a171dbec7b897c26a6be7a18'
R062='R062A_P1_FULL_CYCLE_COST_20261020_R001'
R062_SHA='c27749f60917f46a9c44e21880e5d8e31f62b5169b4f598f7fd8782ac2a36e8b'

def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)
def save(path,obj):
    with path.open('x',encoding='utf-8') as f:json.dump(obj,f,ensure_ascii=False,indent=2);f.write('\n')
def read_regular(p,limit):
    s=p.lstat();need(stat.S_ISREG(s.st_mode) and 0<s.st_size<=limit,'UNSAFE_FILE:'+str(p));return p.read_bytes()
def safe_dir(p):
    need(p.is_dir() and not p.is_symlink(),'UNSAFE_DIR:'+str(p))
    for a in p.parents:need(not a.is_symlink(),'SYMLINK_PARENT:'+str(a))
def verify(blob,expected,prefix,maxfiles,maxsize):
    need(sha(blob)==expected,'ZIP_SHA256');z=zipfile.ZipFile(io.BytesIO(blob));infos=z.infolist();names=z.namelist()
    need(0<len(names)<=maxfiles and len(names)==len(set(names)),'ZIP_NAMES')
    need(sum(i.file_size for i in infos)<=maxsize,'ZIP_EXPANSION_LIMIT')
    for i in infos:
        p=PurePosixPath(i.filename);mode=(i.external_attr>>16)&0xffff
        need(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and p.as_posix()==i.filename and not i.is_dir() and i.filename.startswith(prefix+'/') and stat.S_IFMT(mode) in (0,stat.S_IFREG),'UNSAFE_ZIP_ENTRY')
    need(z.testzip() is None,'ZIP_CRC');m=json.loads(z.read(prefix+'/MANIFEST_SHA256.json'))
    need(set(names)=={prefix+'/'+n for n in m}|{prefix+'/MANIFEST_SHA256.json'},'MANIFEST_SET')
    for n,r in m.items():
        b=z.read(prefix+'/'+n);need(len(b)==r['bytes'] and sha(b)==r['sha256'],'MANIFEST:'+n)
    return z

def terminate_own(p):
    if p.poll() is not None:return
    try:os.killpg(p.pid,signal.SIGTERM)
    except ProcessLookupError:pass
    try:p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        p.wait(timeout=5)

def supervised(command,limit,log):
    start=time.monotonic();timed=False
    with log.open('xb') as f:
        p=subprocess.Popen(command,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            try:p.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                timed=True;terminate_own(p)
        except BaseException:
            terminate_own(p);raise
    print(log.read_text(errors='replace')[-18000:],end='',flush=True)
    return dict(returncode=p.returncode,timeout=timed,process_seconds=time.monotonic()-start,log=log.name)

def main(package,root,expected):
    need(sys.version_info>=(3,10),'PYTHON_3_10_REQUIRED')
    blob=read_regular(package,3_000_000);z=verify(blob,expected,ID,100,5_000_000)
    safe_dir(root)
    for name in ('eksperymenty','wyniki','do_odeslania','narzedzia'):
        p=root/name
        if not p.exists():p.mkdir()
        safe_dir(p)
    src=root/'eksperymenty'/ID;out=root/'wyniki'/ID;result=root/'do_odeslania'/(ID+'_WYNIKI.zip')
    for p in (src,out,result):need(not p.exists() and not p.is_symlink(),'EXISTING_RUN_DO_NOT_REPEAT:'+str(p))
    prior=verify(read_regular(root/'do_odeslania'/(PREVIOUS+'_WYNIKI.zip'),100_000_000),PREV_SHA,PREVIOUS,300,600_000_000)
    before=verify(read_regular(root/'do_odeslania'/(R062+'_WYNIKI.zip'),100_000_000),R062_SHA,R062,300,650_000_000)
    oldnames=set(json.loads(before.read(R062+'/SOURCE/MANIFEST_SHA256.json')))|{'MANIFEST_SHA256.json'}
    newnames={n[len(ID+'/frozen/'):] for n in z.namelist() if n.startswith(ID+'/frozen/')}
    need(newnames==oldnames,'FROZEN_FILE_SET')
    for n in oldnames:
        a=z.read(ID+'/frozen/'+n)
        need(a==before.read(R062+'/SOURCE/'+n)==prior.read(PREVIOUS+'/SOURCE/frozen/'+n),'FROZEN_SOURCE:'+n)
    # Same original auxiliary comparison, not a fabricated signature generator.
    need(z.read(ID+'/COMMON_R063A.py')==prior.read(PREVIOUS+'/SOURCE/COMMON_R063A.py'),'BINDING_CODE_CHANGED')
    need(shutil.disk_usage(root).free>=1_500_000_000,'NEED_1_5_GB_FREE')
    print('R064A_PACKAGE_R063A_R062A_AND_FROZEN_SOURCES=PASS',flush=True)
    src.mkdir();out.mkdir();status='NEEDS_REVIEW_PARTIAL';steps=[]
    save(out/'START_R064A.json',dict(id=ID,package_sha256=expected,previous_sha256=PREV_SHA,
        r062_sha256=R062_SHA,root=str(root),python=sys.version,platform=platform.platform(),
        started_ns=time.time_ns(),scope='ONE_ENGINEERING_CHANGE_NOT_WHOLE_P1_SUPERIORITY'))
    try:
        for n in z.namelist():
            dest=src/n[len(ID)+1:];dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f:f.write(z.read(n))
        shutil.copytree(src,out/'SOURCE')
        archived=root/'narzedzia'/(ID+'.zip')
        if archived.exists():need(sha(read_regular(archived,3_000_000))==expected,'DIFFERENT_ARCHIVED_PACKAGE')
        else:
            need(not archived.is_symlink(),'ARCHIVE_SYMLINK')
            with archived.open('xb') as f:f.write(blob)
        sys.path.insert(0,str(src))
        from COMMON_R064A import PLAN,key,db_evidence,semantic_signature
        tasks={}
        with tempfile.TemporaryDirectory(prefix='P1_R064A_BIND_') as td:
            for t in (1,2):
                k='MESH_'+str(t)+'__P1_SINGLE';pfx=PREVIOUS+'/'+k+'/'
                semantic=semantic_signature(lambda n:prior.read(pfx+n),'P1_SINGLE')
                need(semantic==semantic_signature(lambda n:before.read(R062+'/'+k+'/'+n),'P1_SINGLE'),'PREVIOUS_SEMANTICS_DIFFER')
                db=Path(td)/('MESH_'+str(t)+'.sqlite');db.write_bytes(prior.read(pfx+'authority.sqlite'))
                tasks['MESH_'+str(t)]=dict(semantic=semantic,database=db_evidence(db))
        save(out/'BINDING_R064A.json',dict(previous_sha256=PREV_SHA,r062_sha256=R062_SHA,tasks=tasks))
        prior.close();before.close();z.close()
        print('R064A_FROZEN_INPUTS_BOUND; NO_READY_CLASSES_LOADED; COLD_ARMS=8',flush=True)
        st=supervised([sys.executable,'-I','-B',str(src/'TEST_R064A.py'),'--out',str(out/'SELFTEST_R064A.json')],45,out/'SELFTEST.log')
        need(st['returncode']==0 and not st['timeout'],'SELFTEST_FAILED')
        start=time.monotonic()
        for t,b,v in PLAN:
            remaining=900-(time.monotonic()-start);need(remaining>0,'TOTAL_RUNTIME_LIMIT')
            k=key(t,b,v);print('R064A_PAIR_ARM_START='+k,flush=True)
            r=supervised([sys.executable,'-I','-B',str(src/'WORKER_R064A.py'),'--out',str(out/k),
                '--task',str(t),'--version',v],min(150,remaining),out/(k+'.log'))
            steps.append(dict(task=t,block=b,version=v,**r))
            need(r['returncode']==0 and not r['timeout'],'ARM_FAILED:'+k)
            need(sum(p.stat().st_size for p in out.rglob('*') if p.is_file())<=1_000_000_000,'RESULT_VOLUME_LIMIT')
        save(out/'RUN_INDEX_R064A.json',dict(complete=True,steps=steps))
        ar=supervised([sys.executable,'-I','-B',str(src/'AUDIT_R064A.py'),'--out',str(out)],240,out/'AUDIT.log')
        need(ar['returncode']==0 and not ar['timeout'],'AUDIT_FAILED')
        report=json.loads((out/'AUDIT_R064A.json').read_text());status=report['status']
        need(status=='PASS_SEMANTIC_EQUIVALENCE_STATE_READ_OPT_PILOT','UNEXPECTED_AUDIT_STATUS')
    except BaseException as exc:
        save(out/'ERROR_R064A.json',dict(error=type(exc).__name__+': '+str(exc),traceback=traceback.format_exc()))
        print('R064A_EXCEPTION='+type(exc).__name__+': '+str(exc),flush=True)
    finally:
        if not (out/'RUN_INDEX_R064A.json').exists():save(out/'RUN_INDEX_R064A.json',dict(complete=False,steps=steps))
        save(out/'FINAL_R064A.json',dict(status=status,historical_files_modified=0,
            whole_p1_superiority='NOT_EVALUATED_AGAINST_COMPETITORS_IN_R064A',previous_sha256=PREV_SHA))
        manifest={}
        for p in sorted(out.rglob('*')):
            if p.is_file():
                st=p.lstat();need(stat.S_ISREG(st.st_mode) and 0<=st.st_size<=200_000_000,'UNSAFE_RESULT_FILE')
                data=p.read_bytes();manifest[str(p.relative_to(out))]=dict(bytes=len(data),sha256=sha(data))
        save(out/'MANIFEST_SHA256.json',manifest)
        with result.open('xb') as f:
            with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as target:
                for p in sorted(out.rglob('*')):
                    if p.is_file():target.write(p,ID+'/'+str(p.relative_to(out)))
        with zipfile.ZipFile(result) as q:need(q.testzip() is None,'RESULT_CRC')
        print('R064A_RESULT='+status,flush=True)
        print('R064A_WHOLE_P1_SUPERIORITY=NOT_EVALUATED; HISTORICAL_RESULTS_UNCHANGED=YES',flush=True)
        print('R064A_RESULT_ZIP='+str(result),flush=True)
        print('R064A_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
        if sys.platform=='darwin':
            try:subprocess.run(['/usr/bin/open','-R',str(result)],check=False,timeout=10)
            except (OSError,subprocess.TimeoutExpired):print('R064A_FINDER_FAILED_PATH_ABOVE',flush=True)
        print('R064A_SEND_ZIP_AND_TERMINAL_OUTPUT; DO_NOT_RERUN',flush=True)
    return 0 if status.startswith('PASS_') else 2

if __name__=='__main__':
    try:
        if len(sys.argv)!=4:raise ValueError('USAGE: installer package root sha256')
        raise SystemExit(main(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3]))
    except (ValueError,OSError,zipfile.BadZipFile,KeyError) as exc:
        print('STOP_R064A: '+str(exc)+'; DO_NOT_RERUN',flush=True);raise SystemExit(2)
