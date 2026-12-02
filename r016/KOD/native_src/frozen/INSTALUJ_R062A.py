#!/usr/bin/env python3
"""Pinned package and previous native input, exclusive new paths, partial evidence on failure."""
from __future__ import annotations
import hashlib,io,json,os,selectors,signal,stat,subprocess,sys,time,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='R062A_P1_FULL_CYCLE_COST_20261020_R001'
PREVIOUS='R061A_P1_FROZEN_DOMAIN_VALIDATION_20261019_R001_WYNIKI.zip'
PREVIOUS_SHA='38545784a01d260cc7f7e250494dd99bbb635241c7d7f00393632a5284d31f58'
SUCCESS='PASS_AUDIT_COLD_FULL_CYCLE_COST_PILOT'

def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda:f.read(1048576),b''):h.update(block)
    return h.hexdigest()
def encode(x):return (json.dumps(x,ensure_ascii=False,indent=2)+'\n').encode()
def write(p,data):
    with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def safe_dir(p):
    for q in (p,*p.parents):need(not q.is_symlink(),'SYMLINK_DIRECTORY:'+str(q))
    need(p.is_dir(),'MISSING_DIRECTORY:'+str(p))
def read_package(p,expected):
    need(not p.is_symlink() and p.is_file() and 0<p.stat().st_size<3000000,'PACKAGE_PATH')
    blob=p.read_bytes();need(sha(blob)==expected,'PACKAGE_SHA256')
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names=z.namelist();need(0<len(names)<80 and len(names)==len(set(names)),'PACKAGE_MEMBER_LIST')
        need(sum(i.file_size for i in z.infolist())<5000000,'PACKAGE_UNCOMPRESSED_LIMIT')
        for i in z.infolist():
            path=PurePosixPath(i.filename);mode=(i.external_attr>>16)&0xffff
            need(not path.is_absolute() and '..' not in path.parts and path.as_posix()==i.filename and '\\' not in i.filename
                 and not i.is_dir() and i.filename.startswith(ID+'/') and stat.S_IFMT(mode) in (0,stat.S_IFREG),'PACKAGE_UNSAFE_ENTRY')
        need(z.testzip() is None,'PACKAGE_CRC')
        manifest=json.loads(z.read(ID+'/MANIFEST_SHA256.json'))
        need(set(names)=={ID+'/'+n for n in manifest}|{ID+'/MANIFEST_SHA256.json'},'MANIFEST_NAMES')
        data={n:z.read(ID+'/'+n) for n in manifest}
        for n,b in data.items():need(manifest[n]=={'bytes':len(b),'sha256':sha(b)},'MANIFEST_MISMATCH:'+n)
        data['MANIFEST_SHA256.json']=z.read(ID+'/MANIFEST_SHA256.json')
    return blob,data

def run_step(cmd,timeout,log):
    """Live log; timeout/interrupt terminates only this new process group.
    All worker processes inherit this group; no orphaned HTTP worker survives it.
    """
    start=time.monotonic();proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
    timed=False;count=0;sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ)
    def terminate():
        # Also stop a worker that outlives a failed runner: it inherits THIS
        # owned group, not a separate session and not any user's other project.
        try:os.killpg(proc.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            proc.wait(timeout=5)
    try:
        with log.open('xb') as f:
            while sel.get_map():
                if time.monotonic()-start>timeout:
                    timed=True;terminate()
                ready=sel.select(timeout=.2)
                for key,_ in ready:
                    chunk=os.read(key.fileobj.fileno(),65536)
                    if not chunk:sel.unregister(key.fileobj);continue
                    count+=len(chunk);need(count<5000000,'SUPERVISOR_LOG_LIMIT')
                    f.write(chunk);f.flush();print(chunk.decode(errors='replace'),end='',flush=True)
                if proc.poll() is not None and not ready:
                    # Next readable event will be EOF. The child and its bounded
                    # worker both close inherited stdout on exit.
                    pass
            proc.wait(timeout=5);f.flush();os.fsync(f.fileno())
    except BaseException:
        terminate();raise
    finally:sel.close();proc.stdout.close()
    return {'returncode':proc.returncode,'timed_out':timed,'wall_seconds':time.monotonic()-start,'log':log.name}

def result_zip(out,source,zip_target):
    paths={}
    for p in sorted(out.rglob('*')):
        need(not p.is_symlink(),'RESULT_SYMLINK')
        if p.is_file():need(p.stat().st_size<180000000,'RESULT_MEMBER_SIZE');paths[p.relative_to(out).as_posix()]=p
    total=sum(p.stat().st_size for p in paths.values())+sum(map(len,source.values()))
    need(total<1200000000,'RESULT_TOTAL_SIZE')
    manifest={n:{'bytes':p.stat().st_size,'sha256':file_sha(p)} for n,p in paths.items()}
    manifest.update({'SOURCE/'+n:{'bytes':len(v),'sha256':sha(v)} for n,v in source.items()})
    part=zip_target.with_name(zip_target.name+'.partial')
    with part.open('xb') as fp:
        with zipfile.ZipFile(fp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
            for name,path in sorted(paths.items()):z.write(path,ID+'/'+name)
            for name,data in sorted(source.items()):z.writestr(ID+'/SOURCE/'+name,data)
            z.writestr(ID+'/MANIFEST_SHA256.json',encode(manifest))
        fp.flush();os.fsync(fp.fileno())
    with zipfile.ZipFile(part) as z:
        need(z.testzip() is None,'RESULT_CRC')
        need(set(z.namelist())=={ID+'/'+n for n in manifest}|{ID+'/MANIFEST_SHA256.json'},'RESULT_NAMES')
        for n,rec in manifest.items():
            h=hashlib.sha256();size=0
            with z.open(ID+'/'+n) as f:
                for b in iter(lambda:f.read(1048576),b''):h.update(b);size+=len(b)
            need(size==rec['bytes'] and h.hexdigest()==rec['sha256'],'RESULT_SHA256:'+n)
    os.link(part,zip_target);part.unlink() # never overwrites an existing result
    return file_sha(zip_target)

def main(args=None):
    args=sys.argv[1:] if args is None else args;need(len(args)==3,'USAGE PACKAGE PROJECT SHA256')
    package,project,expected=Path(args[0]),Path(args[1]),args[2]
    need(sys.version_info>=(3,10),'PYTHON_3_10_REQUIRED')
    need(len(expected)==64 and all(x in '0123456789abcdef' for x in expected),'HASH_ARGUMENT')
    blob,data=read_package(package,expected);safe_dir(project)
    for n in ('eksperymenty','wyniki','do_odeslania','narzedzia'):safe_dir(project/n)
    prev=project/'do_odeslania'/PREVIOUS
    need(prev.is_file() and not prev.is_symlink() and 0<prev.stat().st_size<10000000,'MISSING_NATIVE_R061A')
    need(file_sha(prev)==PREVIOUS_SHA,'PREVIOUS_R061A_SHA256')
    exp=project/'eksperymenty'/ID;out=project/'wyniki'/ID;target=project/'do_odeslania'/(ID+'_WYNIKI.zip')
    for path in (exp,out,target,target.with_name(target.name+'.partial')):
        need(not path.exists() and not path.is_symlink(),'EXISTING_R062A_TRACE_DO_NOT_RERUN:'+str(path))
    archive=project/'narzedzia'/(ID+'.zip');need(not archive.is_symlink(),'ARCHIVE_SYMLINK')
    if archive.exists():need(archive.is_file() and file_sha(archive)==expected,'ARCHIVE_CONFLICT')
    else:write(archive,blob)
    exp.mkdir();supervisor={'id':ID,'package_sha256':expected,'previous_native_sha256':PREVIOUS_SHA,
                            'status':'STARTED','steps':{},'historical_files_modified':0,'cold_start':True}
    print('R062A_PACKAGE_MANIFEST_PREVIOUS_R061A=PASS',flush=True)
    try:
        for name,bytes_ in data.items():
            dest=exp/name;dest.parent.mkdir(parents=True,exist_ok=True);write(dest,bytes_)
        write(exp/'START_R062A.json',encode({'started_ns':time.time_ns(),'project':str(project),'package_sha256':expected,
                                           'native_R061A':PREVIOUS_SHA,'historical_model_loaded':False}))
        print('R062A_SOURCES_REGISTERED_NO_OVERWRITE=PASS',flush=True)
        step=run_step([sys.executable,'-I','-B',str(exp/'RUN_R062A.py'),'--selftest'],45,exp/'SELFTEST.log')
        supervisor['steps']['selftest']=step;need(step['returncode']==0 and not step['timed_out'],'SELFTEST_FAILED')
        print('R062A_COLD_FULL_CYCLE_START; ARMS=14; RUNNER_LIMIT=900; SSH=0; GRID2OP=0',flush=True)
        step=run_step([sys.executable,'-I','-B',str(exp/'RUN_R062A.py'),'--out',str(out)],900,exp/'RUN.log')
        supervisor['steps']['run']=step;need(step['returncode']==0 and not step['timed_out'],'RUN_INCOMPLETE_OR_TIMEOUT')
        step=run_step([sys.executable,'-I','-B',str(exp/'AUDYT_R062A.py'),'--out',str(out)],300,exp/'AUDIT.log')
        supervisor['steps']['audit']=step;need(step['returncode']==0 and not step['timed_out'],'AUDIT_FAILED_OR_TIMEOUT')
        report=json.loads((out/'INDEPENDENT_AUDIT_R062A.json').read_text());need(report['status']==SUCCESS,'AUDIT_STATUS')
        supervisor['status']=SUCCESS
    except BaseException as e:
        supervisor.update(status='NEEDS_REVIEW_PARTIAL',error=type(e).__name__+': '+str(e),traceback=traceback.format_exc())
        print('R062A_EXCEPTION='+supervisor['error'],flush=True)
    if not out.exists():out.mkdir()
    safe_dir(out)
    for n in ('START_R062A.json','SELFTEST.log','RUN.log','AUDIT.log'):
        src=exp/n
        if src.is_file() and not src.is_symlink():write(out/n,src.read_bytes())
    write(out/'SUPERVISOR_R062A.json',encode(supervisor))
    final=result_zip(out,data,target)
    print('R062A_RESULT='+supervisor['status'],flush=True)
    print('R062A_BENEFIT_STATUS=SEE_QUALITY_AND_COMPARISON_GATES; HISTORICAL_RESULTS_UNCHANGED=YES',flush=True)
    print('R062A_RESULT_ZIP='+str(target),flush=True);print('R062A_RESULT_SHA256='+final,flush=True)
    if sys.platform=='darwin':
        try:subprocess.run(['/usr/bin/open','-R',str(target)],check=False,timeout=10)
        except (OSError,subprocess.TimeoutExpired):print('R062A_FINDER_NOT_OPENED_USE_PRINTED_PATH',flush=True)
    print('R062A_SEND_ZIP_AND_TERMINAL_OUTPUT; DO_NOT_RERUN',flush=True)
    return 0 if supervisor['status']==SUCCESS else 2

if __name__=='__main__':
    try:exitcode=main()
    except Exception as e:print('STOP: '+str(e),flush=True);exitcode=2
    raise SystemExit(exitcode)
