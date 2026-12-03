"""P1 C5X R001: append-only native installer; verifies parent and release BEFORE writes.
Reads C5W native archive, byte-copies historic code and ledger into a new tree;
performs two new physical HTTP experiments and independent offline audit.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C5Y_C5X_PERSISTENT_POLICY_IDENTIFIABILITY_R001_20261031'
PARENT='P1_R070C5X_C5W_LATE_ORIGIN_DRIFT_RECOVERY_R001_20261031'
PARENT_PIN='c34583a0ab05c315a156dd7099a8fd226271ceb68aa9b74109205ddde94be579'
REQ={'RUN_C5X.py','LEARN_C5X.py','PROVE_C5X.py','SERVICE_C5X.py',
     'SELFTEST_C5X.py','AUDIT_C5X.py','NEGATIVES_C5X.py','INSTALL_C5X.py',
     'DEPENDENCIES_C5X.json','README_C5X.md','PROTOKOL_C5X.md','CLAIM_MATRIX_C5X.json'}
DOCS={'README_C5X.md','PROTOKOL_C5X.md','CLAIM_MATRIX_C5X.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''):h.update(chunk)
    return h.hexdigest()
def ck(ok,why):
    if not ok:raise RuntimeError('STOP_C5X_'+why)
def secure(path):
    path=Path(path)
    ck(not any(x.is_symlink() for x in (path,*path.parents)),'SYMLINK_'+path.name)

def release_read(path,pin):
    secure(path);p=Path(path)
    ck(p.is_file() and 0<p.stat().st_size<1000000 and file_sha(p)==pin,'RELEASE_PIN')
    with zipfile.ZipFile(p) as z:
        info=z.infolist();names=[i.filename for i in info]
        ck(len(names)==len(REQ)+1 and len(set(names))==len(names) and
           sum(i.file_size for i in info)<2000000,'RELEASE_SCOPE')
        for i in info:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)==2 and
               q.parts[0]==ID and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'RELEASE_ENTRY')
        ck(z.testzip() is None,'RELEASE_CRC')
        marker=ID+'/MANIFEST_SHA256.txt';ck(marker in names,'RELEASE_MANIFEST_MISSING')
        lines=z.read(marker).decode('ascii').splitlines()
        ck(len(lines)==len(REQ),'RELEASE_MANIFEST_COUNT')
        out={}
        for line in lines:
            digest,sep,name=line.partition('  ')
            ck(sep=='  ' and re.fullmatch('[0-9a-f]{64}',digest) and name in REQ and name not in out,'RELEASE_FORMAT')
            b=z.read(ID+'/'+name)
            ck(sha(b)==digest,'RELEASE_SHA_'+name)
            out[name]=b
        ck(set(out)==REQ and set(names)=={marker}|{ID+'/'+n for n in REQ},'RELEASE_EXACT_COVERAGE')
        return out

def parent_read(path):
    secure(path);p=Path(path)
    ck(p.is_file() and 0<p.stat().st_size<7000000 and file_sha(p)==PARENT_PIN,'PARENT_PIN')
    with zipfile.ZipFile(p) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        ck(len(names)==222 and len(set(names))==len(names) and
           sum(i.file_size for i in infos)<35000000,'PARENT_SCOPE')
        for i in infos:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)>=2 and
               q.parts[0]==PARENT and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'PARENT_UNSAFE_ENTRY')
        ck(z.testzip() is None,'PARENT_CRC')
        marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
        ck(marker in names,'PARENT_MANIFEST_MISSING')
        manifest=json.loads(z.read(marker));ck(len(manifest)==221,'PARENT_MANIFEST_COUNT')
        ck(set(names)=={marker}|{PARENT+'/'+n for n in manifest},'PARENT_EXACT_SCOPE')
        data={}
        for name,rec in manifest.items():
            b=z.read(PARENT+'/'+name)
            ck(len(b)==rec['bytes'] and sha(b)==rec['sha256'],'PARENT_MEMBER_'+name)
            data[name]=b
        status=json.loads(data['DOKUMENTACJA/NATIVE_STATUS.json'])
        ck(status['status']=='PASS_NATIVE_BOUNDED_C5W_LATE_DRIFT_SCOPED_RESTORATION','PARENT_NATIVE_ACCEPTANCE')
        return data

def write_new(path,data):
    p=Path(path);secure(p);ck(not p.exists(),'WOULD_OVERWRITE_'+p.name)
    with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())

def job(argv,log,timeout,code):
    with Path(log).open('xb') as f:
        process=subprocess.Popen(argv,cwd=str(code),stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:result=process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait()
            raise RuntimeError('STOP_C5X_TIMEOUT_'+str(log))
    output=Path(log).read_text(errors='replace');print(output[-10000:],flush=True)
    ck(result==0,'JOB_FAILED_'+Path(log).name)
    return output

def output_zip(code,work,docs,result):
    result=Path(result);partial=result.with_name(result.name+'.partial')
    secure(result);ck(not result.exists() and not partial.exists(),'ARCHIVE_ALREADY_EXISTS')
    raw={}
    for prefix,root in (('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)):
        for p in root.rglob('*'):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():raw[prefix+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
    ck(0<len(raw)<500 and sum(len(x) for x in raw.values())<45000000,'OUTPUT_BOUNDS')
    manifest={k:{'sha256':sha(v),'bytes':len(v)} for k,v in sorted(raw.items())}
    with zipfile.ZipFile(partial,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,v in sorted(raw.items()):z.writestr(ID+'/'+k,v)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    with zipfile.ZipFile(partial) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in raw}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_ZIP_CRC_SCOPE')
        for k,rec in manifest.items():
            b=z.read(ID+'/'+k);ck(len(b)==rec['bytes'] and sha(b)==rec['sha256'],'RESULT_SHA_'+k)
    os.link(partial,result);partial.unlink()
    return len(manifest),file_sha(result)

def install(package,pin,base):
    base=Path(base);secure(base);ck(base.is_dir(),'PROJECT_FOLDER_NOT_FOUND')
    for dirname in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        path=base/dirname;secure(path);ck(path.is_dir(),'PROJECT_DIR_'+dirname)
    release=release_read(package,pin)
    parent_path=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
    parent=parent_read(parent_path)
    dep=json.loads(release['DEPENDENCIES_C5X.json'])
    ck(dep['parent_sha256']==PARENT_PIN and dep['parent_manifest_count']==221 and
       dep['copy_not_patch'] is True and dep['parent_code_count']==154 and
       len(dep['parent_code_sha256'])==154,'DEP_ROOT')
    parentcode={n[4:]:b for n,b in parent.items() if n.startswith('KOD/')}
    ck(set(parentcode)==set(dep['parent_code_sha256']) and not (set(parentcode)&REQ),'SOURCE_SCOPE')
    for name,digest in dep['parent_code_sha256'].items():
        p=PurePosixPath(name)
        ck(not p.is_absolute() and '..' not in p.parts and '\\' not in name,'SOURCE_PATH')
        ck(sha(parentcode[name])==digest,'SOURCE_SHA_'+name)
    ck(all(k.startswith('WYNIKI/WORK/') for k in parent if k.startswith('WYNIKI/')),'WORK_PREFIX')
    copied_work={name[len('WYNIKI/WORK/'):]:v for name,v in parent.items() if name.startswith('WYNIKI/WORK/')}
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    result=base/'do_odeslania'/(ID+'_WYNIKI.zip')
    stop=base/'do_odeslania'/(ID+'_STOP.zip')
    release_copy=base/'narzedzia'/(ID+'.zip')
    for p in (code.parent,work.parent,docs,result,stop,release_copy,
              result.with_name(result.name+'.partial'),stop.with_name(stop.name+'.partial')):
        secure(p);ck(not p.exists(),'ALREADY_EXISTS_'+p.name)
    print('C5X_INPUTS=PASS_NATIVE_C5W_PARENT_221_FILES_154_SOURCE_SHA256',flush=True)
    code.mkdir(parents=True);work.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for name,b in {**parentcode,**{k:v for k,v in release.items() if k not in DOCS}}.items():
            dest=code/name;dest.parent.mkdir(parents=True,exist_ok=True)
            write_new(dest,b)
        for name,b in copied_work.items():
            dest=work/name;dest.parent.mkdir(parents=True,exist_ok=True)
            write_new(dest,b)
        for name in DOCS:write_new(docs/name,release[name])
        write_new(release_copy,Path(package).read_bytes())
        ck(file_sha(release_copy)==pin,'COPY_OF_RELEASE_PIN')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5X.py')],docs/'SELFTEST_CONSOLE.log',80,code)
        job(py+[str(code/'RUN_C5X.py'),'--work',str(work),'--code',str(code)],
            docs/'RUN_CONSOLE.log',250,code)
        args=['--work',str(work),'--code',str(code),'--parent',str(parent_path)]
        job(py+[str(code/'AUDIT_C5X.py')]+args,docs/'AUDIT_CONSOLE.log',120,code)
        job(py+[str(code/'NEGATIVES_C5X.py')]+args,docs/'NEGATIVES_CONSOLE.log',220,code)
        run=json.loads((work/'REPORT_C5X.json').read_text())
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().splitlines()[-1])
        neg=json.loads((docs/'NEGATIVES_CONSOLE.log').read_text().splitlines()[-1])
        ck(run['status']=='PASS_LOCAL_C5X_PERSISTENT_POLICY_BOUNDED_REPAIR' and
           run['post_issue_matches']==4 and run['additional_receiver_effects']==4 and
           [x['models_remaining'] for x in run['episodes']]==[20,4] and
           audit['status']=='PASS_INDEPENDENT_OFFLINE_C5X' and
           audit['native_origin_ek_checked']==13 and
           audit['certified_semantic_novel_effects']==4 and
           audit['finite_policy_and_flow_points_checked']==548 and
           neg['status']=='PASS_C5X_SEMANTIC_TAMPERS_REJECTED' and neg['count']==22,
           'SEMANTIC_ACCEPTANCE')
        ck(file_sha(parent_path)==PARENT_PIN,'PARENT_CHANGED_AFTER_RUN')
        status={'status':'PASS_NATIVE_BOUNDED_C5X_PERSISTENT_POLICY_IDENTIFIABILITY',
           'phase':'C5X_R001','parent_native_sha256':PARENT_PIN,'release_sha256':pin,
           'independent_audit':audit,'tamper_rejected':neg['count'],
           'limitations':run['limits'],'code_copied_count':154,
           'note':'Native = installer execution; do not infer remote attestation, full P1 or unique advantage.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(status,sort_keys=True,indent=2)+'\n').encode())
        count,digest=output_zip(code,work,docs,result)
        print('C5X_NATIVE=PASS_PERSISTENT_POLICY_TWO_EPOCHS_BLACKBOX_H_AND_TRUSTED_PROOFS',flush=True)
        print('C5X_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_13_REAL_ORIGINS_548_FINITE_POINTS',flush=True)
        print('C5X_TAMPER=22_OF_22_SEMANTIC_MUTATIONS_REJECTED',flush=True)
        print('C5X_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C5X_RESULT_SHA256='+digest,flush=True)
        print('C5X_RESULT_FILE='+str(result),flush=True)
        print('C5X_FINAL=PASS_NATIVE_BOUNDED_PERSISTENT_POLICY_IDENTIFIABILITY_NOT_FULL_P1',flush=True)
    except BaseException as exc:
        print('C5X_INSTALL_ERROR='+str(exc),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','reason':str(exc)},sort_keys=True,indent=2)+'\n').encode())
            count,digest=output_zip(code,work,docs,stop)
            print('C5X_STOP_RESULT_SHA256='+digest,flush=True)
            print('C5X_STOP_RESULT_FILE='+str(stop),flush=True)
        except BaseException as secondary:print('C5X_STOP_ZIP_FAILED='+str(secondary),flush=True)
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
    try:install(**vars(p.parse_args()))
    except BaseException as e:print(str(e),flush=True);raise SystemExit(2)
