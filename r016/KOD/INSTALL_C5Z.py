"""C5Z R001 append-only installer. Validates release, full native parent,
source pins and destination availability BEFORE any new project writes.
Never executes or modifies legacy experiment; copies immutable parent state.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6A_C5Z_CONSTRUCTIVE_GRAMMAR_SYNTH_R001_20261031'
PARENT='P1_R070C5Z_C5Y_CREDIT_INTERACTION_CAUSAL_REPAIR_R001_20261031'
PARENT_SHA='ac2f90bc408b5fd6dd753880fb79becee811de5c2f7cee0494800f27f4cbbd4e'
REQ={'RUN_C5Z.py','SYNTH_C5Z.py','AUDIT_C5Z.py','NEGATIVES_C5Z.py','SELFTEST_C5Z.py',
     'INSTALL_C5Z.py','DEPENDENCIES_C5Z.json','README_C5Z.md','PROTOKOL_C5Z.md','CLAIM_MATRIX_C5Z.json'}
DOCS={'README_C5Z.md','PROTOKOL_C5Z.md','CLAIM_MATRIX_C5Z.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
def ck(v,why):
    if not v:raise RuntimeError('STOP_C5Z_'+why)
def secure(path):
    p=Path(path)
    ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_'+p.name)

def release_read(path,pin):
    secure(path);p=Path(path)
    ck(p.is_file() and 0<p.stat().st_size<1000000 and file_sha(p)==pin,'RELEASE_PIN')
    with zipfile.ZipFile(p) as z:
        info=z.infolist();names=[i.filename for i in info]
        ck(len(names)==len(REQ)+1 and len(names)==len(set(names)) and
           sum(i.file_size for i in info)<2000000,'RELEASE_SCOPE')
        for i in info:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)==2 and q.parts[0]==ID
               and '..' not in q.parts and '\\' not in i.filename
               and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'RELEASE_ENTRY')
        ck(z.testzip() is None,'RELEASE_CRC')
        marker=ID+'/MANIFEST_SHA256.txt';ck(marker in names,'RELEASE_MANIFEST_MISSING')
        lines=z.read(marker).decode('ascii').splitlines()
        ck(len(lines)==len(REQ),'RELEASE_MANIFEST_COUNT')
        result={}
        for line in lines:
            digest,sep,name=line.partition('  ')
            ck(sep=='  ' and re.fullmatch('[a-f0-9]{64}',digest)
               and name in REQ and name not in result,'RELEASE_MANIFEST_FORMAT')
            body=z.read(ID+'/'+name);ck(sha(body)==digest,'RELEASE_MEMBER_SHA')
            result[name]=body
        ck(set(result)==REQ and set(names)=={marker}|{ID+'/'+n for n in REQ},'RELEASE_EXACT_SCOPE')
        return result

def parent_read(path):
    secure(path);p=Path(path)
    ck(p.is_file() and 0<p.stat().st_size<7000000 and file_sha(p)==PARENT_SHA,'PARENT_PIN')
    with zipfile.ZipFile(p) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        ck(len(names)==257 and len(set(names))==len(names) and
           sum(i.file_size for i in infos)<35000000,'PARENT_SCOPE')
        for i in infos:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)>=2 and
               q.parts[0]==PARENT and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'PARENT_UNSAFE_ENTRY')
        ck(z.testzip() is None,'PARENT_CRC')
        marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
        manifest=json.loads(z.read(marker));ck(len(manifest)==256,'PARENT_MANIFEST_COUNT')
        ck(set(names)=={marker}|{PARENT+'/'+n for n in manifest},'PARENT_EXACT_SCOPE')
        data={}
        for name,rec in manifest.items():
            b=z.read(PARENT+'/'+name)
            ck(len(b)==rec['bytes'] and sha(b)==rec['sha256'],'PARENT_MEMBER_'+name)
            data[name]=b
        status=json.loads(data['DOKUMENTACJA/NATIVE_STATUS.json'])
        ck(status['status']=='PASS_NATIVE_BOUNDED_C5Y_INTERACTION_CAUSAL_REPAIR',
           'PARENT_NATIVE_ACCEPTANCE')
        return data

def write_new(path,blob):
    p=Path(path);secure(p);ck(not p.exists(),'WOULD_OVERWRITE_'+p.name)
    with p.open('xb') as f:f.write(blob);f.flush();os.fsync(f.fileno())

def job(argv,log,timeout,code):
    with Path(log).open('xb') as f:
        proc=subprocess.Popen(argv,cwd=str(code),stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:status=proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait()
            raise RuntimeError('STOP_C5Z_TIMEOUT_'+Path(log).name)
    output=Path(log).read_text(errors='replace')
    print(output[-15000:],flush=True)
    ck(status==0,'JOB_FAILED_'+Path(log).name)
    return output

def output_zip(code,work,docs,result):
    result=Path(result);partial=result.with_name(result.name+'.partial')
    secure(result);ck(not result.exists() and not partial.exists(),'OUTPUT_ALREADY_EXISTS')
    data={}
    for prefix,root in [('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)]:
        for p in root.rglob('*'):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():data[prefix+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
    ck(0<len(data)<500 and sum(map(len,data.values()))<50000000,'OUTPUT_BOUNDS')
    manifest={k:{'sha256':sha(v),'bytes':len(v)} for k,v in sorted(data.items())}
    with zipfile.ZipFile(partial,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,b in sorted(data.items()):z.writestr(ID+'/'+k,b)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    with zipfile.ZipFile(partial) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in data}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC')
        for k,rec in manifest.items():
            b=z.read(ID+'/'+k)
            ck(sha(b)==rec['sha256'] and len(b)==rec['bytes'],'OUTPUT_MEMBER_'+k)
    os.link(partial,result);partial.unlink()
    return len(manifest),file_sha(result)

def install(package,pin,base):
    base=Path(base);secure(base);ck(base.is_dir(),'BASE_NOT_FOUND')
    for folder in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        f=base/folder;secure(f);ck(f.is_dir(),'BASE_FOLDER_'+folder)
    release=release_read(package,pin)
    parent_file=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
    parent=parent_read(parent_file)
    dep=json.loads(release['DEPENDENCIES_C5Z.json'])
    ck(dep['parent_sha256']==PARENT_SHA and dep['parent_manifest_count']==256 and
       dep['parent_code_count']==172 and dep['copy_not_patch'] is True and
       len(dep['parent_code_sha256'])==172,'DEPENDENCY_ROOT')
    sources={n[4:]:b for n,b in parent.items() if n.startswith('KOD/')}
    ck(set(sources)==set(dep['parent_code_sha256']) and not (set(sources)&REQ),'SOURCE_SCOPE')
    for k,v in dep['parent_code_sha256'].items():
        q=PurePosixPath(k)
        ck(not q.is_absolute() and '..' not in q.parts and '\\' not in k,'SOURCE_PATH')
        ck(sha(sources[k])==v,'SOURCE_SHA_'+k)
    copied={k[len('WYNIKI/WORK/'):]:v for k,v in parent.items() if k.startswith('WYNIKI/WORK/')}
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    result=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
    release_copy=base/'narzedzia'/(ID+'.zip')
    for path in (code.parent,work.parent,docs,result,stop,release_copy,
                 result.with_name(result.name+'.partial'),stop.with_name(stop.name+'.partial')):
        secure(path);ck(not path.exists(),'ALREADY_EXISTS_'+path.name)
    print('C5Z_INPUTS=PASS_NATIVE_C5Y_PARENT_256_FILES_172_SOURCE_SHA256',flush=True)
    code.mkdir(parents=True);work.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for name,b in {**sources,**{k:v for k,v in release.items() if k not in DOCS}}.items():
            dest=code/name;dest.parent.mkdir(parents=True,exist_ok=True)
            write_new(dest,b)
        for name,b in copied.items():
            dest=work/name;dest.parent.mkdir(parents=True,exist_ok=True)
            write_new(dest,b)
        for n in DOCS:write_new(docs/n,release[n])
        write_new(release_copy,Path(package).read_bytes())
        ck(file_sha(release_copy)==pin,'COPY_RELEASE_PIN')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5Z.py')],docs/'SELFTEST_CONSOLE.log',90,code)
        job(py+[str(code/'RUN_C5Z.py'),'--work',str(work),'--code',str(code)],
            docs/'RUN_CONSOLE.log',280,code)
        args=['--work',str(work),'--code',str(code),'--parent',str(parent_file)]
        job(py+[str(code/'AUDIT_C5Z.py')]+args,docs/'AUDIT_CONSOLE.log',130,code)
        job(py+[str(code/'NEGATIVES_C5Z.py')]+args,docs/'NEGATIVES_CONSOLE.log',240,code)
        run=json.loads((work/'REPORT_C5Z.json').read_text())
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().splitlines()[-1])
        neg=json.loads((docs/'NEGATIVES_CONSOLE.log').read_text().splitlines()[-1])
        tests=json.loads((docs/'SELFTEST_CONSOLE.log').read_text().splitlines()[-1])
        ck(run['status']=='PASS_LOCAL_C5Z_COUNTEREXAMPLE_CONSTRUCTIVE_GRAMMAR' and
           run['generated_models']==252 and run['paid_adaptive']==8 and
           run['novel_certified_issues']==2 and run['post_checks']==2 and
           run['initial_family_survivors']==0 and
           audit['status']=='PASS_INDEPENDENT_OFFLINE_C5Z' and
           audit['physical_native_graph_origins']==16 and
           audit['certified_semantic_novel_issues']==2 and
           neg['status']=='PASS_C5Z_SEMANTIC_MUTATIONS_REJECTED' and neg['count']==23 and
           tests['status']=='PASS_SELFTEST_C5Z' and tests['count']>=40,'SEMANTIC_ACCEPTANCE')
        ck(file_sha(parent_file)==PARENT_SHA,'PARENT_CHANGED_AFTER_RUN')
        native={'status':'PASS_NATIVE_BOUNDED_C5Z_CONSTRUCTIVE_GRAMMAR','phase':'C5Z_R001',
             'parent_native_sha256':PARENT_SHA,'release_sha256':pin,
             'independent_audit':audit,'tamper_rejected':neg['count'],
             'limitations':run['limits'],'source_code_preserved':172,
             'note':'This is bounded constructive grammar induction, not open-ended synthesis or full P1.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(native,sort_keys=True,indent=2)+'\n').encode())
        count,digest=output_zip(code,work,docs,result)
        print('C5Z_NATIVE=PASS_CONTRAST_GENERATED_GRAMMAR_GRAPH_ORIGIN',flush=True)
        print('C5Z_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_16_PHYSICAL_ORIGINS',flush=True)
        print('C5Z_NEGATIVES=23_OF_23_SEMANTIC_MUTATIONS_REJECTED',flush=True)
        print(f'C5Z_RESULT_MANIFEST={count}_OF_{count}_PASS',flush=True)
        print('C5Z_RESULT_SHA256='+digest,flush=True)
        print('C5Z_RESULT_FILE='+str(result),flush=True)
        print('C5Z_FINAL=PASS_NATIVE_BOUNDED_CONSTRUCTIVE_GRAMMAR_NOT_FULL_P1',flush=True)
    except BaseException as exc:
        print('C5Z_INSTALL_ERROR='+str(exc),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','reason':str(exc)},sort_keys=True,indent=2)+'\n').encode())
            cnt,dig=output_zip(code,work,docs,stop)
            print('C5Z_STOP_RESULT_SHA256='+dig,flush=True)
            print('C5Z_STOP_RESULT_FILE='+str(stop),flush=True)
        except BaseException as secondary:
            print('C5Z_STOP_ZIP_FAILED='+str(secondary),flush=True)
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('package','pin','base'):p.add_argument('--'+field,required=True)
    try:install(**vars(p.parse_args()))
    except BaseException as exc:print(str(exc),flush=True);raise SystemExit(2)
