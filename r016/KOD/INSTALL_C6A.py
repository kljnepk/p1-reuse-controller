"""Append-only C6A native installer: validates release and C5Z parent before writes.
Copies byte-identical source and parent experiment state; never executes parent.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile,traceback
from pathlib import Path,PurePosixPath

ID='P1_R070C6B_C6A_CONSTRUCTIVE_MULTIH_LIVE_R001_20261031'
PARENT='P1_R070C6A_C5Z_CONSTRUCTIVE_GRAMMAR_SYNTH_R001_20261031'
PIN_PARENT='d14dca918a07f60568626f9391a2b8196e22f8ac2ceeeca3144805fba04d4625'
REQ={'RUN_C6A.py','AUDIT_C6A.py','NEGATIVES_C6A.py','SELFTEST_C6A.py',
     'INSTALL_C6A.py','DEPENDENCIES_C6A.json','README_C6A.md','PROTOKOL_C6A.md','CLAIM_MATRIX_C6A.json'}
DOCS={'README_C6A.md','PROTOKOL_C6A.md','CLAIM_MATRIX_C6A.json'}

def sha(data):return hashlib.sha256(data).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
def ck(x,why):
    if not x:raise RuntimeError('STOP_C6A_'+why)
def secure(path):
    p=Path(path)
    ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def write_once(path,data):
    p=Path(path);secure(p);ck(not p.exists(),'WOULD_OVERWRITE_'+p.name)
    with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())

def release_read(path,pin):
    p=Path(path);secure(p)
    ck(p.is_file() and 0<p.stat().st_size<1000000 and file_sha(p)==pin,'RELEASE_SHA')
    with zipfile.ZipFile(p) as z:
        inf=z.infolist();names=[i.filename for i in inf]
        ck(len(names)==len(REQ)+1 and len(set(names))==len(names) and
           sum(i.file_size for i in inf)<3000000,'RELEASE_SCOPE')
        for i in inf:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)==2 and q.parts[0]==ID
               and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'RELEASE_PATH')
        ck(z.testzip() is None,'RELEASE_CRC')
        man=ID+'/MANIFEST_SHA256.txt';ck(man in names,'RELEASE_MANIFEST')
        lines=z.read(man).decode('ascii').splitlines();ck(len(lines)==len(REQ),'RELEASE_COUNT')
        found={}
        for line in lines:
            digest,sep,name=line.partition('  ')
            ck(sep=='  ' and re.fullmatch('[0-9a-f]{64}',digest) and name in REQ and name not in found,
               'RELEASE_FORMAT')
            data=z.read(ID+'/'+name)
            ck(sha(data)==digest,'RELEASE_MEMBER_'+name)
            found[name]=data
        ck(set(found)==REQ and set(names)=={man}|{ID+'/'+x for x in REQ},'RELEASE_EXACT_CONTENTS')
        return found

def parent_read(path):
    p=Path(path);secure(p)
    ck(p.is_file() and 0<p.stat().st_size<9000000 and file_sha(p)==PIN_PARENT,'PARENT_SHA')
    with zipfile.ZipFile(p) as z:
        inf=z.infolist();names=[i.filename for i in inf]
        ck(len(names)==271 and len(set(names))==271 and sum(i.file_size for i in inf)<80000000,'PARENT_SCOPE')
        for i in inf:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)>=2 and q.parts[0]==PARENT
               and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'PARENT_PATH')
        ck(z.testzip() is None,'PARENT_CRC')
        marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
        ck(marker in names,'PARENT_MANIFEST')
        meta=json.loads(z.read(marker));ck(len(meta)==270,'PARENT_MANIFEST_COUNT')
        ck(set(names)=={marker}|{PARENT+'/'+x for x in meta},'PARENT_MANIFEST_EXACT')
        saved={}
        for name,record in meta.items():
            data=z.read(PARENT+'/'+name)
            ck(len(data)==record['bytes'] and sha(data)==record['sha256'],'PARENT_MEMBER_'+name)
            saved[name]=data
        status=json.loads(saved['DOKUMENTACJA/NATIVE_STATUS.json'])
        ck(status['status']=='PASS_NATIVE_BOUNDED_C5Z_CONSTRUCTIVE_GRAMMAR' and
           status['parent_native_sha256']=='ac2f90bc408b5fd6dd753880fb79becee811de5c2f7cee0494800f27f4cbbd4e',
           'PARENT_NATIVE_STATUS')
        return saved

def run_job(cmd,path,seconds,code):
    with Path(path).open('xb') as stream:
        proc=subprocess.Popen(cmd,cwd=str(code),stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
        try:rc=proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait()
            raise RuntimeError('STOP_C6A_JOB_TIMEOUT_'+Path(path).name)
    text=Path(path).read_text(errors='replace')
    print(text[-12000:],flush=True)
    ck(rc==0,'JOB_FAILED_'+Path(path).name)
    return text

def pack(code,work,docs,result):
    result=Path(result);part=result.with_name(result.name+'.partial')
    for f in (result,part):secure(f);ck(not f.exists(),'ZIP_ALREADY_EXISTS')
    data={}
    for prefix,root in [('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)]:
        for p in sorted(root.rglob('*')):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():data[prefix+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
    ck(100<len(data)<500 and sum(map(len,data.values()))<80000000,'OUTPUT_SCOPE')
    man={name:{'sha256':sha(b),'bytes':len(b)} for name,b in sorted(data.items())}
    with zipfile.ZipFile(part,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,b in sorted(data.items()):z.writestr(ID+'/'+k,b)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(man,indent=2,sort_keys=True)+'\n')
    with zipfile.ZipFile(part) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+x for x in data}|
           {ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_CRC_SCOPE')
        for k,v in man.items():
            b=z.read(ID+'/'+k)
            ck(len(b)==v['bytes'] and sha(b)==v['sha256'],'RESULT_MEMBER_'+k)
    os.link(part,result);part.unlink()
    return len(man),file_sha(result)

def install(package,pin,base):
    base=Path(base);secure(base);ck(base.is_dir(),'BASE')
    for x in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        f=base/x;secure(f);ck(f.is_dir(),'BASE_FOLDER_'+x)
    release=release_read(package,pin)
    sourcepath=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
    parent=parent_read(sourcepath)
    dep=json.loads(release['DEPENDENCIES_C6A.json'])
    sources={n[4:]:b for n,b in parent.items() if n.startswith('KOD/')}
    ck(dep['parent_sha256']==PIN_PARENT and dep['parent_manifest_count']==270
       and dep['parent_code_count']==179 and dep['copy_parent_state_not_reexecute'] is True
       and dep['preserve_parent_code_bytewise'] is True and
       len(sources)==179 and set(sources)==set(dep['parent_code_sha256']),
       'DEP_ROOT_AND_SOURCE_SCOPE')
    ck(not (set(sources)&REQ),'SOURCE_NAME_COLLISION')
    for name,blob in sources.items():
        q=PurePosixPath(name)
        ck(not q.is_absolute() and '..' not in q.parts and '\\' not in name and
           sha(blob)==dep['parent_code_sha256'][name],'SOURCE_PIN_'+name)
    copied={n[len('WYNIKI/WORK/'):]:b for n,b in parent.items() if n.startswith('WYNIKI/WORK/')}
    ck('LIVE.sqlite' in copied and len(copied)>20,'PARENT_WORK_SCOPE')
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    result=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
    pkgcopy=base/'narzedzia'/(ID+'.zip')
    for f in (code.parent,work.parent,docs,result,stop,pkgcopy,
              result.with_name(result.name+'.partial'),stop.with_name(stop.name+'.partial')):
        secure(f);ck(not f.exists(),'DESTINATION_EXISTS_'+f.name)
    print('C6A_INPUTS=PASS_NATIVE_C5Z_270_MANIFEST_179_ORIGINAL_SOURCE_PINS',flush=True)
    code.mkdir(parents=True);work.mkdir(parents=True);docs.mkdir()
    try:
        for name,b in {**sources,**{n:v for n,v in release.items() if n not in DOCS}}.items():
            dest=code/name;dest.parent.mkdir(parents=True,exist_ok=True);write_once(dest,b)
        for name,b in copied.items():
            dest=work/name;dest.parent.mkdir(parents=True,exist_ok=True);write_once(dest,b)
        for name in DOCS:write_once(docs/name,release[name])
        write_once(pkgcopy,Path(package).read_bytes())
        py=sys.executable;flags=['-I','-B','-S']
        st=run_job([py,*flags,str(code/'SELFTEST_C6A.py'),'--code',str(code)],
                    docs/'SELFTEST_CONSOLE.log',45,code)
        ck('PASS_SELFTEST_C6A' in st,'SELFTEST_SIGNATURE')
        r=run_job([py,*flags,str(code/'RUN_C6A.py'),'--work',str(work),'--code',str(code)],
                  docs/'RUN_CONSOLE.log',150,code)
        ck('PASS_LOCAL_C6A_CONSTRUCTIVE_MULTIH_CP_ROTATE_CRASH' in r,'RUN_SIGNATURE')
        a=run_job([py,*flags,str(code/'AUDIT_C6A.py'),'--work',str(work),'--code',str(code),
                   '--parent',str(sourcepath)],docs/'AUDIT_CONSOLE.log',90,code)
        ck('PASS_INDEPENDENT_OFFLINE_C6A' in a,'AUDIT_SIGNATURE')
        n=run_job([py,*flags,str(code/'NEGATIVES_C6A.py'),'--work',str(work),'--code',str(code),
                   '--parent',str(sourcepath)],docs/'NEGATIVES_CONSOLE.log',180,code)
        ck('PASS_C6A_SEMANTIC_FALSIFICATIONS' in n,'NEGATIVE_SIGNATURE')
        report=json.loads((work/'REPORT_C6A.json').read_text())
        audit=json.loads((work/'AUDIT_RESULT_C6A.json').read_text())
        neg=json.loads((work/'NEGATIVE_RESULT_C6A.json').read_text())
        ck(report['status'].startswith('PASS_LOCAL_C6A_') and
           audit['status']=='PASS_INDEPENDENT_OFFLINE_C6A' and
           neg['count']==24 and all(x['rejected'] for x in neg['cases']),
           'FINAL_ACCEPTANCE_RECORDS')
        status={'status':'PASS_NATIVE_BOUNDED_C6A_CONSTRUCTIVE_MULTIH_CRASH',
          'parent_native_sha256':PIN_PARENT,'release_sha256':pin,'parent_manifest':270,
          'source_code_preserved':179,'local_report':report,
          'independent_audit':audit,'negative_rejected':neg['count'],
          'limits':report['limits']}
        write_once(docs/'NATIVE_STATUS.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode())
        num,digest=pack(code,work,docs,result)
        print('C6A_NATIVE=PASS_CONSTRUCTIVE_MULTI_H_CHILDREN_CP1_CP2_FENCED_REAL_SIGKILL',flush=True)
        print('C6A_AUDIT=PASS_INDEPENDENT_EK_19_GRAPH_ORIGINS_24_MUTATIONS',flush=True)
        print('C6A_RESULT_MANIFEST='+str(num)+'_OF_'+str(num)+'_PASS',flush=True)
        print('C6A_RESULT_SHA256='+digest,flush=True)
        print('C6A_RESULT_FILE='+str(result),flush=True)
        print('C6A_FINAL=PASS_NATIVE_BOUNDED_CONSTRUCTIVE_MULTIH_CP_CRASH_NOT_FULL_P1',flush=True)
    except BaseException as exc:
        try:
            diag={'status':'STOP_C6A','exception':str(exc),'phase':'APPEND_ONLY_NATIVE_EXPERIMENT',
                  'parent_sha256':PIN_PARENT,'release_sha256':pin}
            with zipfile.ZipFile(stop,'x',zipfile.ZIP_DEFLATED) as z:
                z.writestr('STOP_C6A.json',json.dumps(diag,indent=2))
                for f in sorted(docs.glob('*.log')):z.write(f,f.name)
                if (work/'REPORT_C6A.json').exists():z.write(work/'REPORT_C6A.json','REPORT_C6A.json')
            print('C6A_STOP_ZIP='+str(stop),flush=True)
        except Exception as e:print('C6A_STOP_ZIP_UNAVAILABLE='+str(e),flush=True)
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True)
    p.add_argument('--base',required=True);x=p.parse_args();install(x.package,x.pin,x.base)
