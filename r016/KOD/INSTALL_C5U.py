"""One-shot C5U installation. Append-only; no historical experiment reruns."""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C5V_C5U_BOUNDED_GRAMMAR_RECOVERY_R001_20261030'
PT='P1_R070C5U_C5T_LIVE_EMPTY_FAMILY_R001_20261029'
PS='P1_R070C5T_C5S_CONTINUOUS_MULTIH_CHILDREN_R001_20261029'
PH='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
PO='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={PT:'395135373f2e3284b0037d58dd060d16bdd39f0b54cb04947ac223f1e46c326f',
PS:'323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6',
PH:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',
PO:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
PARENT_COUNTS={PT:169,PS:156,PH:105,PO:32}
REQ={'AUDIT_C5U.py','AUDIT_WIRE_C5U.py','DEPENDENCIES_C5U.json','FAMILY_C5U.py','GATE_C5U.py',
'LANGUAGE_C5U.py','REFINEMENT_POLICY_C5U.json','RUN_C5U.py','SELFTEST_C5U.py','NEGATIVES_C5U.py',
'INSTALL_C5U.py','README_C5U.md','PROTOKOL_C5U.md'}
def ck(q,why):
    if not q:raise RuntimeError('STOP_C5U_'+why)
def sha(b):return hashlib.sha256(b).hexdigest()
def fsha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for v in iter(lambda:f.read(1048576),b''):h.update(v)
    return h.hexdigest()
def safe_path(p):
    p=Path(p)
    ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def load_zip(path,root,pin,release=False):
    path=Path(path);safe_path(path);ck(path.is_file() and 0<path.stat().st_size<5000000 and fsha(path)==pin,'ZIP_SHA_'+root)
    with zipfile.ZipFile(path) as z:
        ii=z.infolist();nn=[i.filename for i in ii]
        ck(len(nn)==len(set(nn)) and 0<len(nn)<250 and sum(i.file_size for i in ii)<16000000,'ZIP_LIMIT')
        for i in ii:
            p=PurePosixPath(i.filename)
            ck(not i.is_dir() and not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and
               p.parts[0]==root and len(p.parts)>=2 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_PATH')
        ck(z.testzip() is None,'ZIP_CRC')
        if release:
            marker=root+'/MANIFEST_SHA256.txt';lines=z.read(marker).decode('ascii').splitlines();out={}
            ck(len(lines)==len(REQ),'RELEASE_COUNT')
            for line in lines:
                h,sep,n=line.partition('  ')
                ck(sep=='  ' and re.fullmatch('[a-f0-9]{64}',h) and n in REQ and n not in out,'RELEASE_MANIFEST')
                out[n]=z.read(root+'/'+n);ck(sha(out[n])==h,'RELEASE_MEMBER_'+n)
            ck(set(nn)=={marker}|{root+'/'+n for n in out} and set(out)==REQ,'RELEASE_SCOPE');return out
        marker=root+'/MANIFEST_RESULT_SHA256.json';m=json.loads(z.read(marker));out={}
        ck(len(m)==PARENT_COUNTS[root] and set(nn)=={marker}|{root+'/'+n for n in m},'PARENT_SCOPE')
        for n,v in m.items():
            out[n]=z.read(root+'/'+n);ck(len(out[n])==v['bytes'] and sha(out[n])==v['sha256'],'PARENT_MEMBER')
        ck(json.loads(out['DOKUMENTACJA/NATIVE_STATUS.json'])['status'].startswith('PASS_NATIVE'),'PARENT_NATIVE')
        return out

def write_new(path,b):
    path=Path(path);safe_path(path);ck(not path.exists(),'PREEXISTING_'+path.name)
    with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def pack(code,work,docs,dest):
    dest=Path(dest);tmp=dest.with_name(dest.name+'.partial');safe_path(dest)
    ck(not dest.exists() and not tmp.exists(),'OUTPUT_EXISTS')
    entries={}
    for tag,d in [('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)]:
        if not d.exists():continue
        for p in d.rglob('*'):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():entries[tag+'/'+p.relative_to(d).as_posix()]=p.read_bytes()
    ck(0<len(entries)<400 and sum(len(v) for v in entries.values())<64000000,'OUTPUT_SIZE')
    m={k:{'bytes':len(v),'sha256':sha(v)} for k,v in sorted(entries.items())}
    with zipfile.ZipFile(tmp,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,v in sorted(entries.items()):z.writestr(ID+'/'+k,v)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(m,sort_keys=True,indent=2)+'\n')
    with zipfile.ZipFile(tmp) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in entries}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC_SCOPE')
        for k,v in m.items():ck(sha(z.read(ID+'/'+k))==v['sha256'] and len(z.read(ID+'/'+k))==v['bytes'],'OUTPUT_MEMBER')
    os.link(tmp,dest);tmp.unlink();return len(m),fsha(dest)

def job(cmd,log,timeout):
    with log.open('xb') as f:
        p=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,cwd=str(Path(cmd[4]).parent),start_new_session=True)
        try:r=p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.wait()
            raise RuntimeError('STOP_C5U_JOB_TIMEOUT_'+log.stem)
    text=log.read_text()
    if r==0 and log.stem=='AUDIT_CONSOLE':
        result=json.loads(text.splitlines()[-1]);print(json.dumps({k:v for k,v in result.items() if k!='negative_cases'},sort_keys=True),flush=True)
    else:print(text[-14000:],flush=True)
    if r!=0:
        try:os.killpg(p.pid,signal.SIGTERM)
        except ProcessLookupError:pass
    ck(r==0,'JOB_FAILED_'+log.stem)


def install(package,pin,base):
    base=Path(base);safe_path(base);ck(base.is_dir(),'BASE')
    for n in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        safe_path(base/n);ck((base/n).is_dir(),'BASE_STRUCTURE_'+n)
    release=load_zip(package,ID,pin,True)
    parents={};paths={}
    for name in (PT,PS,PH,PO):
        path=base/'do_odeslania'/(name+'_WYNIKI.zip')
        parents[name]=load_zip(path,name,PINS[name]);paths[name]=path
    dep=json.loads(release['DEPENDENCIES_C5U.json'])
    ck(dep['parent_id']==PT and dep['parent_sha256']==PINS[PT] and len(dep['files'])==130,'DEPENDENCIES')
    sources={}
    for name,digest in dep['files'].items():
        p=PurePosixPath(name)
        ck(not p.is_absolute() and '..' not in p.parts and '\\' not in name and name not in release,'DEPENDENCY_PATH')
        raw=parents[PT]['KOD/'+name]
        ck(sha(raw)==digest,'DEPENDENCY_HASH_'+name);sources[name]=raw
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    out=base/'do_odeslania'/(ID+'_WYNIKI.zip');stopout=base/'do_odeslania'/(ID+'_STOP.zip')
    archive=base/'narzedzia'/(ID+'.zip')
    for p in (code.parent,work.parent,docs,out,out.with_name(out.name+'.partial'),stopout,
              stopout.with_name(stopout.name+'.partial'),archive):
        safe_path(p);ck(not p.exists(),'PREEXISTING_'+p.name)
    print('C5U_INPUTS=PASS_RELEASE_MANIFEST_13_PARENT_MANIFESTS_130_SOURCE_PINS',flush=True)
    code.mkdir(parents=True);work.parent.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for n,raw in {**release,**sources}.items():
            dest=docs/n if n in ('README_C5U.md','PROTOKOL_C5U.md') else code/n
            dest.parent.mkdir(parents=True,exist_ok=True);write_new(dest,raw)
        write_new(archive,Path(package).read_bytes());ck(fsha(archive)==pin,'COPY_SHA')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5U.py')],docs/'SELFTEST_CONSOLE.log',90)
        args=['--work',str(work),'--code',str(code),'--parent',str(paths[PT]),'--parent-s',str(paths[PS]),
              '--parent-h',str(paths[PH]),'--parent-o',str(paths[PO])]
        job(py+[str(code/'RUN_C5U.py')]+args,docs/'RUN_CONSOLE.log',240)
        job(py+[str(code/'AUDIT_C5U.py')]+args+['--negative'],docs/'AUDIT_CONSOLE.log',300)
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().splitlines()[-1]);report=json.loads((work/'REPORT.json').read_text())
        ck(audit['status']=='PASS_INDEPENDENT_OFFLINE_C5U' and audit['semantic_mutations_rejected']==26
           and audit['new_paid_origin_calls']==12 and audit['new_http_events']==50 and audit['new_certified_deliveries']==2
           and audit['post_issue_paid_matches']==2 and audit['receiver_effects_total']==10
           and audit['bounded_language_sizes']==[23,38] and audit['coarse_counterexample_retained'] is True
           and audit['runtime_invalid_recoveries_rejected']==5 and audit['immutable_baseline_events']==213
           and audit['baseline_semantics_reaudited'] is True and audit['original_g1_unchanged'] is True,'ACCEPTANCE')
        ck(all(fsha(paths[n])==PINS[n] for n in paths),'PARENTS_UNCHANGED')
        status={'phase':'C5U_R001','status':'PASS_NATIVE_BOUNDED_GRAMMAR_RECOVERY','release_sha256':pin,
                'parents':PINS,'audit':audit,'limits':report['limits'],
                'note':'Native refers to the actual host executing this installer; sandbox QA is not acceptance on the user iMac.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(status,sort_keys=True,indent=2)+'\n').encode())
        count,digest=pack(code,work,docs,out)
        print('C5U_NATIVE=PASS_NEGATIVE_PRESERVED_REFINEMENT_VALIDATED_RECERTIFIED',flush=True)
        print('C5U_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_26_MUTATIONS',flush=True)
        print('C5U_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C5U_RESULT_SHA256='+digest,flush=True)
        print('C5U_RESULT_FILE='+str(out),flush=True)
        print('C5U_FINAL=PASS_NATIVE_BOUNDED_GRAMMAR_RECOVERY_NOT_FULL_P1',flush=True)
    except Exception as e:
        print(str(e),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','error':str(e)},indent=2)+'\n').encode())
            n,h=pack(code,work,docs,stopout)
            print('C5U_STOP_RESULT_FILE='+str(stopout),flush=True)
            print('C5U_STOP_RESULT_SHA256='+h,flush=True)
        except Exception as secondary:print('C5U_STOP_DIAGNOSTIC_UNAVAILABLE='+str(secondary),flush=True)
        raise
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
    try:install(**vars(p.parse_args()))
    except Exception as e:
        print(str(e),flush=True);raise SystemExit(2)
