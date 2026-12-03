"""C5R append-only installer. Four parents and 96 source files verified before writes."""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C5S_C5R_LATEST_LEGAL_CHECKPOINT_R001_20261029'
PQ='P1_R070C5R_C5Q_CONTINUOUS_GRAPH_REAL_CRASH_R001_20261029'
PP='P1_R070C5Q_C5P_NATIVE_GRAPH_CAUSAL_TRUST_R001_20261029'
PH='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
PO='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={PQ:'00a6ca90a8b4a2d1c899a92758e9c988cf5b0fe0460d22ad57f6819da5b6e2e4',PP:'47e2e586a91727e5a925e50f9fd788ebb076a8766a554d9cd5c7c981f8e67a16',
      PH:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',
      PO:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
PARENT_COUNTS={PQ:132,PP:126,PH:105,PO:32}
REQ=set(['AUDIT_C5R.py', 'AUDIT_GRAPH_C5R.py', 'AUDIT_SELECT_C5R.py', 'CLIENT_C5R.py', 'COMMON_C5R.py', 'CP_C5R.py', 'DEPENDENCIES_C5R.json', 'GATE_C5R.py', 'INSTALL_C5R.py', 'ISSUER_C5R.py', 'PROTOKOL_C5R.md', 'README_C5R.md', 'RUN_C5R.py', 'SELFTEST_C5R.py', 'WORKER_C5R.py'])
def ck(q,why):
    if not q:raise RuntimeError('STOP_C5R_'+why)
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
            raise RuntimeError('STOP_C5R_JOB_TIMEOUT_'+log.stem)
    print(log.read_text()[-6000:],flush=True);ck(r==0,'JOB_FAILED_'+log.stem)

def install(package,pin,base):
    base=Path(base);safe_path(base);ck(base.is_dir(),'BASE')
    for n in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        safe_path(base/n);ck((base/n).is_dir(),'BASE_STRUCTURE_'+n)
    release=load_zip(package,ID,pin,True)
    parents={};paths={}
    for name in (PQ,PP,PH,PO):
        path=base/'do_odeslania'/(name+'_WYNIKI.zip')
        parents[name]=load_zip(path,name,PINS[name]);paths[name]=path
    dep=json.loads(release['DEPENDENCIES_C5R.json'])
    ck(dep['parent_id']==PQ and dep['parent_sha256']==PINS[PQ] and len(dep['files'])==96,'DEPENDENCIES')
    sources={}
    for name,digest in dep['files'].items():
        p=PurePosixPath(name)
        ck(not p.is_absolute() and '..' not in p.parts and '\\' not in name and name not in release,'DEPENDENCY_PATH')
        raw=parents[PQ]['KOD/'+name]
        ck(sha(raw)==digest,'DEPENDENCY_HASH_'+name);sources[name]=raw
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    out=base/'do_odeslania'/(ID+'_WYNIKI.zip');stopout=base/'do_odeslania'/(ID+'_STOP.zip')
    archive=base/'narzedzia'/(ID+'.zip')
    for p in (code.parent,work.parent,docs,out,out.with_name(out.name+'.partial'),stopout,
              stopout.with_name(stopout.name+'.partial'),archive):
        safe_path(p);ck(not p.exists(),'PREEXISTING_'+p.name)
    code.mkdir(parents=True);work.parent.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for n,raw in {**release,**sources}.items():
            dest=docs/n if n in ('README_C5R.md','PROTOKOL_C5R.md') else code/n
            dest.parent.mkdir(parents=True,exist_ok=True);write_new(dest,raw)
        write_new(archive,Path(package).read_bytes());ck(fsha(archive)==pin,'COPY_SHA')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5R.py')],docs/'SELFTEST_CONSOLE.log',60)
        args=['--work',str(work),'--code',str(code),'--parent',str(paths[PQ]),'--parent-p',str(paths[PP]),
              '--parent-h',str(paths[PH]),'--parent-o',str(paths[PO])]
        job(py+[str(code/'RUN_C5R.py')]+args,docs/'RUN_CONSOLE.log',240)
        job(py+[str(code/'AUDIT_C5R.py')]+args+['--negative'],docs/'AUDIT_CONSOLE.log',300)
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().splitlines()[-1])
        report=json.loads((work/'REPORT.json').read_text())
        ck(audit['status']=='PASS_INDEPENDENT_OFFLINE_C5R' and audit['semantic_mutations_rejected']==32
           and audit['fresh_graph_origins']==23 and audit['novel_delivered_states']==3
           and audit['actual_sigkill_returncodes']==[-9,-9] and audit['main_history_databases']==1
           and audit['snapshot_forks']==0 and audit['final_authority_off'] is True
           and audit['automatic_cp_stage_counts']=={'CP1':1,'CP2':6,'CP3':1} and audit['selection_denials']==2,'ACCEPTANCE')
        ck(all(fsha(paths[n])==PINS[n] for n in paths),'PARENTS_UNCHANGED')
        status={'phase':'C5R_R001','status':'PASS_NATIVE_BOUNDED_LATEST_LEGAL_CHECKPOINT_CONTINUOUS',
                'release_sha256':pin,'parents':PINS,'audit':audit,'limits':report['limits'],
                'note':'Native means the actual host running this installer; a sandbox test is not acceptance on the user iMac.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(status,sort_keys=True,indent=2)+'\n').encode())
        count,digest=pack(code,work,docs,out)
        print('C5R_NATIVE=PASS_NATIVE_SELECTOR_CP1_CP2_CP3_CONTINUOUS_REAL_CRASH',flush=True)
        print('C5R_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_32_SEMANTIC_MUTATIONS',flush=True)
        print('C5R_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C5R_RESULT_SHA256='+digest,flush=True)
        print('C5R_RESULT_FILE='+str(out),flush=True)
        print('C5R_FINAL=PASS_NATIVE_BOUNDED_LATEST_LEGAL_CHECKPOINT_NOT_FULL_P1',flush=True)
    except Exception as e:
        print(str(e),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','error':str(e)},indent=2)+'\n').encode())
            n,h=pack(code,work,docs,stopout)
            print('C5R_STOP_RESULT_FILE='+str(stopout),flush=True)
            print('C5R_STOP_RESULT_SHA256='+h,flush=True)
        except Exception as secondary:
            print('C5R_STOP_DIAGNOSTIC_UNAVAILABLE='+str(secondary),flush=True)
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
    try:install(**vars(p.parse_args()))
    except Exception as e:
        print(str(e),flush=True)
        raise SystemExit(2)
