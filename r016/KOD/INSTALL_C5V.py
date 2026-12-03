"""C5V pinned, single-use append-only installer. Only validates parents; never modifies them.
Stops before project writes if any source/manifest/pin is missing or corrupted.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C5W_C5V_ONE_LEDGER_CAUSAL_RECOVERY_R001_20261030'
U='P1_R070C5V_C5U_BOUNDED_GRAMMAR_RECOVERY_R001_20261030'
S='P1_R070C5T_C5S_CONTINUOUS_MULTIH_CHILDREN_R001_20261029'
H='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
O='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={U:'5adeda8fb2b8b0d612bcf7d344a9ea79886ef8fd65492e3afe85b26bbe3d3688',
      S:'323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6',
      H:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',
      O:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
COUNTS={U:194,S:156,H:105,O:32}
REQ={'RUN_C5V.py','AUDIT_C5V.py','NEGATIVES_C5V.py','SELFTEST_C5V.py',
     'INSTALL_C5V.py','DEPENDENCIES_C5V.json','CLAIM_MATRIX_C5V.json',
     'README_C5V.md','PROTOKOL_C5V.md'}
def ck(v,why):
    if not v:raise RuntimeError('STOP_C5V_'+why)
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()
def safe_path(path):
    p=Path(path)
    ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def read_zip(path,root,pin,release=False):
    path=Path(path);safe_path(path)
    ck(path.is_file() and 0<path.stat().st_size<(2000000 if release else 6000000) and file_sha(path)==pin,'PIN_'+root)
    with zipfile.ZipFile(path) as z:
        infos=z.infolist();names=[x.filename for x in infos]
        ck(len(infos)==len(set(names)) and 0<len(infos)<300 and sum(i.file_size for i in infos)<32000000,'ZIP_SCOPE_'+root)
        for i in infos:
            p=PurePosixPath(i.filename)
            ck(not i.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root and
               '..' not in p.parts and '\\' not in i.filename and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_ENTRY_'+root)
        ck(z.testzip() is None,'CRC_'+root)
        marker=root+('/MANIFEST_SHA256.txt' if release else '/MANIFEST_RESULT_SHA256.json')
        ck(marker in names,'MANIFEST_MISSING_'+root)
        if release:
            lines=z.read(marker).decode('ascii').splitlines();out={}
            ck(len(lines)==len(REQ),'RELEASE_COUNT')
            for line in lines:
                h,sep,name=line.partition('  ')
                ck(sep=='  ' and re.fullmatch('[a-f0-9]{64}',h) and name in REQ and name not in out,'RELEASE_MANIFEST')
                raw=z.read(root+'/'+name);ck(sha(raw)==h,'RELEASE_MEMBER_SHA_'+name);out[name]=raw
            ck(set(names)=={marker}|{root+'/'+x for x in REQ},'RELEASE_EXACT_SCOPE')
        else:
            manifest=json.loads(z.read(marker));out={}
            ck(len(manifest)==COUNTS[root] and set(names)=={marker}|{root+'/'+x for x in manifest},'PARENT_EXACT_SCOPE_'+root)
            for name,details in manifest.items():
                raw=z.read(root+'/'+name)
                ck(len(raw)==details['bytes'] and sha(raw)==details['sha256'],'PARENT_MEMBER_'+root+'_'+name)
                out[name]=raw
            native=json.loads(out['DOKUMENTACJA/NATIVE_STATUS.json'])
            ck(native['status'].startswith('PASS_NATIVE'),'PARENT_NOT_NATIVE_'+root)
        return out

def write_new(path,contents):
    path=Path(path);safe_path(path);ck(not path.exists(),'FILE_EXISTS_'+path.name)
    with path.open('xb') as f:f.write(contents);f.flush();os.fsync(f.fileno())
def output_zip(code,work,docs,out):
    out=Path(out);partial=out.with_name(out.name+'.partial');safe_path(out)
    ck(not out.exists() and not partial.exists(),'OUTPUT_ALREADY_EXISTS')
    entries={}
    for label,folder in [('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)]:
        if not folder.exists():continue
        for p in folder.rglob('*'):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():entries[label+'/'+p.relative_to(folder).as_posix()]=p.read_bytes()
    ck(0<len(entries)<500 and sum(map(len,entries.values()))<60000000,'OUTPUT_LIMIT')
    manifest={k:{'sha256':sha(v),'bytes':len(v)} for k,v in sorted(entries.items())}
    with zipfile.ZipFile(partial,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,v in sorted(entries.items()):z.writestr(ID+'/'+k,v)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    with zipfile.ZipFile(partial) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in entries}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_ZIP_CRC_SCOPE')
        for k,m in manifest.items():
            raw=z.read(ID+'/'+k);ck(len(raw)==m['bytes'] and sha(raw)==m['sha256'],'RESULT_SHA_'+k)
    os.link(partial,out);partial.unlink();return len(manifest),file_sha(out)

def job(cmd,log,seconds,code):
    log=Path(log)
    with log.open('xb') as f:
        proc=subprocess.Popen(cmd,cwd=str(code),stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:r=proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait()
            raise RuntimeError('STOP_C5V_TIMEOUT_'+log.stem)
    txt=log.read_text(errors='replace')
    print(txt[-10000:],flush=True)
    ck(r==0,'JOB_FAILED_'+log.stem)
    return txt

def install(package,pin,base):
    base=Path(base);safe_path(base);ck(base.is_dir(),'BASE_ABSENT')
    for name in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        safe_path(base/name);ck((base/name).is_dir(),'BASE_STRUCTURE_'+name)
    release=read_zip(package,ID,pin,True)
    parents={};paths={}
    for name in (U,S,H,O):
        path=base/'do_odeslania'/(name+'_WYNIKI.zip')
        parents[name]=read_zip(path,name,PINS[name]);paths[name]=path
    deps=json.loads(release['DEPENDENCIES_C5V.json'])
    ck(deps['parents']==PINS and len(deps['original_sources'])==141 and deps['original_count']==141,'DEPENDENCIES_SCOPE')
    sources={}
    for name,digest in deps['original_sources'].items():
        p=PurePosixPath(name)
        ck(not p.is_absolute() and '..' not in p.parts and name not in release and '\\' not in name,'DEPENDENCY_PATH')
        raw=parents[U]['KOD/'+name];ck(sha(raw)==digest,'DEP_SHA_'+name);sources[name]=raw
    code=base/'narzedzia'/ID/'KOD';work=base/'wyniki'/ID/'WORK';docs=base/'dokumentacja'/ID
    output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
    archive=base/'narzedzia'/(ID+'.zip')
    targets=(code.parent,work.parent,docs,output,output.with_name(output.name+'.partial'),stop,stop.with_name(stop.name+'.partial'),archive)
    for p in targets:safe_path(p);ck(not p.exists(),'ALREADY_EXISTS_'+p.name)
    print('C5V_INPUTS=PASS_RELEASE_9_PARENT_MANIFESTS_AND_141_NATIVE_SOURCE_PINS',flush=True)
    code.mkdir(parents=True);work.parent.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for n,raw in {**sources,**release}.items():
            dest=docs/n if n in ('README_C5V.md','PROTOKOL_C5V.md','CLAIM_MATRIX_C5V.json') else code/n
            dest.parent.mkdir(parents=True,exist_ok=True);write_new(dest,raw)
        write_new(archive,Path(package).read_bytes());ck(file_sha(archive)==pin,'COPIED_RELEASE_SHA')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5V.py')],docs/'SELFTEST_CONSOLE.log',100,code)
        args=['--work',str(work),'--code',str(code),'--parent-s',str(paths[S]),'--parent-h',str(paths[H]),'--parent-o',str(paths[O])]
        job(py+[str(code/'RUN_C5V.py')]+args,docs/'RUN_CONSOLE.log',450,code)
        job(py+[str(code/'AUDIT_C5V.py'),'--work',str(work),'--code',str(code)],docs/'AUDIT_CONSOLE.log',180,code)
        job(py+[str(code/'NEGATIVES_C5V.py'),'--work',str(work),'--code',str(code)],docs/'NEGATIVES_CONSOLE.log',300,code)
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().splitlines()[-1])
        attack=json.loads((docs/'NEGATIVES_CONSOLE.log').read_text().splitlines()[-1])
        report=json.loads((work/'REPORT_C5V.json').read_text())
        ck(audit['status']=='PASS_OFFLINE_C5V_CAUSAL_CAPABILITY' and audit['physical_origin_independent_ek']==12 and
           audit['finite_graph_domain_points_verified']==76 and audit['family_sizes']==[4,2,2,0,1] and
           audit['certified_novel_issues']==2 and audit['prefix_events_immutable']==213 and
           attack['status']=='PASS_C5V_MUTATIONS_REJECTED' and attack['count']==20 and
           report['one_continuous_db'] is True and report['snapshot_forks']==0 and
           report['all_h_false_then_recovery'] is True and report['other_tenant_fence_unchanged'] is True,'ACCEPTANCE')
        ck(all(file_sha(paths[k])==PINS[k] for k in PINS),'PARENTS_CHANGED')
        status={'phase':'C5V_R001','status':'PASS_NATIVE_BOUNDED_ONE_LEDGER_CAUSAL_RECOVERY',
                'release_sha256':pin,'parents':PINS,'audit':audit,
                'semantic_mutations_rejected':attack['count'],'limits':report['limits'],
                'note':'Native means actual machine executing installer; tests from model environment do not imply acceptance on user iMac.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(status,sort_keys=True,indent=2)+'\n').encode())
        count,digest=output_zip(code,work,docs,output)
        print('C5V_NATIVE=PASS_FRESH_ONE_LEDGER_EMPTY_H_REFINE_RECERTIFIED',flush=True)
        print('C5V_AUDIT=PASS_EDMONDS_KARP_12_ORIGINS_76_REGION_POINTS',flush=True)
        print('C5V_TAMPER=20_OF_20_REJECTED',flush=True)
        print('C5V_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C5V_RESULT_SHA256='+digest,flush=True)
        print('C5V_RESULT_FILE='+str(output),flush=True)
        print('C5V_FINAL=PASS_NATIVE_BOUNDED_ONE_LEDGER_CAUSAL_RECOVERY_NOT_FULL_P1',flush=True)
    except Exception as err:
        print('C5V_INSTALL_ERROR='+str(err),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','error':str(err)},indent=2)+'\n').encode())
            count,digest=output_zip(code,work,docs,stop)
            print('C5V_STOP_RESULT_FILE='+str(stop),flush=True)
            print('C5V_STOP_RESULT_SHA256='+digest,flush=True)
        except Exception as secondary:print('C5V_STOP_DIAGNOSTICS_FAILED='+str(secondary),flush=True)
        raise
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('package','pin','base'):p.add_argument('--'+name,required=True)
    try:install(**vars(p.parse_args()))
    except Exception as exc:print(str(exc),flush=True);raise SystemExit(2)
