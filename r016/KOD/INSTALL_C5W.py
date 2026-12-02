"""P1 C5W append-only native installer: validates release and 4 parents BEFORE writes.
Preserves R064A OPT and private heldout. All experiments in new, isolated paths.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C5X_C5W_LATE_ORIGIN_DRIFT_RECOVERY_R001_20261031'
V='P1_R070C5W_C5V_ONE_LEDGER_CAUSAL_RECOVERY_R001_20261030'
S='P1_R070C5T_C5S_CONTINUOUS_MULTIH_CHILDREN_R001_20261029'
H='P1_R070C5I_C5H_OPAQUE_CAUSAL_RELATION_R001_20261028'
O='P1_R070C5P_C5O_CAUSAL_TRUSTED_END_TO_END_R001_20261029'
PINS={V:'3997fa77c7aea9280cce6ab6a3babfa2459c961f597f633ee130482a2f9e370d',
      S:'323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6',
      H:'d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34',
      O:'8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'}
COUNTS={V:201,S:156,H:105,O:32}
REQ={'AUDIT_C5W.py','CLAIM_MATRIX_C5W.json','DEPENDENCIES_C5W.json',
     'INSTALL_C5W.py','NEGATIVES_C5W.py','PROTOKOL_C5W.md',
     'README_C5W.md','RUN_C5W.py','SELFTEST_C5W.py','SERVICE_C5W.py'}

def ck(ok,why):
    if not ok:raise RuntimeError('STOP_C5W_'+why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
def no_symlinks(path):
    p=Path(path)
    ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def read_zip(path,root,pin,release=False):
    p=Path(path);no_symlinks(p)
    ck(p.is_file() and 0<p.stat().st_size<7000000 and file_sha(p)==pin,'PIN_'+root)
    with zipfile.ZipFile(p) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        ck(0<len(names)<400 and len(set(names))==len(names) and
           sum(i.file_size for i in infos)<65000000,'ZIP_SCOPE_'+root)
        for i in infos:
            q=PurePosixPath(i.filename)
            ck(not i.is_dir() and not q.is_absolute() and len(q.parts)>=2 and
               q.parts[0]==root and '..' not in q.parts and '\\' not in i.filename and
               stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_UNSAFE_'+root)
        ck(z.testzip() is None,'ZIP_CRC_'+root)
        marker=root+('/MANIFEST_SHA256.txt' if release else '/MANIFEST_RESULT_SHA256.json')
        ck(marker in names,'MANIFEST_MISSING_'+root)
        out={}
        if release:
            lines=z.read(marker).decode('ascii').splitlines()
            ck(len(lines)==len(REQ),'RELEASE_MANIFEST_COUNT')
            for line in lines:
                dg,sep,name=line.partition('  ')
                ck(sep=='  ' and re.fullmatch('[a-f0-9]{64}',dg) and name in REQ
                   and name not in out,'RELEASE_MANIFEST_FORMAT')
                raw=z.read(root+'/'+name);ck(sha(raw)==dg,'RELEASE_MEMBER_'+name);out[name]=raw
            ck(set(names)=={marker}|{root+'/'+s for s in REQ},'RELEASE_COVERAGE')
        else:
            manifest=json.loads(z.read(marker))
            ck(len(manifest)==COUNTS[root] and
                set(names)=={marker}|{root+'/'+s for s in manifest},'PARENT_COVERAGE_'+root)
            for name,details in manifest.items():
                raw=z.read(root+'/'+name)
                ck(len(raw)==details['bytes'] and sha(raw)==details['sha256'],
                   'PARENT_MEMBER_'+root+'_'+name)
                out[name]=raw
            native=json.loads(out['DOKUMENTACJA/NATIVE_STATUS.json'])
            ck(native['status'].startswith('PASS_NATIVE'),'PARENT_NATIVE_'+root)
        return out

def write_new(p,raw):
    p=Path(p);no_symlinks(p);ck(not p.exists(),'EXISTS_'+p.name)
    with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def job(args,log,seconds,code):
    with Path(log).open('xb') as f:
        proc=subprocess.Popen(args,cwd=str(code),stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:rc=proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait()
            raise RuntimeError('STOP_C5W_TIMEOUT_'+Path(log).name)
    txt=Path(log).read_text(errors='replace')
    print(txt[-11000:],flush=True)
    ck(rc==0,'JOB_FAILED_'+Path(log).name)
    return txt

def output_zip(code,work,docs,out):
    out=Path(out);partial=out.with_name(out.name+'.partial');no_symlinks(out)
    ck(not out.exists() and not partial.exists(),'ARCHIVE_EXISTS')
    entries={}
    for tag,root in [('KOD',code),('WYNIKI/WORK',work),('DOKUMENTACJA',docs)]:
        if not root.is_dir():continue
        for p in root.rglob('*'):
            ck(not p.is_symlink(),'OUTPUT_SYMLINK')
            if p.is_file():entries[tag+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
    ck(0<len(entries)<600 and sum(map(len,entries.values()))<85000000,'OUTPUT_SCOPE')
    manifest={k:{'sha256':sha(v),'bytes':len(v)} for k,v in sorted(entries.items())}
    with zipfile.ZipFile(partial,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for k,v in sorted(entries.items()):z.writestr(ID+'/'+k,v)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
    with zipfile.ZipFile(partial) as z:
        ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in entries}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC')
        for k,v in manifest.items():
            content=z.read(ID+'/'+k)
            ck(len(content)==v['bytes'] and sha(content)==v['sha256'],'OUTPUT_MANIFEST_'+k)
    os.link(partial,out);partial.unlink();return len(manifest),file_sha(out)

def install(package,pin,base):
    base=Path(base);no_symlinks(base);ck(base.is_dir(),'PROJECT_MISSING')
    for x in ('narzedzia','wyniki','dokumentacja','do_odeslania'):
        no_symlinks(base/x);ck((base/x).is_dir(),'PROJECT_STRUCTURE_'+x)
    release=read_zip(package,ID,pin,True)
    parents={};paths={}
    for name in (V,S,H,O):
        path=base/'do_odeslania'/(name+'_WYNIKI.zip')
        parents[name]=read_zip(path,name,PINS[name]);paths[name]=path
    dep=json.loads(release['DEPENDENCIES_C5W.json'])
    ck(dep['parents']==PINS and dep['original_code_count']==147 and
       len(dep['original_code_sha256'])==147 and dep['copy_not_patch'] is True,'DEPENDENCY_ROOT')
    sources={}
    for name,digest in dep['original_code_sha256'].items():
        q=PurePosixPath(name)
        ck(not q.is_absolute() and '..' not in q.parts and '\\' not in name and name not in release,
           'SOURCE_PATH')
        raw=parents[V]['KOD/'+name];ck(sha(raw)==digest,'SOURCE_SHA_'+name);sources[name]=raw
    code=base/'narzedzia'/ID/'KOD'
    work=base/'wyniki'/ID/'WORK'
    docs=base/'dokumentacja'/ID
    result=base/'do_odeslania'/(ID+'_WYNIKI.zip')
    stop=base/'do_odeslania'/(ID+'_STOP.zip')
    archive=base/'narzedzia'/(ID+'.zip')
    targets=[code.parent,work.parent,docs,result,stop,archive,
             result.with_name(result.name+'.partial'),stop.with_name(stop.name+'.partial')]
    for p in targets:no_symlinks(p);ck(not p.exists(),'ALREADY_EXISTS_'+p.name)
    print('C5W_INPUTS=PASS_4_NATIVE_PARENTS_147_ORIGINAL_CODE_SHA256',flush=True)
    code.mkdir(parents=True);work.parent.mkdir(parents=True);docs.mkdir(parents=True)
    try:
        for name,raw in {**sources,**release}.items():
            dst=docs/name if name in ('README_C5W.md','PROTOKOL_C5W.md','CLAIM_MATRIX_C5W.json') else code/name
            dst.parent.mkdir(parents=True,exist_ok=True);write_new(dst,raw)
        write_new(archive,Path(package).read_bytes())
        ck(file_sha(archive)==pin,'RELEASE_COPY_SHA')
        py=[sys.executable,'-I','-B','-S']
        job(py+[str(code/'SELFTEST_C5W.py')],docs/'SELFTEST_CONSOLE.log',80,code)
        args=['--work',str(work),'--code',str(code),'--parent-s',str(paths[S]),
              '--parent-h',str(paths[H]),'--parent-o',str(paths[O])]
        job(py+[str(code/'RUN_C5W.py')]+args,docs/'RUN_CONSOLE.log',650,code)
        job(py+[str(code/'AUDIT_C5W.py'),'--work',str(work),'--code',str(code)],
            docs/'AUDIT_CONSOLE.log',250,code)
        job(py+[str(code/'NEGATIVES_C5W.py'),'--work',str(work),'--code',str(code)],
            docs/'NEGATIVES_CONSOLE.log',300,code)
        audit=json.loads((docs/'AUDIT_CONSOLE.log').read_text().strip().splitlines()[-1])
        negatives=json.loads((docs/'NEGATIVES_CONSOLE.log').read_text().strip().splitlines()[-1])
        report=json.loads((work/'REPORT_C5W.json').read_text())
        ck(audit['status']=='PASS_INDEPENDENT_OFFLINE_C5W' and
           audit['native_physical_origins']==8 and audit['additional_receiver_effects']==3 and
           audit['mathematical_region_points']==27 and audit['policy_mismatch_audits']==1 and
           negatives['status']=='PASS_C5W_20_SEMANTIC_MUTATIONS' and negatives['count']==20 and
           report['one_sqlite_ledger'] and report['old_cert_denied_after_restoration'] and
           report['H_recovery_scoped_to_restored_epoch'] and report['new_policy_learned_after_drift'] is False,
           'SEMANTIC_ACCEPTANCE')
        ck(all(file_sha(paths[k])==PINS[k] for k in PINS),'PARENTS_MUTATED')
        status={'status':'PASS_NATIVE_BOUNDED_C5W_LATE_DRIFT_SCOPED_RESTORATION',
                'phase':'C5W_R001','release_sha256':pin,'parents':PINS,
                'original_code_file_count':147,'audit':audit,
                'semantic_mutations_rejected':negatives['count'],
                'limitations':report['restrictions'],
                'note':'Native means actual execution by installer; local QA does not imply success on user iMac.'}
        write_new(docs/'NATIVE_STATUS.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode())
        count,digest=output_zip(code,work,docs,result)
        print('C5W_NATIVE=PASS_REAL_ORIGIN_DRIFT_QUARANTINE_RESTORED_CONTRACT',flush=True)
        print('C5W_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_8_PHYSICAL_ORIGINS',flush=True)
        print('C5W_TAMPER=20_OF_20_SEMANTIC_MUTATIONS_REJECTED',flush=True)
        print('C5W_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C5W_RESULT_SHA256='+digest,flush=True)
        print('C5W_RESULT_FILE='+str(result),flush=True)
        print('C5W_FINAL=PASS_NATIVE_BOUNDED_LATE_DRIFT_SCOPED_RECOVERY_NOT_FULL_P1',flush=True)
    except BaseException as exc:
        print('C5W_INSTALL_ERROR='+str(exc),flush=True)
        try:
            write_new(docs/'STOP_STATUS.json',(json.dumps({'status':'STOP_NOT_ACCEPTED','error':str(exc)},indent=2)+'\n').encode())
            count,digest=output_zip(code,work,docs,stop)
            print('C5W_STOP_RESULT_FILE='+str(stop),flush=True)
            print('C5W_STOP_RESULT_SHA256='+digest,flush=True)
        except BaseException as secondary:print('C5W_STOP_DIAGNOSTICS_FAILED='+str(secondary),flush=True)
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('package','pin','base'):p.add_argument('--'+name,required=True)
    try:install(**vars(p.parse_args()))
    except BaseException as exc:print(str(exc),flush=True);raise SystemExit(2)
