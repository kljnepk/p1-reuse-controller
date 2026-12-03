#!/usr/bin/env python3
"""R067B one-shot installer and fully supervised native cold comparison.
Use only via pinned SHA/manifest bootstrap. Never overwrites prior project data.
"""
from __future__ import annotations
import hashlib,io,json,os,platform,shutil,subprocess,sys,time,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R067B_EARLY_REUSE_NATIVE_R001_20261021'
REL='P1_R064A_OPT_WYDANIE_20261020_R001'
STEPS=[('MESH_1',1,'OPT'),('MESH_1',1,'EARLY'),
       ('MESH_1',2,'EARLY'),('MESH_1',2,'OPT'),
       ('MESH_2',1,'EARLY'),('MESH_2',1,'OPT'),
       ('MESH_2',2,'OPT'),('MESH_2',2,'EARLY')]

def sha(data):return hashlib.sha256(data).hexdigest()
def need(cond,msg):
    if not cond:raise ValueError(msg)
def write_json(p,v):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_name(p.name+'.writing')
    with tmp.open('w',encoding='utf-8') as f:
        json.dump(v,f,indent=2,ensure_ascii=False,sort_keys=True);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)
def enough(path,bytes_need):return shutil.disk_usage(path).free>=bytes_need

def read_package(blob):
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        entries=z.infolist()
        names=[i.filename for i in entries]
        need(len(names)==len(set(names)) and 10<len(names)<160,'DUPLICATE_OR_EMPTY_ZIP')
        need(all(not i.is_dir() and i.filename.startswith(ID+'/') and
                 '..' not in PurePosixPath(i.filename).parts and
                 not i.filename.startswith('/') and '\\' not in i.filename for i in entries),'ZIP_PATH')
        need(sum(i.file_size for i in entries)<5_000_000,'ZIP_EXPANSION_LIMIT')
        need(z.testzip() is None,'ZIP_CRC')
        manifest_name=ID+'/MANIFEST_SHA256.json'
        manifest=json.loads(z.read(manifest_name))
        need(len(names)==len(manifest)+1 and set(names)==set(ID+'/'+k for k in manifest)|{manifest_name},
             'PACKAGE_MEMBERS')
        payload={}
        for name,record in manifest.items():
            need('..' not in PurePosixPath(name).parts and not name.startswith('/'),'UNSAFE_MANIFEST_NAME')
            data=z.read(ID+'/'+name)
            need(len(data)==record['bytes'] and sha(data)==record['sha256'],'PAYLOAD_SHA:'+name)
            payload[name]=data
        return payload

def supervised(cmd,limit,log):
    started=time.monotonic();out=b'';timed=False
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                       start_new_session=False)
    try:out=p.communicate(timeout=limit)[0]
    except subprocess.TimeoutExpired:
        timed=True
        try:p.terminate()
        except ProcessLookupError:pass
        try:out=p.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            try:p.kill()
            except ProcessLookupError:pass
            out=p.communicate(timeout=5)[0]
    Path(log).write_bytes(out)
    print(out.decode(errors='replace')[-5000:],end='',flush=True)
    return dict(returncode=p.returncode,timeout=timed,process_seconds=time.monotonic()-started)

def output_zip(result_dir,dest):
    # ZIP contains the raw native databases and every generated artefact once.
    result_dir=Path(result_dir);files=sorted(p for p in result_dir.rglob('*') if p.is_file() and not p.is_symlink()
                                     and p.name!='RESULT_FILE_MANIFEST.json')
    manifest={p.relative_to(result_dir).as_posix():{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())}
              for p in files}
    write_json(result_dir/'RESULT_FILE_MANIFEST.json',manifest)
    files.append(result_dir/'RESULT_FILE_MANIFEST.json')
    tmp=Path(str(dest)+'.part')
    with zipfile.ZipFile(tmp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for p in sorted(files):
            z.write(p,ID+'/'+p.relative_to(result_dir).as_posix())
    with zipfile.ZipFile(tmp) as z:
        need(z.testzip() is None,'RESULT_ZIP_CRC')
        need(len(z.namelist())==len(manifest)+1,'RESULT_ZIP_SET')
        for name,row in manifest.items():
            info=z.getinfo(ID+'/'+name)
            need(info.file_size==row['bytes'] and sha(z.read(info))==row['sha256'],
                 'RESULT_ZIP_SHA:'+name)
    os.replace(tmp,dest)
    return sha(Path(dest).read_bytes()), len(manifest)

def main(blob,project,expected_sha):
    project=Path(project)
    if not project.is_dir():raise ValueError('PROJECT_FOLDER_MISSING')
    need(sha(blob)==expected_sha,'PACKAGE_SHA256')
    payload=read_package(blob)
    print('R067B_PACKAGE_SHA_MANIFEST_CRC=PASS',flush=True)
    source_pins=json.loads(payload['SOURCE_PINS_R067B.json'])
    release=project/'wydania'/REL/'kod'
    need(release.is_dir(),'R064A_OPT_RELEASE_NOT_INSTALLED')
    for name,record in source_pins.items():
        disk=release/name
        need(disk.is_file() and not disk.is_symlink(),'MISSING_RELEASE_FILE:'+name)
        need(disk.stat().st_size==record['bytes'] and sha(disk.read_bytes())==record['sha256'],
             'R064A_RELEASE_CODE_DRIFT:'+name)
        name2='kod/'+name
        need(name2 in payload and sha(payload[name2])==record['sha256'],'PACKAGE_BASE_DRIFT:'+name)
    need(len(source_pins)==38,'PINNED_SOURCE_COUNT')
    print('R067B_PINNED_R064A_RELEASE=PASS; SOURCES=38/38',flush=True)
    need(enough(project,2_000_000_000),'INSUFFICIENT_DISK_2GB')
    code=project/'eksperymenty'/ID
    result=project/'wyniki'/ID
    destination=project/'do_odeslania'/(ID+'_WYNIKI.zip')
    need(not code.exists() and not result.exists() and not destination.exists(),
         'EXPERIMENT_ID_ALREADY_EXISTS_DO_NOT_RERUN')
    for parent in (code.parent,result.parent,destination.parent):
        parent.mkdir(parents=True,exist_ok=True)
    # Create and pin separate workspaces. No old file is ever altered.
    code.mkdir();result.mkdir()
    print('R067B_NEW_ID_CREATED; OLD_OPT_READ_ONLY; NO_RETRY',flush=True)
    index=dict(id=ID,project=str(project),platform=platform.platform(),python=sys.version,
               package_sha256=expected_sha,status='PARTIAL_PREPARATION',steps=[],
               limits=dict(each_arm_seconds=240,whole_run_and_tests_seconds=1500,
                           final_audit_seconds=300,free_disk_before=2_000_000_000,
                           free_disk_during=256_000_000),
               retries=0)
    def saveidx():write_json(result/'RUN_INDEX_R067B.json',index)
    error=None;status='NEEDS_REVIEW_PARTIAL'
    try:
        # package's code files are copied from verified in-memory ZIP, never release.
        for name,data in payload.items():
            if name.startswith('kod/'):
                path=code/name[4:];path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(data)
        write_json(result/'PACKAGE_PIN.json',{'sha256':expected_sha,'source_pins':source_pins,
              'code_dir':str(code),'read_only_release':str(release)})
        (result/'WORKLOAD.json').write_bytes(payload['kod/frozen/WORKLOAD.json'])
        (result/'PROTOCOL_R062A.json').write_bytes(payload['kod/frozen/PROTOCOL_R062A.json'])
        saveidx()
        cmd=[sys.executable,'-I','-B',str(code/'TEST_R067B.py')]
        t=supervised(cmd,90,result/'SELFTEST_R067B.log')
        need(t['returncode']==0 and not t['timeout'],'SELFTEST_FAILED')
        index['selftest']=t;index['status']='RUNNING';saveidx()
        test_t0=time.monotonic()
        for task,pair,kind in STEPS:
            need(time.monotonic()-test_t0<1500,'WHOLE_CAMPAIGN_TIMEOUT')
            need(enough(project,256_000_000),'DISK_BUDGET_MID_RUN')
            out=result/(task+'__PAIR'+str(pair)+'__'+kind)
            args=[sys.executable,'-I','-B',str(code/'WORKER_R067B.py'),
                  '--out',str(out),'--task',str(int(task[-1])-1),'--kind',kind]
            print('R067B_ARM_START='+task+'/PAIR'+str(pair)+'/'+kind,flush=True)
            rec=supervised(args,240,result/(task+'__PAIR'+str(pair)+'__'+kind+'.log'))
            rec.update(task=task,pair=pair,kind=kind)
            index['steps'].append(rec);saveidx()
            need(rec['returncode']==0 and not rec['timeout'],'ARM_FAILED:'+task+'/'+str(pair)+'/'+kind)
        index['status']='EXECUTIONS_COMPLETE_AUDIT_PENDING';saveidx()
        # The independent audit process never invokes services or workers.
        audit_cmd=[sys.executable,'-I','-B','-c',
                  "import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);from AUDIT_R067B import audit_all;root=Path(sys.argv[2]);report=audit_all(root);(root/'AUDIT_R067B.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\\n');print('R067B_AUDIT='+report['status']+'; BENEFIT='+report['benefit'])",
                  str(code),str(result)]
        rec=supervised(audit_cmd,300,result/'AUDITOR_R067B.log')
        index['audit_process']=rec
        need(rec['returncode']==0 and not rec['timeout'],'INDEPENDENT_AUDIT_FAILED')
        report=json.loads((result/'AUDIT_R067B.json').read_text())
        need(report['status']=='PASS_SEMANTIC_EQUIVALENCE_R067B','SEMANTIC_NOT_PASSED')
        status='PASS_LOCAL_CANDIDATE' if report['accepted_local'] else 'PASS_NO_LOCAL_NET_GAIN'
        index['status']=status;saveidx()
    except BaseException as exc:
        error=type(exc).__name__+': '+str(exc)
        index['status']=status;index['error']=error;index['traceback']=traceback.format_exc()
        saveidx()
        print('R067B_EXCEPTION='+error,flush=True)
    # PACKAGE PARTIAL DATA, do not rerun. One final result per fresh ID.
    try:
        ziphash,nfiles=output_zip(result,destination)
        print('R067B_RESULT_ZIP='+str(destination),flush=True)
        print('R067B_RESULT_SHA256='+ziphash,flush=True)
        print('R067B_RESULT_FILES='+str(nfiles),flush=True)
        if sys.platform=='darwin':
            try:
                finder=subprocess.run(['/usr/bin/open','-R',str(destination)],timeout=10,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                print('R067B_FINDER_REVEAL='+('OK' if finder.returncode==0 else 'FAILED'),flush=True)
            except BaseException:print('R067B_FINDER_REVEAL=FAILED',flush=True)
        print('R067B_STATUS='+status,flush=True)
        print('R067B_SEND_TERMINAL_AND_RESULT; DO_NOT_RERUN',flush=True)
    except BaseException as exc:
        print('R067B_ARCHIVE_FAILURE='+repr(exc),flush=True)
        print('R067B_PARTIAL_FILES='+str(result),flush=True)
        return 2
    return 0 if status in ('PASS_LOCAL_CANDIDATE','PASS_NO_LOCAL_NET_GAIN') else 2
