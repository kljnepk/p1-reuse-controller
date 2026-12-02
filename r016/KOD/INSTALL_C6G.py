"""C6G R001 append-only installer: verify two native parents and release before writes.
Runs three real origin services, 1024 public physical challenge triplets, the
independent audit and 26 mutation checks. Emits unique WYNIKI or STOP archive.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6I_C6G_LOOPBACK_RECOVERY_R001R1_20261103'
C6E='P1_R070C6F_C6E_CROSS_DOMAIN_CAUSAL_BIND_R001_20261101'
C6F='P1_R070C6G_C6F_JOIN_POLICY_DRIFT_R001_20261101'
PIN_C6E='0a7ac01762b7d65f44c24f6a7314d47cbb63ee63b0637e1d8618ca505e818f3f'
PIN_C6F='4d3af27e9ad17cb14b630f877f12b2c926d9231d0b29ade945b86e89482bb73a'
OLD_FAILED_C6G='P1_R070C6H_C6G_THREE_ORIGIN_STRUCTURAL_BIND_R001_20261102'
OLD_FAILED_STOP_SHA='b1e359264549f4c7e746f920525c709b1b6b13aad22d1565d13a7fbf42ba5b65'
OLD_FAILED_RELEASE_SHA='a9db467b83e886b8bf384314c6c7d007f7b55680601d9cabb90c001d6d5b061b'
RELEASE={
 'GRAMMAR_C6G.py','BASELINE_C6G.py','JOIN_SERVICE_C6G.py','JOINT_ADAPTER_C6G.py',
 'RUN_C6G.py','AUDIT_C6G.py','NEGATIVES_C6G.py','SELFTEST_C6G.py','INSTALL_C6G.py',
 'README_C6G.md','PROTOKOL_C6G.md','CLAIM_MATRIX_C6G.json','ASFILED_GATE_C6G.json','DEPENDENCIES_C6G.json',
 'NET_GUARD_C6G.py','RECOVERY_LINEAGE_C6G.json'
}

def sha(b):return hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(ok,reason):
 if not ok:raise RuntimeError('STOP_C6G_'+reason)
def read_archive(path,root,pin,expected):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<20000000,'MISSING_OR_UNSAFE_'+root)
 ck(sha(path.read_bytes())==pin,'PARENT_SHA_'+root)
 with zipfile.ZipFile(path) as z:
  infos=z.infolist();names=[i.filename for i in infos]
  ck(len(infos)==expected+1 and len(set(names))==len(names) and z.testzip() is None,'PARENT_ZIP_'+root)
  ck(sum(x.file_size for x in infos)<120000000,'PARENT_UNCOMPRESSED_LIMIT_'+root)
  marker=root+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_'+root)
  manifest=json.loads(z.read(marker));ck(len(manifest)==expected,'PARENT_MANIFEST_COUNT_'+root)
  ck(set(names)=={marker}|{root+'/'+x for x in manifest},'PARENT_EXACT_SCOPE_'+root)
  out={}
  for name,meta in manifest.items():
   p=PurePosixPath(name);info=z.getinfo(root+'/'+name)
   ck(not p.is_absolute() and '..' not in p.parts and '\\' not in name and len(p.parts)>=2 and
      not info.is_dir() and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),'PARENT_MEMBER_PATH_'+root)
   b=z.read(root+'/'+name)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_MEMBER_SHA_'+root+'_'+name)
   out[name]=b
 return out

def read_release(path,pin):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<1000000,'RELEASE_FILE')
 ck(sha(path.read_bytes())==pin,'RELEASE_SHA')
 with zipfile.ZipFile(path) as z:
  infos=z.infolist();names=[i.filename for i in infos]
  ck(len(names)==len(RELEASE)+1 and len(set(names))==len(names) and z.testzip() is None,'RELEASE_CRC_SCOPE')
  ck(sum(x.file_size for x in infos)<2000000,'RELEASE_UNCOMPRESSED')
  for i in infos:
   p=PurePosixPath(i.filename)
   ck(not i.is_dir() and not p.is_absolute() and len(p.parts)==2 and p.parts[0]==ID and
      '..' not in p.parts and '\\' not in i.filename and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'RELEASE_MEMBER_PATH')
  marker=ID+'/MANIFEST_SHA256.txt';lines=z.read(marker).decode('ascii').splitlines()
  ck(len(lines)==len(RELEASE),'RELEASE_MANIFEST_COUNT')
  files={}
  for line in lines:
   h,sep,name=line.partition('  ')
   ck(sep=='  ' and len(h)==64 and all(ch in '0123456789abcdef' for ch in h) and name in RELEASE and name not in files,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+name);ck(sha(b)==h,'RELEASE_MEMBER_SHA_'+name);files[name]=b
  ck(set(files)==RELEASE and set(names)=={marker}|{ID+'/'+f for f in RELEASE},'RELEASE_EXACT_PATHS')
 return files

def job(stage,code,docs,name,arguments,timeout):
 logfile=docs/(name+'_C6G.log')
 with logfile.open('xb') as fd:
  try:r=subprocess.run([sys.executable,'-I','-B','-S',str(code/(name+'_C6G.py')),*arguments],
      stdin=subprocess.DEVNULL,stdout=fd,stderr=subprocess.STDOUT,timeout=timeout,cwd=str(code))
  except subprocess.TimeoutExpired:raise RuntimeError('STOP_C6G_TIMEOUT_'+name)
  ck(r.returncode==0,'JOB_'+name+'_EXIT_'+str(r.returncode))
 txt=logfile.read_text(errors='replace')
 for ln in txt.splitlines()[-3:]:print('C6G_'+name+'_'+ln[:1200],flush=True)
 return txt

def create_result(code,work,docs,out):
 members={}
 for origin,prefix in ((code,'KOD'),(work,'WORK/C6G'),(docs,'DOKUMENTACJA')):
  for path in sorted(origin.rglob('*')):
   ck(not path.is_symlink(),'OUTPUT_SYMLINK')
   if path.is_file():members[prefix+'/'+path.relative_to(origin).as_posix()]=path.read_bytes()
 ck(245<=len(members)<400 and sum(map(len,members.values()))<200000000,'OUTPUT_SCOPE')
 manifest={k:{'bytes':len(v),'sha256':sha(v)} for k,v in sorted(members.items())}
 with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
  for name,b in sorted(members.items()):z.writestr(ID+'/'+name,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(manifest)+'\n')
 with zipfile.ZipFile(out) as z:
  ck(z.testzip() is None and len(z.namelist())==len(manifest)+1 and
     set(z.namelist())=={ID+'/'+k for k in manifest}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC')
  for name,meta in manifest.items():
   b=z.read(ID+'/'+name);ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'OUTPUT_MEMBER_SHA')
 return len(manifest)

def stop_archive(base,err,logs,work):
 output=base/'do_odeslania'/(ID+'_STOP.zip')
 if output.exists():return
 try:
  with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as z:
   z.writestr('STOP_C6G.json',js({'status':'STOP_NOT_ACCEPTED','reason':str(err),
    'parent_C6E_sha256':PIN_C6E,'parent_C6F_sha256':PIN_C6F})+'\n')
   for p in logs:
    if p.is_file():z.write(p,'LOGS/'+p.name)
   if work and work.exists():
    for name in ('C6G_CHALLENGE_PROGRESS.jsonl','C6G_CONNECT_GUARD.jsonl'):
     p=work/name
     if p.is_file() and p.stat().st_size<3000000:z.write(p,'DIAG/'+name)
    for sub in ('LIVE_GRAPH/GRAPH_SERVICE.log','LIVE_SQL/SQL_SERVICE.log',
                'LIVE_JOIN/JOIN_SERVICE.log'):
     p=work/sub
     if p.is_file() and p.stat().st_size<2000000:z.write(p,'WORKER_LOGS/'+sub.replace('/','_'))
    for name in ('RUN_REPORT_C6G.json','AUDIT_RESULT_C6G.json','NEGATIVE_RESULT_C6G.json'):
     p=work/name
     if p.is_file():z.write(p,'DIAG/'+name)
  print('C6G_STOP_ZIP='+str(output),flush=True)
 except Exception as ex:print('C6G_STOP_DIAGNOSTIC_FAILED='+repr(ex),flush=True)

def install(package,pin,base):
 base=Path(base);folder=base/'narzedzia';out=base/'do_odeslania';final=folder/ID
 result=out/(ID+'_WYNIKI.zip');stop=out/(ID+'_STOP.zip')
 ck(base.is_dir() and not base.is_symlink() and folder.is_dir() and not folder.is_symlink() and
    out.is_dir() and not out.is_symlink(),'BASE_DIRS')
 ck(not final.exists() and not final.is_symlink() and not result.exists() and not result.is_symlink() and not stop.exists(),'ALREADY_EXISTS_NO_OVERWRITE')
 prior_stop=out/(OLD_FAILED_C6G+'_STOP.zip')
 ck(prior_stop.is_file() and not prior_stop.is_symlink() and
    sha(prior_stop.read_bytes())==OLD_FAILED_STOP_SHA,'HISTORICAL_STOP_SHA_AND_PRESENCE')
 with zipfile.ZipFile(prior_stop) as zz:
  ck(zz.testzip() is None and set(zz.namelist())==
     {'STOP_C6G.json','LOGS/SELFTEST_C6G.log','LOGS/RUN_C6G.log'},'HISTORICAL_STOP_SCOPE')
  failure=zz.read('LOGS/RUN_C6G.log').decode(errors='replace')
  ck('TimeoutError: [Errno 60] Operation timed out' in failure and
     'ADAPTERS_C6D.py' in failure and 'http/client.py' in failure,
     'HISTORICAL_FAILURE_NOT_REPRODUCIBLE_FROM_LOG')
 native_c6e=read_archive(out/(C6E+'_WYNIKI.zip'),C6E,PIN_C6E,261)
 native_c6f=read_archive(out/(C6F+'_WYNIKI.zip'),C6F,PIN_C6F,22)
 release=read_release(Path(package),pin)
 code_anc={k[4:]:v for k,v in native_c6e.items() if k.startswith('KOD/')}
 ck(len(code_anc)==228 and set(code_anc).isdisjoint(release),'ORIGINAL_CODE_COUNT_AND_COLLISION')
 lineage=json.loads(release['RECOVERY_LINEAGE_C6G.json'])
 ck(lineage['historic_stop_sha256']==OLD_FAILED_STOP_SHA and
    lineage['original_release_sha256']==OLD_FAILED_RELEASE_SHA and
    lineage['preserve_original_c6e_source_count']==228,
    'RECOVERY_LINEAGE_ROOT')
 for name,expected_sha in lineage['unchanged_c6g_release_members_sha256'].items():
  ck(name in release and sha(release[name])==expected_sha,
     'OLD_C6G_UNCHANGED_MEMBER_'+name)
 ck(sha(release['NET_GUARD_C6G.py'])==lineage['net_guard_sha256'],
    'NET_GUARD_SHA')
 dep=json.loads(release['DEPENDENCIES_C6G.json'])
 ck(dep['parent_C6E_sha256']==PIN_C6E and dep['parent_C6F_sha256']==PIN_C6F and
    dep['parent_C6E_code_sha256']=={k:sha(v) for k,v in code_anc.items()},'DEPENDENCY_PINS')
 ck(json.loads(native_c6e['DOKUMENTACJA/NATIVE_STATUS_C6E.json'])['status']=='PASS_NATIVE_BOUNDED_CROSS_DOMAIN_CAUSAL_NOT_FULL_P1','PARENT_C6E_NOT_NATIVE')
 ck(json.loads(native_c6f['DOKUMENTACJA/NATIVE_STATUS.json'])['status']=='PASS_NATIVE_BOUNDED_JOIN_POLICY_DRIFT_NOT_FULL_P1','PARENT_C6F_NOT_NATIVE')
 print('C6G_R001R1_PREFLIGHT=PASS_NATIVE_C6E_261_C6F_22_HISTORIC_STOP_PIN_ORIGINAL_CODE_228_RELEASE_16',flush=True)
 logs=[];work=None;stage=None
 try:
  stage=Path(tempfile.mkdtemp(dir=str(folder),prefix='.C6G_STAGE_'))
  code=stage/'KOD';work=stage/'WORK'/'C6G';docs=stage/'DOKUMENTACJA';code.mkdir();work.parent.mkdir();docs.mkdir()
  for name,b in code_anc.items():
   target=code/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b)
  for name,b in release.items(): (code/name).write_bytes(b)
  ck(len([p for p in code.rglob('*') if p.is_file()])==228+len(RELEASE),'SOURCE_PRESERVE_AND_NEW')
  (docs/'PARENT_SHA256.json').write_text(js({'C6E':PIN_C6E,'C6F':PIN_C6F})+'\n')
  (docs/'C6E_ORIGINAL_CODE_PINS.json').write_text(js({k:sha(v) for k,v in sorted(code_anc.items())})+'\n')
  (docs/'C6F_ORIGINAL_STATUS.json').write_bytes(native_c6f['DOKUMENTACJA/NATIVE_STATUS.json'])
  (docs/'C6G_R001_HISTORIC_STOP.zip').write_bytes(prior_stop.read_bytes())
  (docs/'C6G_R001_ORIGINAL_RELEASE_SHA256.txt').write_text(OLD_FAILED_RELEASE_SHA+'\n')
  (docs/'C6G_R001R1_RECOVERY_LINEAGE.json').write_bytes(release['RECOVERY_LINEAGE_C6G.json'])
  (docs/'ORIGINAL_ASFILED_GATE_C6G.json').write_bytes(release['ASFILED_GATE_C6G.json'])
  for name,params,timeout in [
     ('SELFTEST',[],180),('RUN',['--work',str(work),'--code',str(code)],1800),
     ('AUDIT',['--work',str(work),'--code',str(code)],300),
     ('NEGATIVES',['--work',str(work),'--code',str(code)],1500)]:
   logs.append(docs/(name+'_C6G.log'))
   job(stage,code,docs,name,params,timeout)
   if name=='SELFTEST':
    t=json.loads(logs[0].read_text().splitlines()[-1]);ck(t['status']=='PASS_SELFTEST_C6G' and t['count']>=40,'SELFTEST_40')
   if name=='RUN':
    r=json.loads((work/'RUN_REPORT_C6G.json').read_text())
    ck(r['status']=='PASS_LOCAL_C6G_THREE_LIVE_STRUCTURAL_CONTRAST' and r['challenge_distinct_semantic_states']==1024,'RUN_EXPECTED')
   if name=='AUDIT':
    a=json.loads((work/'AUDIT_RESULT_C6G.json').read_text())
    ck(a['status']=='PASS_INDEPENDENT_OFFLINE_C6G' and a['graph_dinic_recomputed']>=1000 and a['challenge_distinct_semantic']==1024,'AUDIT_EXPECTED')
   if name=='NEGATIVES':
    n=json.loads((work/'NEGATIVE_RESULT_C6G.json').read_text())
    ck(n['status']=='PASS_C6G_SEMANTIC_MUTATIONS' and n['count']==26 and n['rehash_count']==7 and all(row['rejected'] for row in n['cases']),'NEGATIVES_EXPECTED')
  report=json.loads((work/'RUN_REPORT_C6G.json').read_text())
  audit=json.loads((work/'AUDIT_RESULT_C6G.json').read_text())
  neg=json.loads((work/'NEGATIVE_RESULT_C6G.json').read_text())
  ck(report['challenge_errors']=={'p1':0,'static_prechange':773,'equal_information_learner':0,'independent_active':0},'BASELINE_OUTCOME')
  ck(all(sha((code/n).read_bytes())==sha(b) for n,b in code_anc.items()),'ORIGINAL_CODE_MUTATED')
  native={'status':'PASS_NATIVE_BOUNDED_STRUCTURAL_REPAIR_ASFILED_PARTIAL_NOT_FULL_P1',
     'parent_C6E_sha256':PIN_C6E,'parent_C6F_sha256':PIN_C6F,'original_code_file_count':228,
     'physical_origin_counts':audit['origin_counts'],'live_structural_h_family':audit['structural_family_progress'],
     'challenge_1024_distinct_semantic':1024,'comparative_errors':report['challenge_errors'],
     'unsafe_issued_p1_observed':0,'independent_active_learner_matches_p1':True,
     'ASFILED_claim_gate_status':'PARTIAL_NOT_FULL_P1','semantic_mutations_rejected':26,
     'limits':report['limits'],'transport_guard':'CONNECT_ONLY_RETRY_AND_PACING',
     'historic_failed_r001_stop_sha256':OLD_FAILED_STOP_SHA}
  (docs/'NATIVE_STATUS_C6G.json').write_text(js(native)+'\n')
  (docs/'README_C6G.md').write_bytes(release['README_C6G.md'])
  (docs/'PROTOKOL_C6G.md').write_bytes(release['PROTOKOL_C6G.md'])
  internal=stage/'_RESULT_INTERNAL.zip';count=create_result(code,work,docs,internal)
  ck(not final.exists() and not result.exists(),'FINAL_PATH_RACE')
  os.rename(stage,final)
  # link is atomic and refuses to overwrite a competing result; never unlink unknown files.
  os.link(final/'_RESULT_INTERNAL.zip',result)
  print('C6G_R001R1_NATIVE=PASS_THREE_LIVE_ORIGINS_STRUCTURAL_NEW_H_AND_LOCAL_QUARANTINE',flush=True)
  print('C6G_R001R1_AUDIT=PASS_INDEPENDENT_GRAPH_SQL_JOIN_1024_DISTINCT_TRIPLE_REQUESTS',flush=True)
  print('C6G_R001R1_NEGATIVES=26_OF_26_REJECTED_7_REHASHED',flush=True)
  print('C6G_R001R1_BASELINES=1024_STATIC_773_ERRORS_P1_0_INDEPENDENT_ACTIVE_0',flush=True)
  print('C6G_R001R1_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
  print('C6G_R001R1_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
  print('C6G_R001R1_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
  print('C6G_R001R1_RESULT_FILE='+str(result),flush=True)
  print('C6G_R001R1_FINAL=PASS_NATIVE_BOUNDED_STRUCTURAL_REPAIR_ASFILED_PARTIAL_NOT_FULL_P1',flush=True)
 except BaseException as err:
  stop_archive(base,err,logs,work)
  raise
 finally:
  # Retain STOP logs until diagnostic ZIP was written, then remove only our temporary stage.
  if stage is not None and stage.exists() and stage.parent==folder and stage.name.startswith('.C6G_STAGE_'):
   import shutil
   shutil.rmtree(stage,ignore_errors=True)

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 args=p.parse_args();install(args.package,args.pin,args.base)
