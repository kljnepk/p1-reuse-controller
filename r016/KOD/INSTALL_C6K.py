"""C6K one-shot append-only installer for macOS Python>=3.10, no external deps.
Verify all parent/release bytes before creating stage; on failure preserve STOP.
No ambiguous HTTP origin replay; parent C6J never rerun or modified.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6M_C6K_ATOMIC_YCHILD_LEASE_R001_20261105'
PARENT='P1_R070C6L_C6J_BLIND_JOIN_DRIFT_GUARD_R001_20261105'
PARENT_PIN='c1a0d4b1b48b5e8623e8e0608606cb3cf68dae83fac3288ebd0d0f3e9040017c'
RELEASE={'JOIN_SERVICE_C6K.py','ADAPTER_C6K.py','ADMIN_ADVANCE_C6K.py','RUN_C6K.py','AUDIT_C6K.py','NEGATIVES_C6K.py','SELFTEST_C6K.py','INSTALL_C6K.py','README_C6K.md','PROTOKOL_C6K.md','CLAIM_MATRIX_C6K.json','DEPENDENCIES_C6K.json'}

def sha(x):return hashlib.sha256(x).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(v,s):
 if not v:raise RuntimeError('STOP_C6K_'+s)

def zip_safe(z,root,max_size):
 info=z.infolist();names=[i.filename for i in info]
 ck(len(names)==len(set(names)) and 2<len(info)<800 and sum(i.file_size for i in info)<max_size,'ZIP_SCOPE_OR_DECOMPRESSION_LIMIT')
 for i in info:
  p=PurePosixPath(i.filename)
  ck(not i.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root and '..' not in p.parts and '\\' not in i.filename and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_UNSAFE_ENTRY')
 ck(z.testzip() is None,'ZIP_CRC');return names

def original_sources(base):
 p=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<120000000,'PARENT_MISSING_SIZE_OR_SYMLINK')
 ck(sha(p.read_bytes())==PARENT_PIN,'PARENT_SHA')
 with zipfile.ZipFile(p) as z:
  names=zip_safe(z,PARENT,130000000);marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(len(names)==309 and marker in names,'PARENT_RESULT_SCOPE')
  manifest=json.loads(z.read(marker));ck(len(manifest)==308 and set(names)=={PARENT+'/'+n for n in manifest}|{marker},'PARENT_MANIFEST_SCOPE')
  code={}
  for rel,rec in manifest.items():
   b=z.read(PARENT+'/'+rel)
   ck(len(b)==rec['bytes'] and sha(b)==rec['sha256'],'PARENT_SOURCE_OR_RESULT_'+rel)
   if rel.startswith('KOD/'):code[rel[4:]]=b
  ck(len(code)==274,'PARENT_CODE_274')
  native=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6J.json'))
  ck(native['status']=='PASS_NATIVE_BOUNDED_BLIND_MONITOR_DRIFT_REPAIR_NOT_FULL_P1','PARENT_NATIVE_SCOPE')
 return code

def release_files(p,pin):
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<1000000,'RELEASE_FILE')
 ck(sha(p.read_bytes())==pin,'RELEASE_PIN')
 with zipfile.ZipFile(p) as z:
  names=zip_safe(z,ID,2500000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(len(names)==len(RELEASE)+1 and marker in names,'RELEASE_MANIFEST_SCOPE')
  lines=z.read(marker).decode('ascii').splitlines();ck(len(lines)==len(RELEASE),'RELEASE_ENTRY_COUNT')
  source={}
  for line in lines:
   digest,sep,name=line.partition('  ')
   ck(sep=='  ' and len(digest)==64 and all(c in '0123456789abcdef' for c in digest) and name in RELEASE and name not in source,'RELEASE_ENTRY_FORMAT')
   b=z.read(ID+'/'+name);ck(sha(b)==digest,'RELEASE_MEMBER_SHA_'+name);source[name]=b
  ck(set(source)==RELEASE and set(names)=={marker}|{ID+'/'+n for n in RELEASE},'RELEASE_EXACT_SET')
 return source

def job(kind,code,work,doc):
 cmd=[sys.executable,'-I','-B','-S',str(code/(kind+'_C6K.py'))]
 if kind!='SELFTEST':cmd+=['--code',str(code),'--work',str(work)]
 logfile=doc/(kind+'_C6K.log')
 with logfile.open('xb') as log:
  result=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=180)
 ck(result.returncode==0,'JOB_'+kind+'_EXIT_'+str(result.returncode))
 for line in logfile.read_text(errors='replace').splitlines()[-2:]:print('C6K_'+kind+'_'+line[:850],flush=True)
 return logfile

def stop_zip(base,doc,work,exception):
 target=base/'do_odeslania'/(ID+'_STOP.zip')
 if target.exists():return
 try:
  with target.open('xb') as file:
   with zipfile.ZipFile(file,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('STOP_C6K.json',js({'status':'STOP_C6K','reason':str(exception),'traceback':traceback.format_exc(),
      'parent_sha256':PARENT_PIN,'not_an_experiment_PASS':True})+'\n')
    if doc.exists():
     for log in doc.glob('*_C6K.log'):
      if log.is_file():z.write(log,'LOGS/'+log.name)
    if work.exists():
     for f in ('RUN_REPORT_C6K.json','AUDIT_RESULT_C6K.json','NEGATIVE_RESULT_C6K.json'):
      p=work/f
      if p.is_file():z.write(p,'PARTIAL/'+f)
  print('C6K_STOP_ZIP='+str(target),flush=True)
 except Exception as e:print('C6K_STOP_ARCHIVE_ERROR='+repr(e),flush=True)

def result_zip(stage,path):
 mf={}
 for d in ('KOD','WORK','DOKUMENTACJA'):
  for p in sorted((stage/d).rglob('*')):
   ck(not p.is_symlink(),'RESULT_SYMLINK')
   if p.is_file():
    rel=p.relative_to(stage).as_posix();b=p.read_bytes();mf[rel]={'bytes':len(b),'sha256':sha(b)}
 ck(310<=len(mf)<390,'RESULT_SCOPE_COUNT_'+str(len(mf)))
 with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for name in sorted(mf):z.write(stage/name,ID+'/'+name)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(mf)+'\n')
 with zipfile.ZipFile(path) as z:
  ck(z.testzip() is None and set(z.namelist())=={ID+'/'+n for n in mf}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_ZIP_CRC_SCOPE')
  ck(all(len(z.read(ID+'/'+n))==r['bytes'] and sha(z.read(ID+'/'+n))==r['sha256'] for n,r in mf.items()),'RESULT_ZIP_MEMBER_SHA')
 return len(mf)

def install(a):
 base=Path(a.base);tools=base/'narzedzia';out=base/'do_odeslania'
 ck(all(p.is_dir() and not p.is_symlink() for p in (base,tools,out)),'BASE_DIRECTORY_OR_SYMLINK')
 final=tools/ID;result=out/(ID+'_WYNIKI.zip');stop=out/(ID+'_STOP.zip')
 ck(all(not p.exists() and not p.is_symlink() for p in (final,result,stop)),'DESTINATION_EXISTS_NO_OVERWRITE')
 prior=original_sources(base);source=release_files(Path(a.package),a.pin)
 deps=json.loads(source['DEPENDENCIES_C6K.json'])
 ck(deps['parent_sha256']==PARENT_PIN and deps['parent_original_source_count']==274 and deps['parent_source_sha256']=={k:sha(v) for k,v in sorted(prior.items())},'ORIGINAL_CODE_PIN_MANIFEST')
 ck(set(prior).isdisjoint(source),'NEW_RELEASE_OVERLAPS_SOURCE')
 print('C6K_PREFLIGHT=PASS_NATIVE_C6J_308_MANIFEST_274_SOURCE_PINS_12_NEW_FILES',flush=True)
 with tempfile.TemporaryDirectory(prefix='.C6K_STAGE_',dir=str(tools)) as tmp:
  stage=Path(tmp);code=stage/'KOD';work=stage/'WORK'/'C6K';docs=stage/'DOKUMENTACJA'
  code.mkdir();work.parent.mkdir();docs.mkdir()
  try:
   for name,b in prior.items():
    p=code/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(b)
   for name,b in source.items():
    with (code/name).open('xb') as f:f.write(b)
   (docs/'PARENT_C6J_SHA256.txt').write_text(PARENT_PIN+'\n')
   (docs/'PARENT_SOURCE_PINS.json').write_text(js({k:sha(v) for k,v in sorted(prior.items())})+'\n')
   for name in ('README_C6K.md','PROTOKOL_C6K.md','CLAIM_MATRIX_C6K.json'):(docs/name).write_bytes(source[name])
   selflog=job('SELFTEST',code,work,docs);t=json.loads(selflog.read_text().splitlines()[-1]);ck(t['count']==40 and t['status']=='PASS_SELFTEST_C6K','SELFTEST_40')
   print('C6K_SELFTEST=40_OF_40_PASS',flush=True)
   job('RUN',code,work,docs)
   rr=json.loads((work/'RUN_REPORT_C6K.json').read_text())
   ck(rr['status']=='PASS_LOCAL_C6K_TWO_MID_BATCH_FLIPS_ATOMIC_RECEIVER_FENCE' and rr['physical_origins']=={'GRAPH':49,'SQL':48,'JOIN':35} and rr['remote_stale_denials']==2,'RUN_PHYSICAL_CHECK')
   job('AUDIT',code,work,docs)
   ar=json.loads((work/'AUDIT_RESULT_C6K.json').read_text())
   ck(ar['status']=='PASS_INDEPENDENT_OFFLINE_C6K' and ar['atomic_mid_batch_races_verified']==2,'AUDIT_INDEPENDENT_RESULT')
   job('NEGATIVES',code,work,docs)
   nr=json.loads((work/'NEGATIVE_RESULT_C6K.json').read_text())
   ck(nr['status']=='PASS_C6K_SEMANTIC_FALSIFICATIONS' and nr['count']==34 and nr['rehash_count']==11 and all(x['rejected'] for x in nr['cases']),'NEGATIVE_ALL')
   status={'status':'PASS_NATIVE_BOUNDED_ATOMIC_YCHILD_GENERATION_FENCE_NOT_FULL_P1','ASFILED':'PARTIAL_NOT_FULL_P1',
     'parent_sha256':PARENT_PIN,'original_code_pins':274,'physical_origins':rr['physical_origins'],
     'remote_stale_denials':2,'durable_receiver_effects':4,'falsifications':34,
     'limits':rr['limits']}
   (docs/'NATIVE_STATUS_C6K.json').write_text(js(status)+'\n')
   pack=stage/'_C6K_RESULT_INTERNAL.zip';n=result_zip(stage,pack)
   ck(not final.exists() and not result.exists() and not stop.exists(),'COMMIT_NOT_NEW')
   os.rename(stage,final)
   try:os.link(final/'_C6K_RESULT_INTERNAL.zip',result)
   except BaseException:
    ck(not result.exists(),'RESULT_EXISTS_AFTER_LINK_FAILURE')
    raise
   print('C6K_NATIVE=PASS_TWO_GENERATION_FLIPS_ATOMIC_RECEIVER_FENCE',flush=True)
   print('C6K_AUDIT=PASS_INDEPENDENT_49_GRAPH_48_SQL_35_JOIN',flush=True)
   print('C6K_NEGATIVES=34_OF_34_REJECTED_11_REHASHED',flush=True)
   print('C6K_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
   print('C6K_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
   print('C6K_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
   print('C6K_RESULT_FILE='+str(result),flush=True)
   print('C6K_FINAL=PASS_NATIVE_BOUNDED_GENERATION_FENCED_YCHILD_NOT_FULL_P1',flush=True)
  except BaseException as e:
   stop_zip(base,docs,work,e)
   raise

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--base',required=True);p.add_argument('--package',required=True);p.add_argument('--pin',required=True)
 install(p.parse_args())
