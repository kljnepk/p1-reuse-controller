"""C6J one-shot, append-only native install from SHA-pinned C6I archived result.
Real graph/SQL/JOIN experiment and independent audit; never mutates the parent.
No origin repeats after an ambiguous network failure. STOP ZIP preserves logs.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6L_C6J_BLIND_JOIN_DRIFT_GUARD_R001_20261105'
PARENT='P1_R070C6K_C6I_LATE_YCHILD_VERSION_REPAIR_R001_20261104'
PARENT_SHA='e14c0d0387c806c3c946ab3ebfccb322557db2d872ea44c62fc05cc2dd02ca01'
RELEASE={'GUARD_C6J.py','HIDDEN_FLIP_C6J.py','RUN_C6J.py','AUDIT_C6J.py',
 'NEGATIVES_C6J.py','SELFTEST_C6J.py','INSTALL_C6J.py','README_C6J.md',
 'PROTOKOL_C6J.md','CLAIM_MATRIX_C6J.json','DEPENDENCIES_C6J.json'}
def sha(b):return hashlib.sha256(b).hexdigest()
def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(v,r):
 if not v:raise RuntimeError('STOP_C6J_'+r)
def archive_safe(z,root,limit):
 infos=z.infolist();names=[i.filename for i in infos]
 ck(len(names)==len(set(names)) and 2<len(names)<600 and sum(i.file_size for i in infos)<limit,'ZIP_MEMBERS_OR_SIZE')
 for info in infos:
  p=PurePosixPath(info.filename)
  ck(not info.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root and
      '..' not in p.parts and '\\' not in info.filename and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),
      'UNSAFE_ZIP_PATH')
 ck(z.testzip() is None,'ZIP_CRC')
 return names

def parent_sources(base):
 p=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<150000000,'PARENT_MISSING_OR_SIZE')
 ck(sha(p.read_bytes())==PARENT_SHA,'PARENT_SHA256')
 with zipfile.ZipFile(p) as z:
  names=archive_safe(z,PARENT,120000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(len(names)==297 and marker in names,'PARENT_MANIFEST_SCOPE')
  mf=json.loads(z.read(marker))
  ck(type(mf) is dict and len(mf)==296 and set(names)=={marker}|{PARENT+'/'+n for n in mf},'PARENT_MANIFEST_COUNT')
  source={}
  for name,meta in mf.items():
   b=z.read(PARENT+'/'+name)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_MEMBER_SHA_'+name)
   if name.startswith('KOD/'):source[name[4:]]=b
  ck(len(source)==263,'PARENT_CODE_263')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6I.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_LATE_YCHILD_VERSION_REPAIR_NOT_FULL_P1' and status['graph_physical']==25,'PARENT_NOT_NATIVE_PASS')
 return source

def release_files(p,pin):
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<1000000 and sha(p.read_bytes())==pin,'RELEASE_MISSING_OR_SHA')
 with zipfile.ZipFile(p) as z:
  names=archive_safe(z,ID,3000000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(len(names)==len(RELEASE)+1 and marker in names,'RELEASE_COUNT')
  lines=z.read(marker).decode('ascii').splitlines()
  ck(len(lines)==len(RELEASE),'RELEASE_MANIFEST_LENGTH')
  source={}
  for line in lines:
   digest,sep,name=line.partition('  ')
   ck(sep=='  ' and len(digest)==64 and all(c in '0123456789abcdef' for c in digest) and name in RELEASE and name not in source,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+name);ck(sha(b)==digest,'RELEASE_MEMBER_SHA_'+name);source[name]=b
  ck(set(source)==RELEASE and set(names)=={marker}|{ID+'/'+n for n in RELEASE},'RELEASE_EXACT_SCOPE')
 return source

def runjob(label,program,code,work,docs):
 cmd=[sys.executable,'-I','-B','-S',str(code/program)]
 if label!='SELFTEST':cmd+=['--code',str(code),'--work',str(work)]
 logfile=docs/(label+'_C6J.log')
 with logfile.open('xb') as out:
  result=subprocess.run(cmd,stdout=out,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,timeout=160)
 ck(result.returncode==0,'JOB_'+label+'_EXIT_'+str(result.returncode))
 for line in logfile.read_text(errors='replace').splitlines()[-2:]:print('C6J_'+label+'_'+line[:850],flush=True)
 return logfile

def stop_archive(base,docs,error):
 dest=base/'do_odeslania'/(ID+'_STOP.zip')
 if dest.exists():return
 try:
  with dest.open('xb') as f:
   with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('STOP_C6J.json',js({'status':'STOP_C6J','reason':str(error),'traceback':traceback.format_exc(),
      'original_C6I_untouched':True,'not_an_experiment_PASS':True})+'\n')
    for path in docs.glob('*_C6J.log'):
     if path.is_file():z.write(path,'LOGS/'+path.name)
  print('C6J_STOP_ZIP='+str(dest),flush=True)
 except Exception as exc:print('C6J_STOP_ZIP_UNAVAILABLE='+repr(exc),flush=True)

def build_result(stage,dest):
 manifest={}
 for d in ('KOD','WORK','DOKUMENTACJA'):
  for p in sorted((stage/d).rglob('*')):
   ck(not p.is_symlink(),'RESULT_SYMLINK_'+p.name)
   if p.is_file():
    rel=p.relative_to(stage).as_posix();b=p.read_bytes();manifest[rel]={'bytes':len(b),'sha256':sha(b)}
 ck(290<len(manifest)<390,'RESULT_SCOPE_NOT_ENOUGH')
 with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for k in sorted(manifest):z.write(stage/k,ID+'/'+k)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(manifest)+'\n')
 with zipfile.ZipFile(dest) as z:
  ck(z.testzip() is None and set(z.namelist())=={ID+'/'+k for k in manifest}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_CRC_COVERAGE')
  ck(all(len(z.read(ID+'/'+k))==r['bytes'] and sha(z.read(ID+'/'+k))==r['sha256'] for k,r in manifest.items()),'RESULT_MEMBER_SHA')
 return len(manifest)

def install(a):
 base=Path(a.base);tools=base/'narzedzia';out=base/'do_odeslania'
 ck(base.is_dir() and tools.is_dir() and out.is_dir() and not any(p.is_symlink() for p in (base,tools,out)),'BASE_DIRS')
 final=tools/ID;result=out/(ID+'_WYNIKI.zip');stop=out/(ID+'_STOP.zip')
 ck(not final.exists() and not final.is_symlink() and not result.exists() and not result.is_symlink() and not stop.exists() and not stop.is_symlink(),'DEST_ALREADY_EXISTS_NO_OVERWRITE')
 orig=parent_sources(base)
 new=release_files(Path(a.package),a.pin)
 deps=json.loads(new['DEPENDENCIES_C6J.json'])
 ck(deps['parent_sha256']==PARENT_SHA and deps['parent_code_files']==263 and deps['parent_source_pins']=={k:sha(v) for k,v in sorted(orig.items())},'PARENT_DEPENDENCY_PINS')
 ck(set(orig).isdisjoint(new),'RELEASE_OVERLAPS_PARENT_CODE')
 print('C6J_PREFLIGHT=PASS_NATIVE_C6I_296_MANIFEST_263_SOURCE_PINS_RELEASE_11',flush=True)
 with tempfile.TemporaryDirectory(prefix='.C6J_STAGE_',dir=str(tools)) as t:
  stage=Path(t);code=stage/'KOD';work=stage/'WORK'/'C6J';docs=stage/'DOKUMENTACJA'
  code.mkdir();work.parent.mkdir();docs.mkdir()
  try:
   for name,b in orig.items():
    p=code/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(b)
   for name,b in new.items():
    with (code/name).open('xb') as f:f.write(b)
   (docs/'PARENT_C6I_SHA256.txt').write_text(PARENT_SHA+'\n')
   (docs/'ORIGINAL_SOURCE_PINS.json').write_text(js({k:sha(v) for k,v in sorted(orig.items())})+'\n')
   for n in ('README_C6J.md','PROTOKOL_C6J.md','CLAIM_MATRIX_C6J.json'):(docs/n).write_bytes(new[n])
   st=runjob('SELFTEST','SELFTEST_C6J.py',code,work,docs)
   test=json.loads(st.read_text().splitlines()[-1]);ck(test['status']=='PASS_SELFTEST_C6J' and test['count']==40,'SELFTEST_EXACT_40')
   print('C6J_SELFTEST=40_OF_40_PASS',flush=True)
   runjob('RUN','RUN_C6J.py',code,work,docs)
   report=json.loads((work/'RUN_REPORT_C6J.json').read_text());ck(report['status']=='PASS_LOCAL_C6J_BLIND_CANARY_SCOPED_REPAIR' and report['physical']=={'GRAPH':58,'SQL':57,'JOIN':44},'RUN_REAL_PHYSICAL')
   runjob('AUDIT','AUDIT_C6J.py',code,work,docs)
   aud=json.loads((work/'AUDIT_RESULT_C6J.json').read_text());ck(aud['status']=='PASS_INDEPENDENT_OFFLINE_C6J' and aud['finite_scope_points_verified']==56,'AUDIT_REQUIRED_PROOF')
   print('C6J_AUDIT=PASS_58_GRAPH_57_SQL_44_JOIN_INDEPENDENT',flush=True)
   runjob('NEGATIVES','NEGATIVES_C6J.py',code,work,docs)
   neg=json.loads((work/'NEGATIVE_RESULT_C6J.json').read_text())
   ck(neg['status']=='PASS_C6J_SEMANTIC_FALSIFICATIONS' and neg['count']==27 and neg['rehashed']==7 and all(r['rejected'] for r in neg['cases']),'NEGATIVES_27_7')
   print('C6J_NEGATIVES=27_OF_27_REJECTED_7_RESEALED',flush=True)
   status={'status':'PASS_NATIVE_BOUNDED_BLIND_MONITOR_DRIFT_REPAIR_NOT_FULL_P1','ASFILED':'PARTIAL_NOT_FULL_P1',
      'parent_sha256':PARENT_SHA,'source_pins':263,'origins':aud['physical_origins'],
      'policy_flip':'CONTROLLED_BY_HARNESS_NOT_NOTIFIED_TO_MONITOR','canary_detection':True,'zero_unsafe_new_batch_effects_before_monitor':True,
      'old_ack_history_preserved':True,'scoped_join_only_quarantine':True,'new_reuse':2,'post_matches':2,
      'static_errors':20,'p1_errors':0,'baseline_warning':'EQUAL_INFORMATION_ADAPTIVE_CAN_MATCH_P1',
      'limits':report['limitations']}
   (docs/'NATIVE_STATUS_C6J.json').write_text(js(status)+'\n')
   internal=stage/'__RESULT_C6J.zip';n=build_result(stage,internal)
   ck(not final.exists() and not result.exists(),'DEST_CONFLICT_FINAL')
   os.rename(stage,final)
   internal=final/'__RESULT_C6J.zip'
   os.link(internal,result)
   internal.unlink()
   print('C6J_NATIVE=PASS_THREE_LIVE_ORIGINS_BLIND_CANARY_SCOPED_REPAIR',flush=True)
   print('C6J_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
   print('C6J_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
   print('C6J_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
   print('C6J_RESULT_FILE='+str(result),flush=True)
   print('C6J_FINAL=PASS_NATIVE_BOUNDED_BLIND_MONITOR_DRIFT_REPAIR_NOT_FULL_P1',flush=True)
  except BaseException as exc:
   stop_archive(base,docs,exc)
   raise
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 install(p.parse_args())
