"""C6B one-shot immutable-parent installer; append-only project directory.
Bootstrapped from separately SHA-pinned release. Runs on copies of prior native
C6A evidence; never re-runs historical C6A origin.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6C_C6B_CP3_CONCURRENT_FAMILY_R001_20261031'
PARENT='P1_R070C6B_C6A_AUDIT_RECOVERY_R001R1_20261031'
PARENT_PIN='12b8b0d87b940be02daca2bb3c426587afb63084fafb45022701a5a8555b41b9'
NEW={'RUN_C6B.py','FAMILY_ACTOR_C6B.py','ISSUER_C6B.py','AUDIT_C6B.py',
     'NEGATIVES_C6B.py','SELFTEST_C6B.py','INSTALL_C6B.py',
     'DEPENDENCIES_C6B.json','README_C6B.md','PROTOKOL_C6B.md','CLAIM_MATRIX_C6B.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def ck(ok,tag):
 if not ok:raise RuntimeError('STOP_C6B_'+tag)
def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def pinned_parent(base):
 d=base/'do_odeslania'
 ck(d.is_dir() and not d.is_symlink(),'DO_ODESLANIA')
 found=[]
 for p in sorted(d.glob(PARENT+'_WYNIKI*.zip')):
  if p.is_file() and not p.is_symlink() and 0<p.stat().st_size<10000000:
   if sha(p.read_bytes())==PARENT_PIN:found.append(p)
 ck(bool(found),'ORIGINAL_NATIVE_RECOVERY_PARENT_MISSING_OR_SHA')
 return found[0]

def read_parent(path):
 with zipfile.ZipFile(path) as z:
  names=z.namelist();pre=PARENT+'/'
  ck(z.testzip() is None and len(names)==295 and len(set(names))==295,'PARENT_ZIP_CRC_ENTRIES')
  marker=pre+'MANIFEST_RESULT_SHA256.json'
  ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker))
  ck(len(man)==294 and set(names)=={pre+x for x in man}|{marker},'PARENT_SCOPE')
  original={}
  for name,meta in man.items():
   q=PurePosixPath(name)
   ck(not q.is_absolute() and '..' not in q.parts and '\\' not in name and len(q.parts)>=2,'PARENT_UNSAFE_NAME')
   info=z.getinfo(pre+name)
   ck(not info.is_dir() and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),'PARENT_UNSAFE_ENTRY')
   b=z.read(pre+name)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_MEMBER_SHA')
   original[name]=b
 ck(len([x for x in original if x.startswith('KOD/')])==185,'PARENT_PINNED_CODE_185')
 ck('WYNIKI/WORK/LIVE.sqlite' in original,'PARENT_DB')
 status=json.loads(original['DOKUMENTACJA/RECOVERY_STATUS.json'])
 ck(status['status']=='PASS_C6A_NATIVE_EVIDENCE_AUDIT_RECOVERY_NO_HTTP_REEXECUTION' and
     status['cases_rejected']==24,'PARENT_C6A_RECOVERY_STATUS')
 return original,status

def run_job(args,log):
 with log.open('xb') as f:
  p=subprocess.run([sys.executable,'-I','-B','-S',*map(str,args)],
                   stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=150)
 ck(p.returncode==0,'JOB_FAILED_'+log.name)

def package(stage,target):
 files={}
 for d in ('KOD','WORK','DOKUMENTACJA'):
  for p in (stage/d).rglob('*'):
   ck(not p.is_symlink(),'OUTPUT_LINK')
   if p.is_file():
    rel=p.relative_to(stage).as_posix();b=p.read_bytes()
    files[rel]={'bytes':len(b),'sha256':sha(b)}
 ck(not target.exists() and not target.is_symlink(),'OUTPUT_EXISTS')
 manifest=js(files).encode()+b'\n'
 with target.open('xb') as fd:
  with zipfile.ZipFile(fd,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
   for name in sorted(files):z.write(stage/name,arcname=ID+'/'+name)
   z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',manifest)
 with zipfile.ZipFile(target) as z:
  ck(z.testzip() is None and len(z.namelist())==len(files)+1,'RESULT_ZIP_CRC')
  for name,meta in files.items():
   b=z.read(ID+'/'+name)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'RESULT_ZIP_HASH')
 return files

def stop_package(logdir,target,error):
 if target.exists():return
 with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED) as z:
  z.writestr('STOP_C6B.json',js({'status':'STOP','error':str(error),'no_success_claim':True})+'\n')
  if logdir and logdir.exists():
   for p in logdir.glob('*.log'):
    if p.is_file():z.write(p,'LOGS/'+p.name)

def install(args):
 base=Path(args.base)
 ck(base.is_dir() and not base.is_symlink(),'BASE_MISSING_OR_LINK')
 ck((base/'narzedzia').is_dir() and not (base/'narzedzia').is_symlink(),'TOOLS_DIRECTORY')
 targetdir=base/'narzedzia'/ID
 result=base/'do_odeslania'/(ID+'_WYNIKI.zip')
 stop=base/'do_odeslania'/(ID+'_STOP.zip')
 ck(not targetdir.exists() and not result.exists() and not stop.exists(),'ALREADY_EXISTS_NO_OVERWRITE')
 release=Path(args.package)
 ck(release.is_file() and not release.is_symlink() and sha(release.read_bytes())==args.pin,'RELEASE_PIN')
 parent=pinned_parent(base)
 originals,status=read_parent(parent)
 with zipfile.ZipFile(release) as z:
  prefix=ID+'/'
  man=z.read(prefix+'MANIFEST_SHA256.txt').decode().splitlines()
  ck(len(man)==len(NEW) and z.testzip() is None,'RELEASE_MANIFEST_COUNT_CRC')
  source={}
  for line in man:
   dig,sep,name=line.partition('  ')
   ck(sep=='  ' and name in NEW and name not in source,'RELEASE_SCOPE')
   b=z.read(prefix+name);ck(sha(b)==dig,'RELEASE_MEMBER_SHA');source[name]=b
  ck(set(source)==NEW,'RELEASE_EXACT_SET')
 print('C6B_PREFLIGHT=PASS_294_PARENT_FILES_185_SOURCE_PINS_11_NEW_RELEASE_FILES',flush=True)
 targetdir.mkdir(parents=False,exist_ok=False)
 code=targetdir/'KOD';work=targetdir/'WORK';doc=targetdir/'DOKUMENTACJA'
 for d in (code,work,doc):d.mkdir()
 try:
  for name,b in originals.items():
   if name.startswith('KOD/'):
    target=code/name[4:]
   elif name.startswith('WYNIKI/WORK/'):
    target=work/name[len('WYNIKI/WORK/'):]
   else:continue
   target.parent.mkdir(exist_ok=True,parents=True)
   with target.open('xb') as f:f.write(b)
  for name,b in source.items():
   with (code/name).open('xb') as f:f.write(b)
  (doc/'PARENT_RECOVERY_STATUS.json').write_text(json.dumps(status,indent=2,sort_keys=True)+'\n')
  (doc/'PARENT_SHA256.txt').write_text(PARENT_PIN+'\n')
  (doc/'PARENT_HISTORICAL_STOP.zip').write_bytes(originals['DOKUMENTACJA/ORIGINAL_STOP.zip'])
  (doc/'README_C6B.md').write_bytes(source['README_C6B.md'])
  (doc/'PROTOKOL_C6B.md').write_bytes(source['PROTOKOL_C6B.md'])
  (doc/'CLAIM_MATRIX_C6B.json').write_bytes(source['CLAIM_MATRIX_C6B.json'])
  run_job([code/'SELFTEST_C6B.py','--code',code,'--work',work],doc/'SELFTEST_CONSOLE.log')
  s=json.loads((doc/'SELFTEST_CONSOLE.log').read_text().splitlines()[-1]);ck(s['status']=='PASS_SELFTEST_C6B','SELFTEST_STATUS')
  print('C6B_SELFTEST='+str(s['count'])+'_OF_'+str(s['count'])+'_PASS',flush=True)
  run_job([code/'RUN_C6B.py','--work',work,'--code',code],doc/'RUN_CONSOLE.log')
  r=json.loads((work/'REPORT_C6B.json').read_text());ck(r['status']=='PASS_LOCAL_C6B_NATIVE_CP3_FAMILY_CAS','RUN_REPORT')
  print('C6B_NATIVE=PASS_REAL_CP3_CP1_CP2_TWO_PROCESS_FAMILY_CAS',flush=True)
  run_job([code/'AUDIT_C6B.py','--work',work,'--code',code,'--parent',parent],doc/'AUDIT_CONSOLE.log')
  a=json.loads((work/'AUDIT_RESULT_C6B.json').read_text());ck(a['status']=='PASS_INDEPENDENT_OFFLINE_C6B','AUDIT_RESULT')
  print('C6B_AUDIT=PASS_INDEPENDENT_EDMONDS_KARP_'+str(a['graph_origins_independently_checked'])+'_ORIGINS',flush=True)
  run_job([code/'NEGATIVES_C6B.py','--work',work,'--code',code,'--parent',parent],doc/'NEGATIVES_CONSOLE.log')
  n=json.loads((work/'NEGATIVE_RESULT_C6B.json').read_text());ck(n['status']=='PASS_C6B_SEMANTIC_FALSIFICATIONS' and n['count']==26,'NEGATIVES_RESULT')
  print('C6B_NEGATIVES=26_OF_26_REJECTED_'+str(n['rehashed'])+'_REHASHED',flush=True)
  (doc/'NATIVE_STATUS.json').write_text(js({'status':'PASS_NATIVE_BOUNDED_CP3_FAMILY_CAS_NOT_FULL_P1',
    'parent_sha256':PARENT_PIN,'physical_origin_calls':r['physical_origins'],
    'audit_status':a['status'],'negative_count':n['count'],
    'research_limits':r['limitations']})+'\n')
  files=package(targetdir,result)
  print('C6B_RESULT_MANIFEST='+str(len(files))+'_OF_'+str(len(files))+'_PASS',flush=True)
  print('C6B_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
  print('C6B_RESULT_FILE='+str(result),flush=True)
  print('C6B_FINAL=PASS_NATIVE_BOUNDED_CP3_FAMILY_CAS_NOT_FULL_P1',flush=True)
 except BaseException as err:
  print('STOP_C6B_INSTALL='+repr(err),flush=True)
  stop_package(doc,stop,err)
  print('C6B_STOP_ZIP='+str(stop),flush=True)
  raise

if __name__=='__main__':
 p=argparse.ArgumentParser()
 for x in ('package','pin','base'):p.add_argument('--'+x,required=True)
 a=p.parse_args();install(a)
