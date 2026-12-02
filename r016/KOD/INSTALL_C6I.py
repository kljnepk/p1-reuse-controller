"""P1 C6I one-shot append-only native installer. Full native C6H SHA and
290-member manifest verified before writes. No historical origin reexecution.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6K_C6I_LATE_YCHILD_VERSION_REPAIR_R001_20261104'
PARENT='P1_R070C6J_C6H_ASFILED_CP_SUBSETS_CHILD_REUSE_R001_20261104'
PARENT_PIN='cf54a49f49db62e47413ace329b237562aec47c2eccc515743df8c2e0733238e'
RELEASE={'RUN_C6I.py','AUDIT_C6I.py','NEGATIVES_C6I.py','SELFTEST_C6I.py',
         'INSTALL_C6I.py','README_C6I.md','PROTOKOL_C6I.md','CLAIM_MATRIX_C6I.json','DEPENDENCIES_C6I.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(v,r):
 if not v:raise RuntimeError('STOP_C6I_'+r)

def checked_zip(z,root,limit):
 infos=z.infolist();names=[i.filename for i in infos]
 ck(len(names)==len(set(names)) and len(names)<600 and sum(i.file_size for i in infos)<limit,'UNSAFE_ZIP_SCOPE')
 for info in infos:
  pp=PurePosixPath(info.filename)
  ck(not info.is_dir() and not pp.is_absolute() and len(pp.parts)>=2 and pp.parts[0]==root
     and '..' not in pp.parts and '\\' not in info.filename
     and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),'UNSAFE_ZIP_PATH')
 ck(z.testzip() is None,'ZIP_CRC')
 return names

def parent_code(base):
 p=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 ck(p.is_file() and not p.is_symlink() and p.stat().st_size<100000000,'NATIVE_PARENT_MISSING')
 ck(sha(p.read_bytes())==PARENT_PIN,'NATIVE_PARENT_SHA')
 with zipfile.ZipFile(p) as z:
  names=checked_zip(z,PARENT,120000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(len(names)==291 and marker in names,'NATIVE_PARENT_291_ENTRIES')
  manifest=json.loads(z.read(marker))
  ck(type(manifest) is dict and len(manifest)==290 and set(names)=={marker}|{PARENT+'/'+n for n in manifest},'NATIVE_PARENT_MANIFEST')
  source={}
  for name,meta in manifest.items():
   blob=z.read(PARENT+'/'+name)
   ck(len(blob)==meta['bytes'] and sha(blob)==meta['sha256'],'NATIVE_PARENT_MEMBER_SHA_'+name)
   if name.startswith('KOD/'):source[name[4:]]=blob
  ck(len(source)==254,'PARENT_CODE_COUNT_254')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6H.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_ASFILED_CP_SUBSETS_YCHILD_NOT_FULL_P1','PARENT_STATUS_NOT_PASS')
 return source

def release_code(path,pin):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<1000000,'RELEASE_NOT_FILE')
 ck(sha(path.read_bytes())==pin,'RELEASE_SHA')
 with zipfile.ZipFile(path) as z:
  names=checked_zip(z,ID,2000000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(len(names)==len(RELEASE)+1 and marker in names,'RELEASE_SCOPE')
  manifest=z.read(marker).decode('ascii').splitlines()
  ck(len(manifest)==len(RELEASE),'RELEASE_MANIFEST_COUNT')
  got={}
  for line in manifest:
   h,sep,name=line.partition('  ')
   ck(sep=='  ' and len(h)==64 and all(x in '0123456789abcdef' for x in h) and name in RELEASE and name not in got,'RELEASE_MANIFEST_FORMAT')
   blob=z.read(ID+'/'+name);ck(sha(blob)==h,'RELEASE_MEMBER_SHA_'+name);got[name]=blob
  ck(set(got)==RELEASE and set(names)=={marker}|{ID+'/'+n for n in RELEASE},'RELEASE_MANIFEST_COVERAGE')
 return got

def run_job(tag,program,code,work,docs,parent=None):
 args=[sys.executable,'-I','-B','-S',str(code/program)]
 if tag!='SELFTEST':args+=['--code',str(code),'--work',str(work)]
 log=docs/(tag+'_C6I.log')
 with log.open('xb') as dest:
  result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=dest,stderr=subprocess.STDOUT,timeout=150)
 ck(result.returncode==0,tag+'_JOB_EXIT_'+str(result.returncode))
 lines=log.read_text().splitlines()
 for line in lines[-2:]:print('C6I_'+tag+'_'+line[:800],flush=True)


def save_stop(base,docs,err):
 stop=base/'do_odeslania'/(ID+'_STOP.zip')
 if stop.exists():return
 try:
  with stop.open('xb') as fd:
   with zipfile.ZipFile(fd,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('STOP_C6I.json',js({'status':'STOP_C6I','reason':str(err),'trace':traceback.format_exc(),
       'original_C6H_untouched':True,'native_claim':False})+'\n')
    for p in docs.glob('*_C6I.log'):
     if p.is_file():z.write(p,'LOGS/'+p.name)
  print('C6I_STOP_ZIP='+str(stop),flush=True)
 except Exception as exc:print('C6I_STOP_ZIP_ERROR='+repr(exc),flush=True)

def pack(root,dest):
 man={}
 for top in ('KOD','WORK','DOKUMENTACJA'):
  for path in (root/top).rglob('*'):
   ck(not path.is_symlink(),'UNSAFE_RESULT_SYMLINK')
   if path.is_file():
    relative=path.relative_to(root).as_posix();raw=path.read_bytes()
    man[relative]={'bytes':len(raw),'sha256':sha(raw)}
 ck(len(man)>=275,'RESULT_FILES_TOO_FEW')
 with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n in sorted(man):z.write(root/n,ID+'/'+n)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(man)+'\n')
 with zipfile.ZipFile(dest) as z:
  ck(z.testzip() is None and len(z.namelist())==len(man)+1,'RESULT_CRC')
  ck(set(z.namelist())=={ID+'/'+n for n in man}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_MEMBERS')
  ck(all(len(z.read(ID+'/'+n))==d['bytes'] and sha(z.read(ID+'/'+n))==d['sha256'] for n,d in man.items()),'RESULT_MEMBER_HASH')
 return len(man)

def install(args):
 base=Path(args.base);tool=base/'narzedzia';out=base/'do_odeslania'
 ck(base.is_dir() and tool.is_dir() and out.is_dir() and not base.is_symlink() and not tool.is_symlink() and not out.is_symlink(),'PROJECT_BASE')
 final=tool/ID;result=out/(ID+'_WYNIKI.zip');stop=out/(ID+'_STOP.zip')
 ck(not final.exists() and not final.is_symlink() and not result.exists() and not result.is_symlink() and not stop.exists() and not stop.is_symlink(),'ALREADY_EXISTS_NO_OVERWRITE')
 original=parent_code(base)
 new=release_code(Path(args.package),args.pin)
 deps=json.loads(new['DEPENDENCIES_C6I.json'])
 ck(deps['parent_sha256']==PARENT_PIN and deps['parent_code_count']==254 and deps['parent_code_sha256']=={k:sha(b) for k,b in sorted(original.items())},'DEPENDENCIES_PIN_MISMATCH')
 ck(set(original).isdisjoint(new),'RELEASE_COLLISION_ORIGINAL_SOURCE')
 print('C6I_PREFLIGHT=PASS_NATIVE_C6H_290_MANIFEST_254_ORIGINAL_CODE_9_NEW_RELEASE',flush=True)
 with tempfile.TemporaryDirectory(prefix='.C6I_STAGE_',dir=str(tool)) as temp:
  stage=Path(temp);code=stage/'KOD';work=stage/'WORK'/'C6I';docs=stage/'DOKUMENTACJA'
  code.mkdir();work.parent.mkdir();docs.mkdir()
  try:
   for name,b in original.items():
    dest=code/name;dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open('xb') as f:f.write(b)
   for name,b in new.items():
    with (code/name).open('xb') as f:f.write(b)
   (docs/'PARENT_SHA256.txt').write_text(PARENT_PIN+'\n')
   (docs/'ORIGINAL_SOURCE_MANIFEST.json').write_text(js({k:sha(b) for k,b in sorted(original.items())})+'\n')
   (docs/'README_C6I.md').write_bytes(new['README_C6I.md'])
   (docs/'PROTOKOL_C6I.md').write_bytes(new['PROTOKOL_C6I.md'])
   (docs/'CLAIM_MATRIX_C6I.json').write_bytes(new['CLAIM_MATRIX_C6I.json'])
   run_job('SELFTEST','SELFTEST_C6I.py',code,work,docs)
   tests=json.loads((docs/'SELFTEST_C6I.log').read_text().splitlines()[-1]);ck(tests['count']==28 and tests['status']=='PASS_SELFTEST_C6I','SELFTEST_COUNT_28')
   print('C6I_SELFTEST=28_OF_28_PASS',flush=True)
   run_job('RUN','RUN_C6I.py',code,work,docs)
   runreport=json.loads((work/'RUN_REPORT_C6I.json').read_text())
   ck(runreport['status']=='PASS_LOCAL_C6I_LATE_YCHILD_DRIFT_SCOPED_REPAIR' and runreport['late_physical_mismatch']['later_label']=='DENY','RUN_REPORT_BAD')
   run_job('AUDIT','AUDIT_C6I.py',code,work,docs)
   aud=json.loads((work/'AUDIT_RESULT_C6I.json').read_text())
   ck(aud['status']=='PASS_INDEPENDENT_OFFLINE_C6I' and aud['physical_origins']=={'GRAPH':25,'SQL':24,'JOIN':11},'AUDIT_SCOPE')
   print('C6I_AUDIT=PASS_INDEPENDENT_25_GRAPH_24_SQL_11_JOIN_LATE_ACK_REPAIR',flush=True)
   run_job('NEGATIVES','NEGATIVES_C6I.py',code,work,docs)
   neg=json.loads((work/'NEGATIVE_RESULT_C6I.json').read_text())
   ck(neg['status']=='PASS_C6I_SEMANTIC_FALSIFICATIONS' and neg['count']==26 and neg['rehashed']==7,'NEGATIVE_COUNT_26')
   print('C6I_NEGATIVES=26_OF_26_REJECTED_7_REHASHED',flush=True)
   meta={'status':'PASS_NATIVE_BOUNDED_LATE_YCHILD_VERSION_REPAIR_NOT_FULL_P1','parent_sha256':PARENT_PIN,
      'graph_physical':25,'sql_physical':24,'join_physical':11,'incident':'POST_ACK_CHANGED_CONTEXT',
      'version_fence_before_postpaid':True,'scoped_quarantine':True,'new_ychild_reuses':2,
      'historical_completed_ack_preserved':True,'negatives':26,'ASFILED':'PARTIAL_NOT_FULL_P1',
      'limits':runreport['limits']}
   (docs/'NATIVE_STATUS_C6I.json').write_text(js(meta)+'\n')
   internal=stage/'__RESULT_C6I.zip'
   count=pack(stage,internal)
   ck(not final.exists() and not result.exists(),'DEST_CONFLICT_PRE_COMMIT')
   os.rename(stage,final)
   internal=final/'__RESULT_C6I.zip'
   os.link(internal,result)
   internal.unlink()
   print('C6I_NATIVE=PASS_LATE_YCHILD_DRIFT_SCOPED_REPAIR',flush=True)
   print('C6I_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
   print(f'C6I_RESULT_MANIFEST={count}_OF_{count}_PASS',flush=True)
   print('C6I_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
   print('C6I_RESULT_FILE='+str(result),flush=True)
   print('C6I_FINAL=PASS_NATIVE_BOUNDED_LATE_YCHILD_VERSION_REPAIR_NOT_FULL_P1',flush=True)
  except BaseException as exc:
   save_stop(base,docs,exc)
   raise

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--base',required=True);p.add_argument('--package',required=True);p.add_argument('--pin',required=True)
 a=p.parse_args();install(a)
