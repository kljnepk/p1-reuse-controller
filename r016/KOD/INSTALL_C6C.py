"""One-shot C6C secondary-domain installer with pinned parent and result manifest.
Never edits the original C6B project, release, STOP or saved result.
"""
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6D_C6C_SQL_WORKFLOW_TRANSFER_R001_20261031'
PARENT='P1_R070C6C_C6B_CP3_CONCURRENT_FAMILY_R001_20261031'
PARENT_SHA='a29f945862de432327450e0051e6f19de9f9dd150fd58210d3ee619dcb3dd807'
FILES={'CORE_C6C.py','SERVICE_SQL_C6C.py','RUN_C6C.py','AUDIT_C6C.py','SELFTEST_C6C.py',
       'NEGATIVES_C6C.py','INSTALL_C6C.py','README_C6C.md','PROTOKOL_C6C.md','CLAIM_MATRIX_C6C.json'}
def sha(b):return hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(cond,why):
 if not cond:raise RuntimeError('STOP_C6C_'+why)
def read_parent(base):
 d=base/'do_odeslania';ck(d.is_dir() and not d.is_symlink(),'DESTINATION_MISSING')
 matches=[]
 for p in sorted(d.glob(PARENT+'_WYNIKI*.zip')):
  if p.is_file() and not p.is_symlink() and 0<p.stat().st_size<10000000 and sha(p.read_bytes())==PARENT_SHA:
   matches.append(p)
 ck(matches,'PARENT_MISSING_OR_SHA')
 with zipfile.ZipFile(matches[0]) as z:
  pre=PARENT+'/';name=pre+'MANIFEST_RESULT_SHA256.json'
  ns=z.namelist();ck(len(ns)==319 and len(ns)==len(set(ns)) and z.testzip() is None,'PARENT_CRC')
  man=json.loads(z.read(name));ck(len(man)==318 and set(ns)=={pre+x for x in man}|{name},'PARENT_SCOPE')
  files={}
  for rel,meta in man.items():
   pp=PurePosixPath(rel);ck(len(pp.parts)>=2 and not pp.is_absolute() and '..' not in pp.parts and '\\' not in rel,'PARENT_PATH')
   info=z.getinfo(pre+rel)
   ck(not info.is_dir() and stat.S_IFMT(info.external_attr>>16) in (0,stat.S_IFREG),'PARENT_TYPE')
   b=z.read(pre+rel);ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_FILE_'+rel)
   files[rel]=b
  ck(len([n for n in files if n.startswith('KOD/')])>=185,'PARENT_CODE_SCOPE')
  st=json.loads(files['DOKUMENTACJA/NATIVE_STATUS.json']);ck(st['status']=='PASS_NATIVE_BOUNDED_CP3_FAMILY_CAS_NOT_FULL_P1','PARENT_NATIVE_STATUS')
 print('C6C_PARENT=PASS_C6B_SHA_MANIFEST_318_ORIGINAL_FILES',flush=True)
 return files

def read_release(path,pin):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<1000000,'RELEASE_FILE')
 ck(sha(path.read_bytes())==pin,'RELEASE_PIN')
 with zipfile.ZipFile(path) as z:
  marker=ID+'/MANIFEST_SHA256.txt';names=z.namelist()
  ck(len(names)==len(FILES)+1 and len(names)==len(set(names)) and z.testzip() is None,'RELEASE_CRC')
  lines=z.read(marker).decode('ascii').splitlines();ck(len(lines)==len(FILES),'RELEASE_MANIFEST_COUNT')
  seen={};total=0
  for line in lines:
   h,sep,n=line.partition('  ');ck(sep=='  ' and n in FILES and n not in seen and len(h)==64,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+n);ck(sha(b)==h,'RELEASE_FILE_SHA');seen[n]=b;total+=len(b)
  ck(total<1000000 and set(seen)==FILES and set(names)=={marker}|{ID+'/'+n for n in FILES},'RELEASE_SCOPE')
 print('C6C_RELEASE=PASS_SHA_CRC_MANIFEST_'+str(len(FILES)),flush=True)
 return seen

def run_job(code,what,extra,log):
 cmd=[sys.executable,'-I','-B','-S',str(code/what),*extra]
 with log.open('xb') as out:
  p=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=150)
 ck(p.returncode==0,'JOB_FAILED_'+what+'_'+log.name)

def install(args):
 base=Path(args.base)
 ck(base.is_dir() and not base.is_symlink(),'BASE_MISSING')
 for n in ('narzedzia','do_odeslania'):
  ck((base/n).is_dir() and not (base/n).is_symlink(),'BASE_'+n)
 stage=base/'narzedzia'/ID
 result=base/'do_odeslania'/(ID+'_WYNIKI.zip')
 stop=base/'do_odeslania'/(ID+'_STOP.zip')
 ck(not stage.exists() and not stage.is_symlink() and not result.exists() and not result.is_symlink() and not stop.exists(),'ALREADY_EXISTS')
 parent=read_parent(base)
 release=read_release(Path(args.package),args.pin)
 stage.mkdir()  # Append-only new branch after ALL input integrity checks.
 try:
  for rel,b in parent.items():
   dest=stage/rel;dest.parent.mkdir(parents=True,exist_ok=True)
   with dest.open('xb') as f:f.write(b)
  for n,b in release.items():
   dest=stage/'KOD'/n
   ck(not dest.exists(),'CODE_COLLISION_'+n)
   with dest.open('xb') as f:f.write(b)
  code=stage/'KOD';work=stage/'WORK'/'C6C_SQL';doc=stage/'DOKUMENTACJA'
  doc.mkdir(exist_ok=True)
  run_job(code,'SELFTEST_C6C.py',[],doc/'SELFTEST_C6C.log')
  print('C6C_SELFTEST=PASS',flush=True)
  run_job(code,'RUN_C6C.py',['--work',str(work),'--code',str(code)],doc/'RUN_C6C.log')
  print('C6C_PHYSICAL_SQL=PASS_E1_E2_CP2_CP3_H_REPAIR',flush=True)
  run_job(code,'AUDIT_C6C.py',['--work',str(work),'--code',str(code)],doc/'AUDIT_C6C.log')
  print('C6C_INDEPENDENT_AUDIT=PASS',flush=True)
  run_job(code,'NEGATIVES_C6C.py',['--work',str(work),'--code',str(code)],doc/'NEGATIVES_C6C.log')
  nr=json.loads((work/'NEGATIVE_RESULT_C6C.json').read_text());ck(nr['count']==23 and nr['status']=='PASS_C6C_SEMANTIC_NEGATIVES','NEGATIVE_COUNTS')
  print('C6C_NEGATIVES=23_OF_23_REJECTED_2_REHASHED',flush=True)
  report=json.loads((work/'RUN_REPORT_C6C.json').read_text());aud=json.loads((work/'AUDIT_RESULT_C6C.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6C_SQL_SECOND_DOMAIN' and aud['status']=='PASS_INDEPENDENT_OFFLINE_C6C','FINAL_REPORTS')
  status={'status':'PASS_NATIVE_BOUNDED_SECOND_SQL_WORKFLOW_NOT_FULL_P1','parent_sha256':PARENT_SHA,
          'sql_physical_origins':aud['physical_sql_origins'],'prior_graph_origin':'VERIFIED_PARENT_NOT_REEXECUTED',
          'certified_deliveries':aud['certified_new_effects'],
          'limits':report['limits']}
  (doc/'NATIVE_STATUS_C6C.json').write_text(js(status)+'\n')
  (doc/'PARENT_SHA256_C6B.txt').write_text(PARENT_SHA+'\n')
  (doc/'README_C6C.md').write_bytes(release['README_C6C.md'])
  (doc/'PROTOKOL_C6C.md').write_bytes(release['PROTOKOL_C6C.md'])
  (doc/'CLAIM_MATRIX_C6C.json').write_bytes(release['CLAIM_MATRIX_C6C.json'])
  man={}
  for d in ('KOD','WORK','DOKUMENTACJA'):
   for p in (stage/d).rglob('*'):
    ck(not p.is_symlink(),'OUTPUT_SYMLINK')
    if p.is_file():
     b=p.read_bytes();rel=p.relative_to(stage).as_posix();man[rel]={'bytes':len(b),'sha256':sha(b)}
  ck(all((stage/rel).read_bytes()==b for rel,b in parent.items()),'PARENT_BYTES_PRESERVED')
  with result.open('xb') as fd:
   with zipfile.ZipFile(fd,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for rel in sorted(man):z.write(stage/rel,arcname=ID+'/'+rel)
    z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(man)+'\n')
  with zipfile.ZipFile(result) as z:
   ck(z.testzip() is None and len(z.namelist())==len(man)+1,'RESULT_CRC')
   for rel,meta in man.items():
    b=z.read(ID+'/'+rel);ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'RESULT_SHA')
  print('C6C_RESULT_MANIFEST='+str(len(man))+'_OF_'+str(len(man))+'_PASS',flush=True)
  print('C6C_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
  print('C6C_RESULT_FILE='+str(result),flush=True)
  print('C6C_FINAL=PASS_NATIVE_BOUNDED_SECOND_SQL_WORKFLOW_NOT_FULL_P1',flush=True)
 except BaseException as ex:
  if not stop.exists():
   with zipfile.ZipFile(stop,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('STOP_C6C.json',js({'error':str(ex),'status':'STOP_NOT_PASS','no_reexecution_without_review':True})+'\n')
    for p in (stage/'DOKUMENTACJA').glob('*.log'):
     if p.is_file():z.write(p,'LOGS/'+p.name)
  print('C6C_STOP_ZIP='+str(stop),flush=True)
  raise
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--base',required=True);a.add_argument('--package',required=True);a.add_argument('--pin',required=True)
 x=a.parse_args();install(x)
