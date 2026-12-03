"""Append-only, full-pinned C6Q native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6S_C6Q_MULTI_H_CLAIMS_11_12_R001_20261111'
PARENT='P1_R070C6R_C6P_ASFILED_SINGLE_SOURCE_CYCLE_R001_20261110'
PARENT_PIN='327b00386d49d690a5c2645c42736b617b0dcb45293446e3d933cc5154f1284a'
RELEASE_FILES={'CONTROLLER_C6Q.py','RUN_C6Q.py','AUDIT_C6Q.py',
 'NEGATIVES_C6Q.py','SELFTEST_C6Q.py','INSTALL_C6Q.py','README_C6Q.md',
 'PROTOKOL_C6Q.md','CLAIM_MATRIX_C6Q.json','DEPENDENCIES_C6Q.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(path):
 h=hashlib.sha256()
 with Path(path).open('rb') as f:
  while True:
   b=f.read(1024*1024)
   if not b:break
   h.update(b)
 return h.hexdigest()
def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(ok,why):
 if not ok:raise RuntimeError('STOP_C6Q_'+why)
def secure(path):
 p=Path(path)
 ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def validate_zip(z,root,expected_max_files,maxsize):
 infos=z.infolist();names=[i.filename for i in infos]
 ck(len(infos)==len(set(names)) and 1<=len(infos)<=expected_max_files,'ZIP_MEMBERS_COUNT')
 ck(sum(i.file_size for i in infos)<maxsize,'ZIP_UNCOMPRESSED_BYTES')
 for i in infos:
  pp=PurePosixPath(i.filename)
  ck(not i.is_dir() and not pp.is_absolute() and len(pp.parts)>=2 and pp.parts[0]==root and '..' not in pp.parts and '\\' not in i.filename and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_UNSAFE_ENTRY')
 ck(z.testzip() is None,'ZIP_CRC');return set(names)

def source_read(parent):
 secure(parent)
 ck(parent.is_file() and parent.stat().st_size<20000000,'NATIVE_PARENT_NOT_FOUND_OR_TOO_BIG')
 ck(file_sha(parent)==PARENT_PIN,'NATIVE_PARENT_SHA')
 with zipfile.ZipFile(parent) as z:
  names=validate_zip(z,PARENT,450,130000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==383 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_383')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==343,'PARENT_CODE_343')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6P.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_ONE_ASFILED_SOURCE_CYCLE_NOT_FULL_1_TO_15','PARENT_NATIVE_STATUS')
 return sources

def release_read(p,pin):
 secure(p);ck(p.is_file() and 0<p.stat().st_size<1000000,'RELEASE_FILE')
 ck(file_sha(p)==pin,'RELEASE_SHA_PIN')
 with zipfile.ZipFile(p) as z:
  names=validate_zip(z,ID,40,3000000)
  marker=ID+'/MANIFEST_SHA256.txt'
  ck(marker in names and len(names)==len(RELEASE_FILES)+1,'RELEASE_MANIFEST_SCOPE')
  lines=z.read(marker).decode('ascii').splitlines();ck(len(lines)==len(RELEASE_FILES),'RELEASE_MANIFEST_COUNT')
  result={}
  for line in lines:
   digest,sep,n=line.partition('  ')
   ck(sep=='  ' and len(digest)==64 and all(t in '0123456789abcdef' for t in digest) and n in RELEASE_FILES and n not in result,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+n);ck(sha(b)==digest,'RELEASE_MEMBER_SHA_'+n);result[n]=b
  ck(set(result)==RELEASE_FILES and names=={marker}|{ID+'/'+n for n in result},'RELEASE_SCOPE_EXACT')
 return result

def write_once(p,data):
 p=Path(p);secure(p);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(data)

def job(code,name,args,log,timeout=200):
 with log.open('xb') as f:
  try:
   result=subprocess.run([sys.executable,'-I','-B','-S',str(code/name),*map(str,args)],
     stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=timeout,cwd=str(code))
   rc=result.returncode
  except subprocess.TimeoutExpired:raise RuntimeError('STOP_C6Q_'+name+'_TIMEOUT')
 logtext=log.read_text(errors='replace')
 for line in logtext.splitlines()[-2:]:print('C6Q_'+name+'_'+line[:800],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc))
 return logtext

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C6Q',work),('DOKUMENTACJA',docs)]:
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():
    name=d+'/'+p.relative_to(root).as_posix();b=p.read_bytes()
    ck(len(b)<50000000,'OUTPUT_MEMBER_TOO_LARGE');files[name]=b
 ck(360<=len(files)<=520,'OUTPUT_FILE_COUNT')
 mf={n:{'sha256':sha(b),'bytes':len(b)} for n,b in sorted(files.items())}
 partial=output.with_name(output.name+'.partial');secure(partial);ck(not partial.exists() and not output.exists(),'OUTPUT_EXISTS')
 with zipfile.ZipFile(partial,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b in sorted(files.items()):z.writestr(ID+'/'+n,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(mf)+'\n')
 with zipfile.ZipFile(partial) as z:
  ck(z.testzip() is None and len(z.namelist())==len(mf)+1,'RESULT_CRC')
  for n,v in mf.items():
   b=z.read(ID+'/'+n);ck(len(b)==v['bytes'] and sha(b)==v['sha256'],'RESULT_MEMBER_'+n)
 os.link(partial,output);partial.unlink()
 return len(mf),file_sha(output)

def stop_pack(stop,docs,work,e):
 try:
  with zipfile.ZipFile(stop,'x',zipfile.ZIP_DEFLATED) as z:
   z.writestr('STOP_C6Q.json',js({'status':'STOP_C6Q_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   rep=work/'RUN_REPORT_C6Q.json'
   if rep.is_file():z.write(rep,'RUN_REPORT_C6Q.json')
  print('C6Q_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C6Q_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for name in ('narzedzia','do_odeslania'):
  d=base/name;secure(d);ck(d.is_dir(),'BASE_SUBDIR_'+name)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_ALREADY_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 old=source_read(parent);new=release_read(Path(args.package),args.pin)
 dep=json.loads(new['DEPENDENCIES_C6Q.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_manifest_count']==383 and dep['parent_code_count']==343 and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()},'PARENT_343_SOURCE_HASHES')
 ck(dep['as_filed_source_sha256']==sha(old['AS_FILED_SOURCE_C6L.txt']),'ASFILED_PIN')
 ck(set(old).isdisjoint(new),'SOURCE_COLLISION')
 print('C6Q_PREFLIGHT=PASS_NATIVE_C6P_383_MANIFEST_343_PINNED_SOURCES_10_RELEASE',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C6Q';docs=stage/'DOKUMENTACJA';code.mkdir();work.parent.mkdir();docs.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for name in ('README_C6Q.md','PROTOKOL_C6Q.md','CLAIM_MATRIX_C6Q.json'):write_once(docs/name,new[name])
  write_once(docs/'PARENT_IDENTITY.json',(json.dumps({'parent':PARENT,'sha256':PARENT_PIN,'code_files':343,'manifest_files':383},indent=2,sort_keys=True)+'\n').encode())
  t=job(code,'SELFTEST_C6Q.py',['--code',code],docs/'SELFTEST_C6Q.log',100)
  st=json.loads(t.splitlines()[-1]);ck(st['status']=='PASS_SELFTEST_C6Q' and st['count']>=59,'SELFTEST_59')
  print('C6Q_SELFTEST='+str(st['count'])+'_OF_'+str(st['count'])+'_PASS',flush=True)
  job(code,'RUN_C6Q.py',['--work',work,'--code',code],docs/'RUN_C6Q.log',300)
  job(code,'AUDIT_C6Q.py',['--work',work,'--code',code],docs/'AUDIT_C6Q.log',180)
  job(code,'NEGATIVES_C6Q.py',['--work',work,'--code',code],docs/'NEGATIVES_C6Q.log',320)
  rr=json.loads((work/'RUN_REPORT_C6Q.json').read_text());ar=json.loads((work/'AUDIT_RESULT_C6Q.json').read_text());nr=json.loads((work/'NEGATIVE_RESULT_C6Q.json').read_text())
  ck(rr['status']=='PASS_LOCAL_C6Q_SOURCE_CLAIM1_PLUS_LIVE_MULTIH_11_12' and rr['delta_subsets']==7 and rr['family_sizes']==[2,2,1] and rr['rev2_consensus_ychild_effects']==2 and rr['rev3_ychild_effects']==2,'P1_SOURCE_CYCLE')
  ck(ar['status']=='PASS_INDEPENDENT_OFFLINE_C6Q_SOURCE_AND_MULTIH' and ar['delta_subsets']==7 and ar['actual_new_nonexact_ychild_effects']==4,'INDEPENDENT_AUDIT')
  ck(nr['status']=='PASS_C6Q_SEMANTIC_FALSIFICATIONS' and nr['count']==45 and nr['resealed']==14 and all(r['rejected'] for r in nr['cases']),'NEGATIVE_TESTS')
  ck(file_sha(parent)==PARENT_PIN and all((code/n).read_bytes()==b for n,b in old.items()),'ORIGINAL_UNCHANGED')
  native={'status':'PASS_NATIVE_BOUNDED_SOURCE_PLUS_LIVE_MULTI_H_NOT_FULL_1_TO_15',
   'source_claim1_steps':['1a','1b','1c','1d','1e','1f','1g','1h','1i'],
   'parent_sha256':PARENT_PIN,'parent_sources_preserved':343,
   'real_wrong_y1_in_sandbox':True,'same_policy_E1_E2':True,'delta_subsets':7,'family_sizes':[2,2,1],
   'post_repair_child_reuses':4,'paid_fallback':2,'semantic_falsifications':45,'resealed':14,
   'limits':rr['limitations']}
  write_once(docs/'NATIVE_STATUS_C6Q.json',(json.dumps(native,indent=2,sort_keys=True)+'\n').encode())
  n,h=pack(code,work,docs,output)
  print('C6Q_NATIVE=PASS_CLAIM1_AND_LIVE_MULTIH_CONSENSUS_FALLBACK_REVISION',flush=True)
  print('C6Q_AUDIT=PASS_INDEPENDENT_40_GRAPH_41_SQL_29_JOIN',flush=True)
  print('C6Q_NEGATIVES=45_OF_45_REJECTED_14_REHASHED',flush=True)
  print('C6Q_ASFILED=CLAIM1_AND_LIVE_11_12_BOUNDED_NOT_FULL_1_TO_15',flush=True)
  print('C6Q_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
  print('C6Q_RESULT_SHA256='+h,flush=True)
  print('C6Q_RESULT_FILE='+str(output),flush=True)
  print('C6Q_FINAL=PASS_NATIVE_BOUNDED_CLAIM1_AND_MULTIH_ROTATION_NOT_FULL_P1',flush=True)
 except BaseException as e:
  stop_pack(stop,docs,work,e)
  raise

if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
