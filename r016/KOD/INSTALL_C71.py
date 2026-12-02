"""Append-only, full-pinned C71 native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C73_C71_CONTINUOUS_SCHEMA_R001_20261115'
PARENT='P1_R070C72_C70_NATIVE_SCHEMA_R002_20261115'
PARENT_PIN='9b33ae93f82db4a8388c0d28455036c00060b36a410b5681faaa66c3403a89df'
RELEASE_FILES=set(['AUDIT_C71.py', 'CONTROLLER_C71.py', 'DEPENDENCIES_C71.json', 'INSTALL_C71.py', 'NEGATIVES_C71.py', 'README_C71.md', 'RUNTIME_C71.py', 'RUN_C71.py', 'RUN_REFERENCE_C71.py', 'RUN_SCHEMA_PARENT_C71.py', 'SELFTEST_C71.py', 'SERVICE_C71.py', 'SOURCE_FREEZE_C71.json'])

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
 if not ok:raise RuntimeError('STOP_C71_'+why)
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
 ck(parent.is_file() and parent.stat().st_size<40000000,'NATIVE_PARENT_NOT_FOUND_OR_TOO_BIG')
 ck(file_sha(parent)==PARENT_PIN,'NATIVE_PARENT_SHA')
 with zipfile.ZipFile(parent) as z:
  names=validate_zip(z,PARENT,1500,250000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==1198 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_1198')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==482,'PARENT_CODE_482')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C70.json'))
  ck(status['status']=='PASS_EXECUTED_C70_NATIVE_SCHEMA_WITH_REFERENCE_REGRESSION','PARENT_NATIVE_STATUS')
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

def job(code,name,args,log,timeout=300):
 with log.open('xb') as f:
  p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/name),*map(str,args)],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,cwd=str(code),start_new_session=True)
  try:rc=p.wait(timeout=timeout)
  except subprocess.TimeoutExpired:
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C71_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C71_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C71',work),('DOKUMENTACJA',docs)]:
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():
    name=d+'/'+p.relative_to(root).as_posix();b=p.read_bytes()
    ck(len(b)<50000000,'OUTPUT_MEMBER_TOO_LARGE');files[name]=b
 ck(445<=len(files)<=2000,'OUTPUT_FILE_COUNT')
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
   z.writestr('STOP_C71.json',js({'status':'STOP_C71_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C71_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C71_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for n in ('narzedzia','do_odeslania'):secure(base/n);ck((base/n).is_dir(),'BASE_SUBDIR_'+n)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip');old=source_read(parent);new=release_read(Path(args.package),args.pin);dep=json.loads(new['DEPENDENCIES_C71.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()} and set(old).isdisjoint(new),'PARENT_482_ADD_ONLY')
 print('C71_PREFLIGHT=PASS_NATIVE_C70_R002_1198_MANIFEST_482_SOURCES_UNCHANGED',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C71';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir();reference=work/'REFERENCE_PROFILE';reference.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for n in ('README_C71.md','DEPENDENCIES_C71.json','SOURCE_FREEZE_C71.json'):write_once(docs/n,new[n])
  freeze=json.loads(new['SOURCE_FREEZE_C71.json']);ck(all(file_sha(code/n)==h for n,h in freeze['production_sha256'].items()),'PRODUCTION_FREEZE')
  print('C71_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'RUN_REFERENCE_C71.py',['--work',reference/'REFERENCE','--code',code],docs/'RUN_REFERENCE.log',1800)
  job(code,'RUN_REFERENCE_C71.py',['--work',reference/'DECLARED_DOMAIN','--code',code,'--scenario','THREE_COORD','--region-policy','DECLARED_DOMAIN'],docs/'RUN_REFERENCE_DOMAIN.log',600)
  job(code,'SELFTEST_C6Y.py',['--work',reference/'REFERENCE','--code',code],docs/'SELFTEST_REFERENCE.log',180)
  job(code,'SELFTEST_C6Z.py',['--code',code,'--out',reference/'CORE_TEST_C6Z.json'],docs/'SELFTEST_RELATIONS.log',180)
  job(code,'AUDIT_C6Z.py',['--work',reference,'--code',code],docs/'AUDIT_REFERENCE.log',450)
  job(code,'NEGATIVES_C6Z.py',['--work',reference,'--code',code],docs/'NEGATIVES_REFERENCE.log',1200)
  job(code,'RUN_SCHEMA_PARENT_C71.py',['--work',work/'SCHEMA_PARENT','--code',code],docs/'RUN_SCHEMA_PARENT.log',1800)
  job(code,'SELFTEST_C70.py',['--work',work/'SCHEMA_PARENT','--code',code],docs/'SELFTEST_SCHEMA_PARENT.log',300)
  job(code,'AUDIT_SCHEMA_C70.py',['--work',work/'SCHEMA_PARENT','--code',code],docs/'AUDIT_SCHEMA_PARENT.log',600)
  job(code,'NEGATIVES_SCHEMA_C70.py',['--work',work/'SCHEMA_PARENT','--code',code],docs/'NEGATIVES_SCHEMA_PARENT.log',900)
  job(code,'RUN_C71.py',['--work',work/'LIFECYCLE','--code',code],docs/'RUN_LIFECYCLE.log',1800)
  job(code,'SELFTEST_C71.py',['--work',work/'LIFECYCLE','--code',code],docs/'SELFTEST_LIFECYCLE.log',300)
  job(code,'AUDIT_C71.py',['--work',work/'LIFECYCLE','--code',code],docs/'AUDIT_LIFECYCLE.log',600)
  job(code,'NEGATIVES_C71.py',['--work',work/'LIFECYCLE','--code',code],docs/'NEGATIVES_LIFECYCLE.log',900)
  read=lambda p:json.loads(p.read_text())
  ref=read(reference/'AUDIT_RESULT_C6Z.json');rn=read(reference/'NEGATIVE_RESULT_C6Z.json');rg=read(reference/'REFERENCE/SELFTEST_RESULT_C6Y.json');core=read(reference/'CORE_TEST_C6Z.json');sc=read(work/'SCHEMA_PARENT/AUDIT_RESULT_SCHEMA_C70.json');sn=read(work/'SCHEMA_PARENT/NEGATIVE_RESULT_SCHEMA_C70.json');sg=read(work/'SCHEMA_PARENT/SELFTEST_RESULT_C70.json')
  live=read(work/'LIFECYCLE/AUDIT_RESULT_C71.json');ng=read(work/'LIFECYCLE/SELFTEST_RESULT_C71.json');nn=read(work/'LIFECYCLE/NEGATIVE_RESULT_C71.json')
  ck(ref['real_sigkills']==19 and ref['retained_ychild_effects']==24 and ref['cancelled_actual_pending']==7 and rg['count']==136 and core['count']==42 and core['heldout_correct_unanimous']==core['heldout_points']==1620 and rn['count']==350,'REFERENCE_REGRESSION')
  ck(sc['scenarios']==6 and sc['real_sigkills']==8 and sc['child_effects']==6 and sc['delta_subsets']==75 and sg['count']==40 and sn['count']==32,'SCHEMA_PARENT_REGRESSION')
  ck(live['scenarios']==2 and live['real_sigkills']==14 and live['cancelled_actual_pending']==8 and live['retained_effects']==5 and live['late_wrong_effects_detected']==1 and ng['count']==43 and nn['count']==80 and nn['resealed']==31,'CONTINUOUS_SCHEMA_COUNTS')
  ck(all((code/n).read_bytes()==b for n,b in {**old,**new}.items()) and file_sha(parent)==PARENT_PIN,'ALL_SOURCE_BYTES_UNCHANGED')
  status={'status':'PASS_EXECUTED_C71_CONTINUOUS_SCHEMA_WITH_C70_REGRESSION','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':482,'current_controller_source_sha256':file_sha(code/'CONTROLLER_C71.py'),'reference_audit':ref,'schema_parent_audit':sc,'lifecycle_audit':live,'reference_runtime_gates':136,'schema_parent_runtime_gates':40,'core_checks':42,'new_runtime_gates':43,'semantic_falsifications':rn['count']+sn['count']+nn['count'],'resealed':rn['resealed']+sn['resealed']+nn['resealed'],'total_scenarios':20,'total_real_sigkills':41,'total_retained_effects':35,'total_cancelled_pending':15,'new_late_wrong_effects_detected':1,'limits':live['limits']}
  write_once(docs/'NATIVE_STATUS_C71.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode());n,h=pack(code,work,docs,output)
  print('C71_SOURCE=PASS_482_PARENT_FILES_UNCHANGED',flush=True)
  print('C71_PARENT_REGRESSION=PASS_18_SCENARIOS_27_SIGKILLS_30_EFFECTS_7_CANCELLED',flush=True)
  print('C71_LIFECYCLE=PASS_2_SCENARIOS_14_SIGKILLS_8_PENDING_CANCELLED_5_EFFECTS',flush=True)
  print('C71_LATE_COUNTEREXAMPLE=DETECTED_1_ALREADY_COMMITTED_EFFECT_RETAINED_EMPTY_H_SAFE_FALLBACK',flush=True)
  print('C71_TESTS=136_REFERENCE_40_SCHEMA_PARENT_43_LIFECYCLE_42_CORE_PASS',flush=True)
  print('C71_NEGATIVES=462_OF_462_REJECTED_128_RESEALED',flush=True)
  print('C71_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True);print('C71_RESULT_SHA256='+h,flush=True);print('C71_RESULT_FILE='+str(output),flush=True)
  print('C71_FINAL=PASS_CONTINUOUS_SCHEMA_CONSENSUS_LATE_EMPTY_CONTEXT_EXTERNAL_UTILITY_OPEN',flush=True)
 except BaseException as e:stop_pack(stop,docs,work,e);raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
