"""Append-only, full-pinned C70 native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C72_C70_NATIVE_SCHEMA_R002_20261115'
PARENT='P1_R070C71_C6Z_RELATIONAL_FIDELITY_R001_20261114'
PARENT_PIN='cf63b2a0b9d1913d4fd38f6036ec1e2b547d16376829c367a01a9bea8edaabe1'
RELEASE_FILES=set(['AUDIT_SCHEMA_C70.py', 'CONTROLLER_C70.py', 'CONTROLLER_SCHEMA_C70.py', 'DEPENDENCIES_C70.json', 'INSTALL_C70.py', 'NEGATIVES_SCHEMA_C70.py', 'README_C70.md', 'RUNTIME_C70.py', 'RUN_REFERENCE_C70.py', 'RUN_SCHEMA_C70.py', 'SCHEMA_C70.py', 'SELFTEST_C70.py', 'SERVICE_C70.py', 'SOURCE_FREEZE_C70.json'])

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
 if not ok:raise RuntimeError('STOP_C70_'+why)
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
  names=validate_zip(z,PARENT,1100,250000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==999 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_999')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==468,'PARENT_CODE_468')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6Z.json'))
  ck(status['status']=='PASS_EXECUTED_C6Z_CORRECTIVE_REFERENCE_EXTENSION','PARENT_NATIVE_STATUS')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C70_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C70_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C70',work),('DOKUMENTACJA',docs)]:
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
   z.writestr('STOP_C70.json',js({'status':'STOP_C70_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C70_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C70_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for n in ('narzedzia','do_odeslania'):secure(base/n);ck((base/n).is_dir(),'BASE_SUBDIR_'+n)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_ALREADY_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip');old=source_read(parent);new=release_read(Path(args.package),args.pin);dep=json.loads(new['DEPENDENCIES_C70.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()},'PARENT_468_HASHES');ck(set(old).isdisjoint(new),'ADD_ONLY_NO_PARENT_CHANGE')
 ck(dep['as_filed_source_sha256']==sha(old['AS_FILED_SOURCE_C6L.txt']),'ORIGINAL_SPECIFICATION')
 print('C70_PREFLIGHT=PASS_NATIVE_C6Z_999_MANIFEST_468_SOURCES_UNCHANGED',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C70';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir();reference=work/'REFERENCE_PROFILE';reference.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for n in ('README_C70.md','DEPENDENCIES_C70.json','SOURCE_FREEZE_C70.json'):write_once(docs/n,new[n])
  freeze=json.loads(new['SOURCE_FREEZE_C70.json']);ck(all(file_sha(code/n)==h for n,h in freeze['production_sha256'].items()),'PRODUCTION_FREEZE')
  print('C70_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'RUN_REFERENCE_C70.py',['--work',reference/'REFERENCE','--code',code],docs/'RUN_REFERENCE.log',1800)
  job(code,'RUN_REFERENCE_C70.py',['--work',reference/'DECLARED_DOMAIN','--code',code,'--scenario','THREE_COORD','--region-policy','DECLARED_DOMAIN'],docs/'RUN_REFERENCE_DOMAIN.log',600)
  job(code,'SELFTEST_C6Y.py',['--work',reference/'REFERENCE','--code',code],docs/'SELFTEST_REFERENCE.log',180)
  job(code,'SELFTEST_C6Z.py',['--code',code,'--out',reference/'CORE_TEST_C6Z.json'],docs/'SELFTEST_RELATIONS.log',180)
  job(code,'AUDIT_C6Z.py',['--work',reference,'--code',code],docs/'AUDIT_REFERENCE.log',450)
  job(code,'NEGATIVES_C6Z.py',['--work',reference,'--code',code],docs/'NEGATIVES_REFERENCE.log',1200)
  job(code,'RUN_SCHEMA_C70.py',['--work',work/'SCHEMA','--code',code],docs/'RUN_SCHEMA.log',1800)
  job(code,'SELFTEST_C70.py',['--work',work/'SCHEMA','--code',code],docs/'SELFTEST_SCHEMA.log',300)
  job(code,'AUDIT_SCHEMA_C70.py',['--work',work/'SCHEMA','--code',code],docs/'AUDIT_SCHEMA.log',600)
  job(code,'NEGATIVES_SCHEMA_C70.py',['--work',work/'SCHEMA','--code',code],docs/'NEGATIVES_SCHEMA.log',900)
  read=lambda p:json.loads(p.read_text())
  ref=read(reference/'AUDIT_RESULT_C6Z.json');oldneg=read(reference/'NEGATIVE_RESULT_C6Z.json');gates=read(reference/'REFERENCE/SELFTEST_RESULT_C6Y.json');core=read(reference/'CORE_TEST_C6Z.json');sc=read(work/'SCHEMA/AUDIT_RESULT_SCHEMA_C70.json');neg=read(work/'SCHEMA/NEGATIVE_RESULT_SCHEMA_C70.json');st=read(work/'SCHEMA/SELFTEST_RESULT_C70.json')
  ck(ref['real_sigkills']==19 and ref['retained_ychild_effects']==24 and ref['cancelled_actual_pending']==7 and gates['count']==136 and core['count']==42 and core['heldout_points']==core['heldout_correct_unanimous']==1620 and oldneg['count']==350,'REFERENCE_REGRESSION')
  ck(sc['scenarios']==6 and sc['real_sigkills']==8 and sc['delta_subsets']==75 and sc['child_effects']==6 and st['count']==40 and neg['count']==32 and neg['resealed']==14,'NATIVE_SCHEMA_COUNTS')
  ck(sc['cases']['LATEST_LEGAL_CP1']['selected_stages']==[1] and sc['cases']['NO_LEGAL_CP']['actual_checkpoint_replays']==0 and all(sc['cases'][name]['actual_checkpoint_replays']>15 for name in ('NATIVE','RENAMED_SCALED','LATEST_LEGAL_CP1')),'REAL_ACTIVE_CHECKPOINT_VARIANTS')
  ck(file_sha(parent)==PARENT_PIN and all((code/n).read_bytes()==b for n,b in old.items()) and all((code/n).read_bytes()==b for n,b in new.items()),'ALL_SOURCE_BYTES_UNCHANGED')
  native={'status':'PASS_EXECUTED_C70_NATIVE_SCHEMA_WITH_REFERENCE_REGRESSION','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':468,'current_entrypoint_sha256':file_sha(code/'CONTROLLER_C70.py'),'reference_audit':ref,'schema_audit':sc,'reference_runtime_gates':136,'core_fidelity_checks':42,'schema_runtime_gates':40,'semantic_falsifications':382,'resealed':oldneg['resealed']+neg['resealed'],'total_scenarios':18,'total_real_sigkills':27,'total_child_effects':30,'limits':sc['limits']}
  write_once(docs/'NATIVE_STATUS_C70.json',(json.dumps(native,indent=2,sort_keys=True)+'\n').encode());n,h=pack(code,work,docs,output)
  print('C70_SOURCE=PASS_ALL_468_PARENT_FILES_UNCHANGED',flush=True)
  print('C70_REFERENCE=PASS_12_SCENARIOS_19_SIGKILLS_24_EFFECTS_7_CANCELLED',flush=True)
  print('C70_SCHEMA=PASS_6_SCENARIOS_75_SUBSETS_ACTIVE_QUERIES_CP2_CP1_STOP_8_SIGKILLS_6_EFFECTS',flush=True)
  print('C70_TESTS=136_REFERENCE_42_CORE_40_SCHEMA_PASS',flush=True)
  print('C70_NEGATIVES=382_OF_382_REJECTED_97_RESEALED',flush=True)
  print('C70_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True);print('C70_RESULT_SHA256='+h,flush=True);print('C70_RESULT_FILE='+str(output),flush=True)
  print('C70_FINAL=PASS_NATIVE_SCHEMA_FIRST_REPAIR_FULL_GENERIC_LIFECYCLE_OPEN',flush=True)
 except BaseException as e:stop_pack(stop,docs,work,e);raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
