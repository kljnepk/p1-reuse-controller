"""Append-only, full-pinned C74 native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C76_C74_GRID_EVIDENCE_R001_20261115'
PARENT='P1_R070C75_C73_GUARD_CPU_R001_20261115'
PARENT_PIN='0d77a546a3005d8b2e6230925e0e141a8d61b98fe00a9a225b6ffbc88a3349d6'
RELEASE_FILES=set(['AUDIT_C74.py', 'AUDIT_CONTEXT_C74.py', 'AUDIT_EVIDENCE_C74.py', 'AUDIT_LIFECYCLE_C74.py', 'CONTROLLER_C74.py', 'DEPENDENCIES_C74.json', 'EVIDENCE_C74.py', 'EXPECTED_C73_BEHAVIOR_C74.json', 'INSTALL_C74.py', 'NEGATIVES_EVIDENCE_C74.py', 'NEGATIVES_LIFECYCLE_C74.py', 'README_C74.md', 'REAUDIT_PARENT_C74.py', 'REPORT_C74.py', 'RUNTIME_C74.py', 'RUN_CONTEXT_C74.py', 'RUN_LIFECYCLE_C74.py', 'RUN_MEASUREMENT_C74.py', 'SELFTEST_C74.py', 'SELFTEST_LIFECYCLE_C74.py', 'SOURCE_FREEZE_C74.json'])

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
 if not ok:raise RuntimeError('STOP_C74_'+why)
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
  names=validate_zip(z,PARENT,2000,250000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==1688 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_1688')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==521,'PARENT_CODE_521')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C73.json'))
  ck(status['status']=='PASS_EXECUTED_C73_EQUIVALENT_GUARD_COMPLETE','PARENT_NATIVE_STATUS')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C74_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C74_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C74',work),('DOKUMENTACJA',docs)]:
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():
    name=d+'/'+p.relative_to(root).as_posix();b=p.read_bytes()
    ck(len(b)<50000000,'OUTPUT_MEMBER_TOO_LARGE');files[name]=b
 ck(445<=len(files)<=5000,'OUTPUT_FILE_COUNT')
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
   z.writestr('STOP_C74.json',js({'status':'STOP_C74_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C74_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C74_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for n in ('narzedzia','do_odeslania'):secure(base/n);ck((base/n).is_dir(),'BASE_SUBDIR_'+n)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip');old=source_read(parent);new=release_read(Path(args.package),args.pin);dep=json.loads(new['DEPENDENCIES_C74.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()} and set(old).isdisjoint(new),'PARENT_521_ADD_ONLY')
 print('C74_PREFLIGHT=PASS_NATIVE_C73_1688_MANIFEST_521_SOURCES_UNCHANGED',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C74';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir();saved=stage/'PARENT_REAUDIT';saved.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for n in ('README_C74.md','DEPENDENCIES_C74.json','SOURCE_FREEZE_C74.json'):write_once(docs/n,new[n])
  with zipfile.ZipFile(parent) as z:
   for n in z.namelist():
    rel=n[len(PARENT+'/'):]
    if rel.startswith('WORK/C73/MEASUREMENT/'):write_once(saved/rel[len('WORK/C73/MEASUREMENT/'):],z.read(n))
   write_once(docs/'PARENT_NATIVE_C73.json',z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C73.json'))
  print('C74_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'REAUDIT_PARENT_C74.py',['--work',saved,'--code',code],docs/'PARENT_REAUDIT.log',300)
  job(code,'SELFTEST_GUARD_C73.py',['--out',work/'GUARD_TESTS_C73.json'],docs/'GUARD_REGRESSION.log',180)
  measurement=work/'MEASUREMENT';live=work/'LIFECYCLE';context=work/'CONTEXT'
  job(code,'RUN_MEASUREMENT_C74.py',['--work',measurement,'--code',code,'--challenge',code/'CHALLENGE_C72.json'],docs/'RUN_MEASUREMENT.log',3000)
  job(code,'AUDIT_C72.py',['--work',measurement,'--code',code],docs/'AUDIT_PHYSICAL.log',300)
  job(code,'AUDIT_C74.py',['--work',measurement,'--code',code],docs/'AUDIT_EVIDENCE.log',300)
  job(code,'NEGATIVES_C72.py',['--work',measurement,'--code',code],docs/'NEGATIVES_MEASUREMENT.log',600)
  job(code,'RUN_LIFECYCLE_C74.py',['--work',live,'--code',code],docs/'RUN_LIFECYCLE.log',1800)
  job(code,'SELFTEST_LIFECYCLE_C74.py',['--work',live,'--code',code],docs/'SELFTEST_LIFECYCLE.log',300)
  job(code,'SELFTEST_C74.py',['--work',live,'--code',code],docs/'SELFTEST_EVIDENCE.log',300)
  job(code,'AUDIT_LIFECYCLE_C74.py',['--work',live,'--code',code],docs/'AUDIT_LIFECYCLE.log',600)
  job(code,'NEGATIVES_LIFECYCLE_C74.py',['--work',live,'--code',code],docs/'NEGATIVES_LIFECYCLE.log',900)
  job(code,'NEGATIVES_EVIDENCE_C74.py',['--work',live,'--code',code],docs/'NEGATIVES_EVIDENCE.log',300)
  job(code,'RUN_CONTEXT_C74.py',['--work',context,'--code',code],docs/'RUN_CONTEXT.log',900)
  job(code,'AUDIT_CONTEXT_C74.py',['--work',context,'--code',code],docs/'AUDIT_CONTEXT.log',300)
  job(code,'AUDIT_C74.py',['--work',measurement,'--code',code,'--verify-summary'],docs/'VERIFY_FINAL.log',300)
  job(code,'REPORT_C74.py',['--work',work],docs/'REPORT.log',60)
  read=lambda p:json.loads(p.read_text())
  result=read(measurement/'AUDIT_RESULT_C74.json');guard=read(work/'GUARD_TESTS_C73.json');gates=read(live/'SELFTEST_RESULT_LIFECYCLE_C74.json');ev=read(live/'SELFTEST_RESULT_C74.json');life=read(live/'AUDIT_RESULT_LIFECYCLE_C74.json');ctx=read(context/'AUDIT_RESULT_CONTEXT_C74.json');neg=read(live/'NEGATIVE_RESULT_EVIDENCE_C74.json');ng=read(measurement/'NEGATIVE_RESULT_C72.json');nl=read(live/'NEGATIVE_RESULT_LIFECYCLE_C74.json')
  ck(result['complete_arms']==16 and result['engine_execution_complete'] and result['worlds']==4 and guard['checks']==870 and gates['count']==43 and ev['count']==32 and neg['count']==16 and ng['count']==26 and nl['count']==80 and life['real_sigkills']==16 and life['cancelled_actual_pending']==8 and life['retained_effects']==5 and life['late_wrong_effects_detected']==1 and ctx['real_sigkills']==4 and ctx['stale_certificates_issued']==0,'CURRENT_SCOPE_AND_TESTS')
  ck(all((code/n).read_bytes()==b for n,b in {**old,**new}.items()) and file_sha(parent)==PARENT_PIN,'ALL_SOURCE_BYTES_UNCHANGED')
  status={'status':'PASS_EXECUTED_C74_REDUCED_PHYSICAL_GRID_COST','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':521,'measurement':result,'guard_equivalence_checks':870,'runtime_gates':75,'lifecycle':life,'context_refusal':ctx,'real_sigkills':20,'semantic_falsifications':122,'engine_execution_complete':True,'limits':result['limits']}
  write_once(docs/'NATIVE_STATUS_C74.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode());n,h=pack(code,work,docs,output)
  print('C74_SOURCE=PASS_521_PARENT_FILES_UNCHANGED',flush=True)
  print('C74_TESTS=870_GUARD_43_LIFECYCLE_32_EVIDENCE_PASS',flush=True)
  print('C74_LIFECYCLE=PASS_20_SIGKILLS_8_CANCELLED_5_EFFECTS_1_LATE_WRONG_RETAINED',flush=True)
  print('C74_CONTEXT=PASS_LIVE_CHANGE_DURING_VALIDATION_REFUSED_NO_FALSE_EMPTY_H',flush=True)
  print('C74_NEGATIVES=122_OF_122_REJECTED',flush=True)
  print('C74_MEASUREMENT='+js(result['totals']),flush=True)
  print('C74_REDUCTION='+str(result['parent_target_origins'])+'_TO_'+str(result['current_target_origins'])+'_SAVED_'+str(result['avoided_target_origins'])+'_TARGET_ORIGINS',flush=True)
  print('C74_COMPLETE_ARMS=16_OF_16',flush=True)
  print('C74_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True);print('C74_RESULT_SHA256='+h,flush=True);print('C74_RESULT_FILE='+str(output),flush=True)
  print('C74_FINAL=PASS_REUSED_PHYSICAL_GRID_EVIDENCE_COST_REDUCED_ADVANTAGE_OPEN',flush=True)
 except BaseException as e:stop_pack(stop,docs,work,e);raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
