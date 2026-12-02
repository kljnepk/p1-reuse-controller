"""Append-only, full-pinned C6U native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C6W_C6U_PENDING_EMPTY_LATE_R001_20261112'
PARENT='P1_R070C6V_C6T_ACTIVE_CP_LINEAR3_R001_20261112'
PARENT_PIN='63014e9d1d83be48a6c5ab1c72628f2603dd3feaaf32978dd913d74e2694b2dc'
RELEASE_FILES=set(['AUDIT_C6U.py', 'CLAIM_MATRIX_C6U.json', 'CONTROLLER_C6U.py', 'DEPENDENCIES_C6U.json', 'GAP_REGISTER_C6U.json', 'INSTALL_C6U.py', 'NEGATIVES_C6U.py', 'PROTOKOL_C6U.md', 'README_C6U.md', 'RUNTIME_C6U.py', 'RUN_C6U.py', 'SELFTEST_C6U.py'])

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
 if not ok:raise RuntimeError('STOP_C6U_'+why)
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
  names=validate_zip(z,PARENT,650,180000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==479 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_479')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==390,'PARENT_CODE_390')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6T.json'))
  ck(status['status']=='PASS_EXECUTED_C6T_ACTIVE_CP_LINEAR3_NOT_FULL_P1','PARENT_NATIVE_STATUS')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C6U_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C6U_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C6U',work),('DOKUMENTACJA',docs)]:
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():
    name=d+'/'+p.relative_to(root).as_posix();b=p.read_bytes()
    ck(len(b)<50000000,'OUTPUT_MEMBER_TOO_LARGE');files[name]=b
 ck(390<=len(files)<=1000,'OUTPUT_FILE_COUNT')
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
   z.writestr('STOP_C6U.json',js({'status':'STOP_C6U_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C6U_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C6U_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for name in ('narzedzia','do_odeslania'):
  d=base/name;secure(d);ck(d.is_dir(),'BASE_SUBDIR_'+name)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_ALREADY_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 old=source_read(parent);new=release_read(Path(args.package),args.pin)
 dep=json.loads(new['DEPENDENCIES_C6U.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_manifest_count']==479 and dep['parent_code_count']==390 and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()},'PARENT_390_SOURCE_HASHES')
 ck(dep['as_filed_source_sha256']==sha(old['AS_FILED_SOURCE_C6L.txt']),'ASFILED_PIN')
 ck(set(old).isdisjoint(new),'SOURCE_COLLISION')
 print('C6U_PREFLIGHT=PASS_NATIVE_C6T_479_MANIFEST_390_PINNED_SOURCES_12_RELEASE',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C6U';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for name in ('README_C6U.md','PROTOKOL_C6U.md','CLAIM_MATRIX_C6U.json','GAP_REGISTER_C6U.json'):write_once(docs/name,new[name])
  write_once(docs/'PARENT_IDENTITY.json',(json.dumps({'parent':PARENT,'sha256':PARENT_PIN,'code_files':390,'manifest_files':479},indent=2,sort_keys=True)+'\n').encode())
  print('C6U_EXECUTION_HOST='+platform.system(),flush=True)
  prior=work/'REGRESSION_C6T';live=work/'LIFECYCLE'
  job(code,'RUN_C6T.py',['--work',prior,'--code',code],docs/'REGRESSION_RUN_C6T.log',600)
  job(code,'SELFTEST_C6T.py',['--work',prior,'--code',code],docs/'REGRESSION_SELFTEST_C6T.log',100)
  job(code,'AUDIT_C6T.py',['--work',prior,'--code',code],docs/'REGRESSION_AUDIT_C6T.log',180)
  job(code,'NEGATIVES_C6T.py',['--work',prior,'--code',code],docs/'REGRESSION_NEGATIVES_C6T.log',320)
  pa=json.loads((prior/'AUDIT_SUITE_C6T.json').read_text());pn=json.loads((prior/'NEGATIVE_RESULT_C6T.json').read_text());ps=json.loads((prior/'SELFTEST_RESULT_C6T.json').read_text())
  ck(pa['status']=='PASS_INDEPENDENT_C6T_TWO_SCENARIOS' and pn['count']==70 and pn['resealed']==17 and all(r['rejected'] for r in pn['cases']) and ps['count']==35,'C6T_REGRESSION')
  job(code,'RUN_C6U.py',['--work',live,'--code',code],docs/'RUN_C6U.log',600)
  st=json.loads(job(code,'SELFTEST_C6U.py',['--work',live,'--code',code],docs/'SELFTEST_C6U.log',100).splitlines()[-1])
  ck(st['status']=='PASS_C6U_RUNTIME_GATES' and st['count']==22,'RUNTIME_GATES_22')
  job(code,'AUDIT_C6U.py',['--work',live,'--code',code],docs/'AUDIT_C6U.log',180)
  job(code,'NEGATIVES_C6U.py',['--work',live,'--code',code],docs/'NEGATIVES_C6U.log',320)
  ar=json.loads((live/'AUDIT_RESULT_C6U.json').read_text());nr=json.loads((live/'NEGATIVE_RESULT_C6U.json').read_text())
  ck(ar['status']=='PASS_INDEPENDENT_C6U_CONTINUOUS_LIFECYCLE' and ar['cancelled_actual_pending']==2 and ar['late_contradictions']==2 and ar['retained_physical_effects']==4 and ar['reconciled_remote_effects']==1 and ar['terminal_empty_h'] and ar['post_empty_physical_fallbacks']==2 and ar['real_sigkills']==4,'LIFECYCLE_AUDIT')
  ck(nr['status']=='PASS_C6U_SEMANTIC_FALSIFICATIONS' and nr['count']==77 and nr['resealed']==13 and all(r['rejected'] for r in nr['cases']),'NEGATIVES_77')
  ck(file_sha(parent)==PARENT_PIN and all((code/n).read_bytes()==b for n,b in old.items()),'ORIGINAL_UNCHANGED')
  ck(all((code/n).read_bytes()==b for n,b in new.items()),'RELEASE_UNCHANGED')
  native={'status':'PASS_EXECUTED_C6U_PENDING_EMPTY_LATE_NOT_FULL_P1','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':390,'audit':ar,'regression_c6t':pa,'runtime_gate_tests':22,'semantic_falsifications':77,'resealed':13,'regression_runtime_gate_tests':35,'regression_semantic_falsifications':70,'total_real_sigkills':6,'scope':'CONTINUOUS_PENDING_LATE_REVISION_EMPTY_H_WITH_SEPARATE_C6T_REGRESSION','limits':['BOUNDED_GRAPH_SQL_JOIN_PROFILE','KNOWN_CONTRACT_AT_CERTIFIER','EXPLICIT_EXTERNAL_CONTRACT_TRANSITIONS_AFTER_ACK','NO_LIVE_SERVICE_UPGRADE_OR_RESTART','NO_ALL_CLAIMS_COMPLETENESS','NO_SOTA_ADVANTAGE_CLAIM']}
  write_once(docs/'NATIVE_STATUS_C6U.json',(json.dumps(native,indent=2,sort_keys=True)+'\n').encode())
  n,h=pack(code,work,docs,output)
  print('C6U_PARENT_REGRESSION=PASS_C6T_35_GATES_70_NEGATIVES_2_SIGKILLS',flush=True)
  print('C6U_SOURCE=PASS_390_PARENT_FILES_UNCHANGED',flush=True)
  print('C6U_RUNTIME_GATES=22_OF_22_PASS',flush=True)
  print('C6U_AUDIT=PASS_2_PENDING_CANCELLED_2_LATE_4_EFFECTS_1_RECONCILED_EMPTY_H_4_SIGKILLS',flush=True)
  print('C6U_NEGATIVES=77_OF_77_REJECTED_13_RESEALED',flush=True)
  print('C6U_ASFILED=BOUNDED_LIFECYCLE_WITH_REFERENCE_REGRESSION_NOT_FULL_P1',flush=True)
  print('C6U_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
  print('C6U_RESULT_SHA256='+h,flush=True)
  print('C6U_RESULT_FILE='+str(output),flush=True)
  print('C6U_FINAL=PASS_PENDING_LATE_REVISION_EMPTY_H_NOT_FULL_P1',flush=True)
 except BaseException as e:
  stop_pack(stop,docs,work,e)
  raise

if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
