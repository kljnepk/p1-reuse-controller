"""Append-only, full-pinned C6S native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C6U_C6S_CHECKPOINT_CONTEXT_R001_20261111'
PARENT='P1_R070C6T_C6R_ORIGINAL_E1_BINDING_R001_20261111'
PARENT_PIN='65ff251b913b68dd5a8d052a1b8b9c3c9de664822ad9b3eb915970f2db651b4f'
RELEASE_FILES=set(['AUDIT_C6S.py', 'BRIDGE_C6S.py', 'CHECKPOINTS_C6S.py', 'CLAIM_MATRIX_C6S.json', 'CONTROLLER_C6S.py', 'DEPENDENCIES_C6S.json', 'INSTALL_C6S.py', 'NEGATIVES_C6S.py', 'PROTOKOL_C6S.md', 'README_C6S.md', 'RUN_C6S.py', 'SELFTEST_C6S.py'])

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
 if not ok:raise RuntimeError('STOP_C6S_'+why)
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
  names=validate_zip(z,PARENT,550,180000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==452 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_452')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==365,'PARENT_CODE_365')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6R.json'))
  ck(status['status']=='PASS_EXECUTED_C6R_ORIGINAL_E1_NOT_FULL_P1','PARENT_NATIVE_STATUS')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C6S_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C6S_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C6S',work),('DOKUMENTACJA',docs)]:
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():
    name=d+'/'+p.relative_to(root).as_posix();b=p.read_bytes()
    ck(len(b)<50000000,'OUTPUT_MEMBER_TOO_LARGE');files[name]=b
 ck(377<=len(files)<=1000,'OUTPUT_FILE_COUNT')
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
   z.writestr('STOP_C6S.json',js({'status':'STOP_C6S_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C6S_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C6S_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for name in ('narzedzia','do_odeslania'):
  d=base/name;secure(d);ck(d.is_dir(),'BASE_SUBDIR_'+name)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_ALREADY_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 old=source_read(parent);new=release_read(Path(args.package),args.pin)
 dep=json.loads(new['DEPENDENCIES_C6S.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_manifest_count']==452 and dep['parent_code_count']==365 and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()},'PARENT_365_SOURCE_HASHES')
 ck(dep['as_filed_source_sha256']==sha(old['AS_FILED_SOURCE_C6L.txt']),'ASFILED_PIN')
 ck(set(old).isdisjoint(new),'SOURCE_COLLISION')
 print('C6S_PREFLIGHT=PASS_NATIVE_C6R_452_MANIFEST_365_PINNED_SOURCES_12_RELEASE',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C6S';docs=stage/'DOKUMENTACJA';code.mkdir();work.parent.mkdir();docs.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for name in ('README_C6S.md','PROTOKOL_C6S.md','CLAIM_MATRIX_C6S.json'):write_once(docs/name,new[name])
  write_once(docs/'PARENT_IDENTITY.json',(json.dumps({'parent':PARENT,'sha256':PARENT_PIN,'code_files':365,'manifest_files':452},indent=2,sort_keys=True)+'\n').encode())
  print('C6S_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'RUN_C6S.py',['--work',work,'--code',code],docs/'RUN_C6S.log',600)
  st=json.loads(job(code,'SELFTEST_C6S.py',['--work',work,'--code',code],docs/'SELFTEST_C6S.log',100).splitlines()[-1])
  ck(st['status']=='PASS_C6S_RUNTIME_GATES' and st['count']==30,'RUNTIME_GATES_30')
  job(code,'AUDIT_C6S.py',['--work',work,'--code',code],docs/'AUDIT_C6S.log',180)
  job(code,'NEGATIVES_C6S.py',['--work',work,'--code',code],docs/'NEGATIVES_C6S.log',320)
  ar=json.loads((work/'AUDIT_SUITE_C6S.json').read_text());nr=json.loads((work/'NEGATIVE_RESULT_C6S.json').read_text())
  ck(ar['status']=='PASS_INDEPENDENT_C6S_FIVE_CHECKPOINT_SCENARIOS' and ar['original_e1_bindings']==5 and ar['delta_subsets']==28 and ar['later_ychild_effects']==16 and ar['stopped_no_checkpoint']==1 and ar['selected_stages']=={'NORMAL':3,'CP3_VERSION':2,'CP3_CONTEXT_CP2_VERSION':1,'DUAL':2,'ALL_CONTEXT':None} and ar['new_source_calls_after_e2']==0 and ar['real_sigkills']==1,'SOURCE_CYCLE_AUDIT')
  ck(nr['status']=='PASS_C6S_SEMANTIC_FALSIFICATIONS' and nr['count']==75 and nr['resealed']==30 and all(r['rejected'] for r in nr['cases']),'NEGATIVES_75')
  ck(file_sha(parent)==PARENT_PIN and all((code/n).read_bytes()==b for n,b in old.items()),'ORIGINAL_UNCHANGED')
  native={'status':'PASS_EXECUTED_C6S_CHECKPOINT_CONTEXT_NOT_FULL_P1','host':platform.system(),
   'parent_sha256':PARENT_PIN,'parent_sources_preserved':365,'audit':ar,'runtime_gate_tests':30,
   'semantic_falsifications':75,'resealed':30,'scope':'RETRIEVED_ORIGINAL_CHECKPOINT_LATEST_LEGAL_STOP_DUAL_AND_ONE_CONTROLLER_RESTART',
   'limits':['BOUNDED_GRAPH_SQL_JOIN_PROFILE','KNOWN_CONTRACT_AT_CERTIFIER','NO_LIVE_SERVICE_UPGRADE_OR_CONTEXT_MIGRATION','NO_ALL_CLAIMS_COMPLETENESS','NO_NEW_EMPTY_H_PENDING_OR_SERVICE_RESTART_QUALIFICATION','NO_SOTA_ADVANTAGE_CLAIM']}
  write_once(docs/'NATIVE_STATUS_C6S.json',(json.dumps(native,indent=2,sort_keys=True)+'\n').encode())
  n,h=pack(code,work,docs,output)
  print('C6S_SOURCE=PASS_FIVE_ORIGINAL_E1_BINDINGS_ZERO_REBUILT_SOURCES',flush=True)
  print('C6S_RUNTIME_GATES=30_OF_30_PASS',flush=True)
  print('C6S_AUDIT=PASS_CP3_CP2_CP1_STOP_28_SUBSETS_16_YCHILD_1_SIGKILL',flush=True)
  print('C6S_NEGATIVES=75_OF_75_REJECTED_30_RESEALED',flush=True)
  print('C6S_ASFILED=BOUNDED_RETRIEVED_CHECKPOINTS_NOT_LIVE_MIGRATION_NOT_FULL_P1',flush=True)
  print('C6S_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
  print('C6S_RESULT_SHA256='+h,flush=True)
  print('C6S_RESULT_FILE='+str(output),flush=True)
  print('C6S_FINAL=PASS_LATEST_LEGAL_CHECKPOINT_AND_STOP_NOT_FULL_P1',flush=True)
 except BaseException as e:
  stop_pack(stop,docs,work,e)
  raise

if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
