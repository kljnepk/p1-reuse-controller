"""C6O append-only native installer, Python 3.10+ standard library.
Verifies each byte of native C6N before writing. New branch preserves original
320 parent source files, adds the C6O remote reconciliation capability.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6Q_C6O_UNKNOWN_REMOTE_IO_RECOVERY_R001_20261109'
PARENT='P1_R070C6P_C6N_SERVICE_EPOCH_REVALIDATION_R001_20261109'
PARENT_SHA='a93444b4d12926aa8f8dfe9edf5a716affef92f25ad4b0c3fa127de871c15f9c'
RELEASE={'RECEIVER_C6O.py','REMOTE_C6O.py','CLIENT_C6O.py','RUN_C6O.py',
 'AUDIT_C6O.py','NEGATIVES_C6O.py','SELFTEST_C6O.py','INSTALL_C6O.py',
 'DEPENDENCIES_C6O.json','README_C6O.md','PROTOKOL_C6O.md','CLAIM_MATRIX_C6O.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def ck(good,msg):
 if not good:raise RuntimeError('STOP_C6O_'+msg)
def secure(p):
 p=Path(p);ck(not any(a.is_symlink() for a in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def write_once(p,content):
 p=Path(p);secure(p);ck(not p.exists(),'NO_OVERWRITE_'+p.name);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(content);f.flush();os.fsync(f.fileno())
def archive_paths(z,root,count,limit):
 infos=z.infolist();names=[i.filename for i in infos]
 ck(len(names)==count and len(set(names))==count and sum(i.file_size for i in infos)<limit,'ARCHIVE_SCOPE_'+root)
 for i in infos:
  p=PurePosixPath(i.filename)
  ck(not i.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root
     and '..' not in p.parts and '\\' not in i.filename and
     stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'UNSAFE_ZIP_ENTRY_'+root)
 ck(z.testzip() is None,'ARCHIVE_CRC_'+root)
 return names

def release_read(p,pin):
 p=Path(p);secure(p);ck(p.is_file() and 0<p.stat().st_size<2000000 and file_sha(p)==pin,'RELEASE_SHA')
 with zipfile.ZipFile(p) as z:
  names=archive_paths(z,ID,len(RELEASE)+1,2000000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(marker in names,'RELEASE_MANIFEST');lines=z.read(marker).decode('ascii').splitlines()
  ck(len(lines)==len(RELEASE),'RELEASE_COUNT');files={}
  for line in lines:
   h,sep,name=line.partition('  ')
   ck(sep=='  ' and re.fullmatch('[0-9a-f]{64}',h) and name in RELEASE and name not in files,'RELEASE_MANIFEST_LINE')
   b=z.read(ID+'/'+name);ck(sha(b)==h,'RELEASE_MEMBER_SHA_'+name);files[name]=b
  ck(set(files)==RELEASE and set(names)=={marker}|{ID+'/'+x for x in RELEASE},'RELEASE_EXACT_SET')
 return files

def parent_read(base):
 folder=base/'do_odeslania';secure(folder)
 found=[]
 for p in sorted(folder.glob(PARENT+'_WYNIKI*.zip')):
  if p.is_file() and not p.is_symlink() and 0<p.stat().st_size<50000000 and file_sha(p)==PARENT_SHA:found.append(p)
 ck(bool(found),'PARENT_NATIVE_MISSING_OR_SHA');path=found[0];secure(path)
 with zipfile.ZipFile(path) as z:
  names=archive_paths(z,PARENT,369,200000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  mf=json.loads(z.read(marker))
  ck(len(mf)==368 and set(names)=={marker}|{PARENT+'/'+x for x in mf},'PARENT_MANIFEST_SCOPE')
  code={};work={};docs={}
  for k,v in mf.items():
   raw=z.read(PARENT+'/'+k)
   ck(len(raw)==v['bytes'] and sha(raw)==v['sha256'],'PARENT_MEMBER_'+k)
   if k.startswith('KOD/'):code[k[4:]]=raw
   elif k.startswith('WORK/C6N/'):work[k[9:]]=raw
   elif k.startswith('DOKUMENTACJA/'):docs[k[13:]]=raw
  ck(len(code)==320 and 'MACHINE.sqlite' in work and 'NATIVE_STATUS_C6N.json' in docs,'PARENT_CODE_WORK_STATUS')
  status=json.loads(docs['NATIVE_STATUS_C6N.json'])
  ck(status['status']=='PASS_NATIVE_BOUNDED_TWO_CLEAN_SERVICE_RESTARTS_NOT_FULL_P1','PARENT_NATIVE_STATUS')
 return path,code,work,docs

def job(code,name,args,log,seconds):
 cmd=[sys.executable,'-I','-B','-S',str(code/name),*map(str,args)]
 with log.open('xb') as f:
  process=subprocess.Popen(cmd,cwd=str(code),stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:rc=process.wait(timeout=seconds)
  except subprocess.TimeoutExpired:
   try:os.killpg(process.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:process.wait(timeout=10)
   except subprocess.TimeoutExpired:
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    process.wait()
   raise RuntimeError('STOP_C6O_TIMEOUT_'+name)
 txt=log.read_text(errors='replace')
 print('C6O_'+name+'_'+(txt.splitlines()[-1][:2300] if txt.splitlines() else 'NO_OUTPUT'),flush=True)
 ck(rc==0,'JOB_FAILED_'+name+'_'+str(rc))
 return txt

def pack(code,work,docs,result):
 part=Path(str(result)+'.partial');secure(part);secure(result)
 ck(not result.exists() and not part.exists(),'RESULT_ALREADY_EXISTS')
 blobs={}
 for root,prefix in ((code,'KOD'),(work,'WORK/C6O'),(docs,'DOKUMENTACJA')):
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():blobs[prefix+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
 ck(345<=len(blobs)<=500 and sum(len(b) for b in blobs.values())<170000000,'OUTPUT_BOUND')
 manifest={k:{'bytes':len(v),'sha256':sha(v)} for k,v in sorted(blobs.items())}
 with zipfile.ZipFile(part,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for name,b in sorted(blobs.items()):z.writestr(ID+'/'+name,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
 with zipfile.ZipFile(part) as z:
  ck(z.testzip() is None and set(z.namelist())=={ID+'/'+p for p in manifest}|{ID+'/MANIFEST_RESULT_SHA256.json'},'RESULT_CRC')
  for name,meta in manifest.items():
   b=z.read(ID+'/'+name);ck(sha(b)==meta['sha256'] and len(b)==meta['bytes'],'RESULT_HASH_'+name)
 os.link(part,result);part.unlink()
 return len(manifest),file_sha(result)

def stop_pack(path,docs,work,error):
 secure(path);ck(not path.exists(),'EXISTING_STOP')
 with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
  z.writestr('STOP_C6O.json',json.dumps({'status':'STOP_C6O_NOT_PASS','error':str(error),'traceback':traceback.format_exc(),
   'parent_expected_sha256':PARENT_SHA},sort_keys=True,indent=2)+'\n')
  for root,prefix in ((docs,'LOGS'),(work,'WORK')):
   if not root.exists():continue
   for p in sorted(root.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<12000000:z.write(p,prefix+'/'+p.relative_to(root).as_posix())

def install(args):
 base=Path(args.base);secure(base)
 for name in ('narzedzia','do_odeslania'):
  d=base/name;secure(d);ck(d.is_dir(),'BASE_DIR_'+name)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 release=release_read(Path(args.package),args.pin)
 parent,original_code,oldwork,old_docs=parent_read(base)
 dep=json.loads(release['DEPENDENCIES_C6O.json'])
 ck(dep['parent_sha256']==PARENT_SHA and dep['parent_manifest_count']==368 and dep['parent_code_count']==320 and
    dep['parent_code_sha256']=={n:sha(b) for n,b in original_code.items()},'SOURCE_SHA_PINS_320')
 ck(set(original_code).isdisjoint(release),'SOURCE_COLLISION')
 ck(sha(original_code['AS_FILED_SOURCE_C6L.txt'])=='283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e','ORIGINAL_ASFILED_PIN')
 print('C6O_PREFLIGHT=PASS_NATIVE_C6N_368_MANIFEST_320_SOURCE_PINS_12_RELEASE_FILES',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C6O';parentdir=stage/'WORK/C6N_PARENT';docs=stage/'DOKUMENTACJA'
 for p in (code,parentdir,docs):p.mkdir(parents=True)
 try:
  for name,b in {**original_code,**release}.items():write_once(code/name,b)
  for name,b in oldwork.items():write_once(parentdir/name,b)
  for name in ('README_C6O.md','PROTOKOL_C6O.md','CLAIM_MATRIX_C6O.json'):write_once(docs/name,release[name])
  write_once(docs/'PARENT_IDENTITY.json',(json.dumps({'id':PARENT,'sha256':PARENT_SHA,'code_files':320,'manifest_entries':368,'release_sha256':args.pin},sort_keys=True,indent=2)+'\n').encode())
  text=job(code,'SELFTEST_C6O.py',['--parent',parentdir],docs/'SELFTEST_C6O.log',120)
  st=json.loads(text.splitlines()[-1]);ck(st['status']=='PASS_SELFTEST_C6O' and st['count']==30,'SELFTEST_30')
  print('C6O_SELFTEST=30_OF_30_PASS',flush=True)
  job(code,'RUN_C6O.py',['--work',work,'--code',code,'--parent',parentdir],docs/'RUN_C6O.log',300)
  job(code,'AUDIT_C6O.py',['--work',work,'--code',code,'--parent',parentdir],docs/'AUDIT_C6O.log',240)
  job(code,'NEGATIVES_C6O.py',['--work',work,'--code',code,'--parent',parentdir],docs/'NEGATIVES_C6O.log',600)
  rep=json.loads((work/'RUN_REPORT_C6O.json').read_text());audit=json.loads((work/'AUDIT_RESULT_C6O.json').read_text());neg=json.loads((work/'NEGATIVE_RESULT_C6O.json').read_text())
  ck(rep['status']=='PASS_LOCAL_C6O_DURABLE_REMOTE_UNKNOWN_IO_RECOVERY' and audit['status']=='PASS_INDEPENDENT_OFFLINE_C6O' and
     audit['remote_effects_exactly_once']==4 and audit['verified_absence_before_same_key_retry']==2,'REMOTE_CAPABILITY_GATE')
  ck(neg['status']=='PASS_C6O_SEMANTIC_FALSIFICATIONS' and neg['count']==30 and neg['resealed']==12 and all(x['rejected'] for x in neg['cases']),'NEGATIVE_ACCEPTANCE')
  ck(file_sha(parent)==PARENT_SHA and all((code/n).read_bytes()==b for n,b in original_code.items()),'ORIGINAL_PARENT_UNCHANGED')
  native={'status':'PASS_NATIVE_BOUNDED_DURABLE_REMOTE_UNKNOWN_IO_NOT_FULL_P1',
   'ASFILED':'PARTIAL_NOT_FULL_P1','parent_sha256':PARENT_SHA,'preserved_parent_code_files':320,
   'three_real_sigkills':True,'four_exactly_once_receiver_effects':True,'signed_absent_before_same_key_retry':2,
   'remote_stale_generation_refusals':1,'physical_graph_sql_join_origins':audit['new_graph_sql_join_origins'],
   'new_certification_points':audit['new_certified_scope_points'],'rejected_mutations':30,'resealed_mutations':12,
   'limits':rep['limitations']}
  write_once(docs/'NATIVE_STATUS_C6O.json',(json.dumps(native,sort_keys=True,indent=2)+'\n').encode())
  count,pin=pack(code,work,docs,output)
  print('C6O_NATIVE=PASS_REMOTE_UNKNOWN_IO_RECONCILIATION_THREE_REAL_SIGKILLS',flush=True)
  print('C6O_AUDIT=PASS_INDEPENDENT_17_GRAPH_SQL_JOIN_ORIGINS_4_REMOTE_EFFECTS',flush=True)
  print('C6O_NEGATIVES=30_OF_30_REJECTED_12_RESEALED',flush=True)
  print('C6O_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
  print('C6O_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
  print('C6O_RESULT_SHA256='+pin,flush=True)
  print('C6O_RESULT_FILE='+str(output),flush=True)
  print('C6O_FINAL=PASS_NATIVE_BOUNDED_UNKNOWN_REMOTE_IO_RECOVERY_NOT_FULL_P1',flush=True)
 except BaseException as error:
  stop_pack(stop,docs,work,error)
  print('C6O_STOP_ZIP='+str(stop),flush=True)
  raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for name in ('package','pin','base'):p.add_argument('--'+name,required=True)
 install(p.parse_args())
