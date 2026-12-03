"""C6N append-only native installer; verifies original C6M native result before writes.
All origin source modules are byte-for-byte preserved; never mutates prior projects.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6P_C6N_SERVICE_EPOCH_REVALIDATION_R001_20261109'
PARENT='P1_R070C6O_C6M_DURABLE_LANGUAGE_RECOVERY_R001_20261107'
PARENT_PIN='03185e048f190e6d05927648c8ad905458145bd12693d843d99303c3df4fc658'
RELEASE={'RESTART_C6N.py','AUDIT_C6N.py','NEGATIVES_C6N.py','SELFTEST_C6N.py',
         'INSTALL_C6N.py','DEPENDENCIES_C6N.json','README_C6N.md','PROTOKOL_C6N.md','MAPA_C6N.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def ck(v,why):
 if not v:raise RuntimeError('STOP_C6N_'+why)
def secure(p):
 p=Path(p)
 ck(not any(q.is_symlink() for q in (p,*p.parents)),'SYMLINK_PATH_'+p.name)
def file_sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def archive_paths(z,root,expected,max_size):
 info=z.infolist();names=[a.filename for a in info]
 ck(len(names)==expected and len(names)==len(set(names)) and sum(x.file_size for x in info)<max_size,'ZIP_MEMBER_SCOPE_'+root)
 for item in info:
  p=PurePosixPath(item.filename)
  ck(not item.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root
     and '..' not in p.parts and '\\' not in item.filename
     and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG),'UNSAFE_ZIP_MEMBER')
 ck(z.testzip() is None,'ZIP_CRC_'+root)
 return names

def parent_read(base):
 directory=base/'do_odeslania';secure(directory)
 options=[]
 for p in sorted(directory.glob(PARENT+'_WYNIKI*.zip')):
  if p.is_file() and not p.is_symlink() and 0<p.stat().st_size<30000000 and file_sha(p)==PARENT_PIN:options.append(p)
 ck(options,'NATIVE_PARENT_MISSING_OR_SHA')
 path=options[0];secure(path)
 with zipfile.ZipFile(path) as z:
  names=archive_paths(z,PARENT,372,180000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(marker in names,'PARENT_MANIFEST_MISSING')
  manifest=json.loads(z.read(marker));ck(len(manifest)==371 and set(names)=={marker}|{PARENT+'/'+n for n in manifest},'PARENT_MANIFEST')
  code={};work={};docs={}
  for n,meta in manifest.items():
   b=z.read(PARENT+'/'+n)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):code[n[4:]]=b
   elif n.startswith('WORK/C6M/'):work[n[9:]]=b
   elif n.startswith('DOKUMENTACJA/'):docs[n[13:]]=b
  ck(len(code)==311 and 'MACHINE.sqlite' in work and 'NATIVE_STATUS_C6M.json' in docs,'PARENT_CODE_WORK_AND_STATUS')
  native=json.loads(docs['NATIVE_STATUS_C6M.json'])
  ck(native['status']=='PASS_NATIVE_BOUNDED_DURABLE_LANGUAGE_RECOVERY_NOT_FULL_P1','PARENT_NATIVE_STATUS')
 return path,code,work,docs

def release_read(p,pin):
 p=Path(p);secure(p)
 ck(p.is_file() and 0<p.stat().st_size<2000000 and file_sha(p)==pin,'RELEASE_SHA')
 with zipfile.ZipFile(p) as z:
  names=archive_paths(z,ID,len(RELEASE)+1,2500000)
  marker=ID+'/MANIFEST_SHA256.txt';ck(marker in names,'RELEASE_MANIFEST')
  lines=z.read(marker).decode('ascii').splitlines();ck(len(lines)==len(RELEASE),'RELEASE_COUNT')
  out={}
  for line in lines:
   h,sep,n=line.partition('  ')
   ck(sep=='  ' and re.fullmatch('[0-9a-f]{64}',h) and n in RELEASE and n not in out,'RELEASE_LINE')
   b=z.read(ID+'/'+n);ck(sha(b)==h,'RELEASE_MEMBER_SHA');out[n]=b
  ck(set(out)==RELEASE and set(names)=={marker}|{ID+'/'+n for n in RELEASE},'RELEASE_EXACT_SCOPE')
 return out

def job(code,script,args,log,timeout):
 cmd=[sys.executable,'-I','-B','-S',str(code/script),*map(str,args)]
 with log.open('xb') as f:
  p=subprocess.Popen(cmd,cwd=str(code),stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  try:rc=p.wait(timeout=timeout)
  except subprocess.TimeoutExpired:
   try:os.killpg(p.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:p.wait(timeout=6)
   except subprocess.TimeoutExpired:
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    p.wait()
   raise RuntimeError('STOP_C6N_TIMEOUT_'+script)
 txt=log.read_text(errors='replace')
 print('C6N_'+script+'_'+(txt.splitlines()[-1][:1800] if txt.splitlines() else 'NO_OUTPUT'),flush=True)
 ck(rc==0,'JOB_FAILED_'+script+'_'+str(rc));return txt

def write_new(p,b):
 p=Path(p);secure(p);ck(not p.exists(),'OVERWRITE_DENIED_'+p.name);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())

def pack(code,work,docs,target):
 part=target.with_name(target.name+'.partial');secure(part);secure(target);ck(not target.exists() and not part.exists(),'RESULT_EXISTS')
 blobs={}
 for root,prefix in ((code,'KOD'),(work,'WORK/C6N'),(docs,'DOKUMENTACJA')):
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():blobs[prefix+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
 ck(len(blobs)>=360 and sum(len(b) for b in blobs.values())<155000000,'OUTPUT_SCOPE')
 manifest={n:{'bytes':len(b),'sha256':sha(b)} for n,b in sorted(blobs.items())}
 with zipfile.ZipFile(part,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b in sorted(blobs.items()):z.writestr(ID+'/'+n,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,indent=2)+'\n')
 with zipfile.ZipFile(part) as z:
  ck(z.testzip() is None and set(z.namelist())=={ID+'/'+n for n in manifest}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC_MANIFEST')
  for n,v in manifest.items():
   b=z.read(ID+'/'+n);ck(sha(b)==v['sha256'] and len(b)==v['bytes'],'OUTPUT_MEMBER_SHA')
 os.link(part,target);part.unlink();return len(manifest),file_sha(target)

def stop_zip(path,docs,work,exc):
 secure(path);ck(not path.exists(),'STOP_ALREADY_EXISTS')
 with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
  z.writestr('STOP_C6N.json',json.dumps({'status':'STOP_NOT_PASS','reason':str(exc),'parent_sha256':PARENT_PIN,'traceback':traceback.format_exc()},indent=2))
  for root,prefix in ((docs,'LOGS'),(work,'WORK')):
   if not root.exists():continue
   for file in root.rglob('*'):
    if file.is_file() and not file.is_symlink() and file.stat().st_size<=10000000:z.write(file,prefix+'/'+file.relative_to(root).as_posix())

def install(a):
 base=Path(a.base);secure(base)
 for n in ('narzedzia','do_odeslania'):
  d=base/n;secure(d);ck(d.is_dir(),'BASE_DIRECTORY_'+n)
 root=base/'narzedzia'/ID;result=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (root,result,stop,Path(str(result)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 release=release_read(a.package,a.pin)
 parent,sources,oldwork,docs=parent_read(base)
 dep=json.loads(release['DEPENDENCIES_C6N.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_manifest_files']==371 and dep['parent_code_files']==311,'DEPENDENCY_PARENT_PIN')
 ck(set(dep['source_pins'])==set(sources) and all(sha(b)==dep['source_pins'][n] for n,b in sources.items()),'SOURCES_311_PINNED')
 ck(set(sources).isdisjoint(release),'NEW_SOURCE_COLLISION')
 ck(sha(sources['AS_FILED_SOURCE_C6L.txt'])=='283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e','ASFILED_PIN')
 print('C6N_PREFLIGHT=PASS_NATIVE_C6M_371_MANIFEST_311_SOURCES_9_RELEASE_FILES',flush=True)
 root.mkdir();code=root/'KOD';parentdir=root/'WORK'/'C6M_PARENT';work=root/'WORK'/'C6N';doc=root/'DOKUMENTACJA'
 code.mkdir();parentdir.mkdir(parents=True);doc.mkdir()
 try:
  for n,b in {**sources,**release}.items():write_new(code/n,b)
  for n,b in oldwork.items():write_new(parentdir/n,b)
  for n in ('README_C6N.md','PROTOKOL_C6N.md','MAPA_C6N.json'):write_new(doc/n,release[n])
  write_new(doc/'PARENT_IDENTITY.json',(json.dumps({'name':PARENT,'sha256':PARENT_PIN,'source_count':311,'manifest_count':371,'release_sha256':a.pin},indent=2)+'\n').encode())
  text=job(code,'SELFTEST_C6N.py',['--parent',parentdir],doc/'SELFTEST_C6N.log',90)
  st=json.loads(text.strip().splitlines()[-1]);ck(st['status']=='PASS_SELFTEST_C6N' and st['count']==21,'SELFTEST_GATE')
  job(code,'RESTART_C6N.py',['--work',work,'--code',code,'--parent',parentdir],doc/'RUN_C6N.log',180)
  job(code,'AUDIT_C6N.py',['--work',work,'--code',code,'--parent',parentdir],doc/'AUDIT_C6N.log',120)
  job(code,'NEGATIVES_C6N.py',['--work',work,'--code',code,'--parent',parentdir],doc/'NEGATIVES_C6N.log',180)
  run=json.loads((work/'RUN_REPORT_C6N.json').read_text());audit=json.loads((work/'AUDIT_RESULT_C6N.json').read_text());neg=json.loads((work/'NEGATIVE_RESULT_C6N.json').read_text())
  ck(run['status']=='PASS_LOCAL_C6N_TWO_PHYSICAL_SERVICE_RESTARTS_AND_REQUALIFICATION' and audit['status']=='PASS_INDEPENDENT_OFFLINE_C6N','RUN_AUDIT_GATE')
  ck(run['new_certified_effects']==8 and audit['new_certified_durable_effects']==8 and audit['fresh_session_epochs']==6 and audit['paid_only_join_fallbacks']==2,'CAPABILITY_GATE')
  ck(neg['status']=='PASS_C6N_SEMANTIC_MUTATIONS' and neg['count']==20 and neg['resealed']==4,'NEGATIVES_GATE')
  ck(file_sha(parent)==PARENT_PIN and all((code/n).read_bytes()==b for n,b in sources.items()),'PARENT_UNCHANGED')
  native={'status':'PASS_NATIVE_BOUNDED_TWO_CLEAN_SERVICE_RESTARTS_NOT_FULL_P1',
   'ASFILED':'PARTIAL_NOT_FULL_P1','parent_sha256':PARENT_PIN,'source_pins':311,'new_physical_origins':audit['new_physical_paid_recomputed'],
   'fresh_service_epochs':6,'new_durable_effects':8,'join_paid_only':2,'mutations':20,'limits':run['limits']}
  write_new(doc/'NATIVE_STATUS_C6N.json',(json.dumps(native,indent=2,sort_keys=True)+'\n').encode())
  count,digest=pack(code,work,doc,result)
  print('C6N_NATIVE=PASS_TWO_FRESH_GRAPH_SQL_JOIN_RESTARTS_AND_REVALIDATION',flush=True)
  print('C6N_AUDIT=PASS_INDEPENDENT_26_NEW_PHYSICAL_ORIGINS',flush=True)
  print('C6N_NEGATIVES=20_OF_20_REJECTED_4_RESEALED',flush=True)
  print('C6N_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
  print('C6N_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
  print('C6N_RESULT_SHA256='+digest,flush=True)
  print('C6N_RESULT_FILE='+str(result),flush=True)
  print('C6N_FINAL=PASS_NATIVE_BOUNDED_CLEAN_SERVICE_RESTARTS_NOT_FULL_P1',flush=True)
 except BaseException as e:
  try:stop_zip(stop,doc,work,e);print('C6N_STOP_ZIP='+str(stop),flush=True)
  except BaseException as z:print('C6N_STOP_ZIP_FAILED='+str(z),flush=True)
  raise
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 install(p.parse_args())
