"""Pinned, append-only C6M installer. Standard library, Python 3.10+.
Read-only parent/archive preflight first; all new code, work and logs use a
new edition folder. No older ZIP/source/OPT/heldout is changed or executed.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,signal,stat,subprocess,sys,traceback,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6O_C6M_DURABLE_LANGUAGE_RECOVERY_R001_20261107'
PARENT='P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107'
PARENT_SHA='c198f3e351e517dc1bcaae52e8491d2eb0c42d9a1ab6c5cec9dfc9f991635fcd'
FILES={'CONTROLLER_C6M.py','RUNTIME_C6M.py','RUN_C6M.py','AUDIT_C6M.py','NEGATIVES_C6M.py',
 'SELFTEST_C6M.py','INSTALL_C6M.py','README_C6M.md','PROTOKOL_C6M.md',
 'MAPA_AS_FILED_C6M.json','DEPENDENCIES_C6M.json','JOIN_SERVICE_C6M.py','LANGUAGE_C6M.py'}
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
 h=hashlib.sha256()
 with Path(p).open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(cond,why):
 if not cond:raise RuntimeError('STOP_C6M_'+why)
def secure(p):
 p=Path(p);ck(not any(x.is_symlink() for x in (p,*p.parents)),'SYMLINK_'+p.name)
def write_new(p,data):
 p=Path(p);secure(p);ck(not p.exists(),'WOULD_OVERWRITE_'+p.name);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def archive_paths(z,root,count,max_bytes):
 inf=z.infolist();ns=[i.filename for i in inf]
 ck(len(ns)==count and len(set(ns))==count and sum(i.file_size for i in inf)<max_bytes,'ZIP_SCOPE_'+root)
 for i in inf:
  p=PurePosixPath(i.filename)
  ck(not i.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root and '..' not in p.parts and '\\' not in i.filename and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'UNSAFE_ZIP_ENTRY')
 ck(z.testzip() is None,'ZIP_CRC');return ns

def release_read(p,pin):
 p=Path(p);secure(p);ck(p.is_file() and 0<p.stat().st_size<2000000 and file_sha(p)==pin,'RELEASE_PIN')
 with zipfile.ZipFile(p) as z:
  ns=archive_paths(z,ID,len(FILES)+1,4000000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(marker in ns,'RELEASE_MANIFEST');rows=z.read(marker).decode('ascii').splitlines();ck(len(rows)==len(FILES),'RELEASE_MANIFEST_COUNT')
  out={}
  for line in rows:
   h,sep,n=line.partition('  ');ck(sep=='  ' and re.fullmatch('[0-9a-f]{64}',h) and n in FILES and n not in out,'RELEASE_MANIFEST_LINE')
   b=z.read(ID+'/'+n);ck(sha(b)==h,'RELEASE_MEMBER_SHA');out[n]=b
  ck(set(out)==FILES and set(ns)=={marker}|{ID+'/'+n for n in FILES},'RELEASE_SCOPE');return out

def parent_read(base):
 d=base/'do_odeslania';paths=[]
 for p in sorted(d.glob(PARENT+'_WYNIKI*.zip')):
  if p.is_file() and not p.is_symlink() and 0<p.stat().st_size<30000000 and file_sha(p)==PARENT_SHA:paths.append(p)
 ck(paths,'PARENT_MISSING_OR_SHA');p=paths[0];secure(p)
 with zipfile.ZipFile(p) as z:
  ns=archive_paths(z,PARENT,347,150000000);marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in ns,'PARENT_MANIFEST')
  mf=json.loads(z.read(marker));ck(len(mf)==346 and set(ns)=={marker}|{PARENT+'/'+n for n in mf},'PARENT_MANIFEST_SCOPE')
  sources={}
  for n,m in mf.items():
   b=z.read(PARENT+'/'+n);ck(len(b)==m['bytes'] and sha(b)==m['sha256'],'PARENT_FILE_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=b
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6L.json'))
  ck(len(sources)==298 and status['status']=='PASS_NATIVE_BOUNDED_PERSISTENT_CAUSAL_CONTROLLER_NOT_FULL_P1','PARENT_NATIVE_STATUS')
 return p,sources,status

def run_job(name,code,args,log,timeout):
 cmd=[sys.executable,'-I','-B','-S',str(code/name),*map(str,args)]
 with log.open('xb') as stream:
  proc=subprocess.Popen(cmd,cwd=str(code),stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
  try:rc=proc.wait(timeout=timeout)
  except subprocess.TimeoutExpired:
   try:os.killpg(proc.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:proc.wait(timeout=15)
   except subprocess.TimeoutExpired:
    try:os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    proc.wait()
   raise RuntimeError('STOP_C6M_TIMEOUT_'+name)
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C6M_'+line[:2400],flush=True)
 if rc:
  try:os.killpg(proc.pid,signal.SIGTERM)
  except ProcessLookupError:pass
 ck(rc==0,'JOB_FAILED_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,path):
 secure(path);part=path.with_name(path.name+'.partial');ck(not path.exists() and not part.exists(),'OUTPUT_ALREADY_EXISTS')
 data={}
 for root,pre in ((code,'KOD'),(work,'WORK/C6M'),(docs,'DOKUMENTACJA')):
  for p in sorted(root.rglob('*')):
   ck(not p.is_symlink(),'OUTPUT_SYMLINK')
   if p.is_file():data[pre+'/'+p.relative_to(root).as_posix()]=p.read_bytes()
 ck(350<=len(data)<=480 and sum(len(b) for b in data.values())<150000000,'OUTPUT_BOUNDS')
 mf={n:{'bytes':len(b),'sha256':sha(b)} for n,b in sorted(data.items())}
 with zipfile.ZipFile(part,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b in sorted(data.items()):z.writestr(ID+'/'+n,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(mf,sort_keys=True,indent=2)+'\n')
 with zipfile.ZipFile(part) as z:
  ck(z.testzip() is None and set(z.namelist())=={ID+'/'+n for n in data}|{ID+'/MANIFEST_RESULT_SHA256.json'},'OUTPUT_CRC_SCOPE')
  for n,m in mf.items():
   b=z.read(ID+'/'+n);ck(len(b)==m['bytes'] and sha(b)==m['sha256'],'OUTPUT_MEMBER_SHA')
 os.link(part,path);part.unlink();return len(mf),file_sha(path)

def stop_pack(stop,docs,work,err):
 secure(stop);ck(not stop.exists(),'STOP_ARCHIVE_EXISTS')
 with zipfile.ZipFile(stop,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  z.writestr('STOP_C6M.json',json.dumps({'status':'STOP_NOT_ACCEPTED','error':str(err),'parent_sha256':PARENT_SHA,'stage_dir':str(work.parent),'traceback':traceback.format_exc()},indent=2)+'\n')
  for root,pre in ((docs,'LOGS'),(work,'WORK')):
   if not root.exists():continue
   for p in sorted(root.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<30000000:z.write(p,pre+'/'+p.relative_to(root).as_posix())

def install(args):
 base=Path(args.base);secure(base)
 for n in ('narzedzia','do_odeslania'):
  d=base/n;secure(d);ck(d.is_dir(),'BASE_DIRECTORY_'+n)
 root=base/'narzedzia'/ID;result=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (root,result,stop,Path(str(result)+'.partial')):secure(p);ck(not p.exists(),'ALREADY_EXISTS_NO_OVERWRITE_'+p.name)
 released=release_read(Path(args.package),args.pin)
 parent,sources,pstatus=parent_read(base)
 dep=json.loads(released['DEPENDENCIES_C6M.json'])
 ck(dep['parent_sha256']==PARENT_SHA and dep['parent_code_files']==298 and dep['parent_manifest_count']==346 and set(dep['source_pins'])==set(sources) and all(sha(b)==dep['source_pins'][n] for n,b in sources.items()),'SOURCE_PINS_EXACT')
 ck(set(sources).isdisjoint(released),'NEW_SOURCE_COLLISION')
 ck(sha(sources['AS_FILED_SOURCE_C6L.txt'])=='283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e','ASFILED_SOURCE_PIN')
 print('C6M_PREFLIGHT=PASS_NATIVE_C6L_346_MANIFEST_298_ORIGINAL_CODE_13_NEW_FILES',flush=True)
 root.mkdir();code=root/'KOD';work=root/'WORK'/'C6M';docs=root/'DOKUMENTACJA';code.mkdir();work.parent.mkdir();docs.mkdir()
 try:
  for n,b in {**sources,**released}.items():write_new(code/n,b)
  for n in ('README_C6M.md','PROTOKOL_C6M.md','MAPA_AS_FILED_C6M.json'):write_new(docs/n,released[n])
  write_new(docs/'PARENT_IDENTITY.json',(js({'id':PARENT,'sha256':PARENT_SHA,'manifest':346,'original_source_files':298,'release_sha256':args.pin})+'\n').encode())
  write_new(docs/'PARENT_NATIVE_STATUS_C6L.json',(js(pstatus)+'\n').encode())
  own=run_job('SELFTEST_C6M.py',code,[],docs/'SELFTEST_C6M.log',90)
  own_result=json.loads(own.splitlines()[-1]);ck(own_result['status']=='PASS_SELFTEST_C6M' and own_result['count']==44,'SELFTEST_ACCEPTANCE')
  print('C6M_SELFTEST=44_OF_44_PASS',flush=True)
  run_job('RUN_C6M.py',code,['--work',work,'--code',code],docs/'RUN_C6M.log',720)
  run_job('AUDIT_C6M.py',code,['--work',work,'--code',code,'--parent',parent],docs/'AUDIT_C6M.log',180)
  run_job('NEGATIVES_C6M.py',code,['--work',work,'--code',code,'--parent',parent],docs/'NEGATIVES_C6M.log',420)
  run=json.loads((work/'RUN_REPORT_C6M.json').read_text());aud=json.loads((work/'AUDIT_RESULT_C6M.json').read_text());neg=json.loads((work/'NEGATIVE_RESULT_C6M.json').read_text())
  ck(run['status']=='PASS_LOCAL_C6M_DURABLE_LANGUAGE_REGENERATION_AND_LIVE_EXHAUSTION' and aud['status']=='PASS_INDEPENDENT_OFFLINE_C6M','FINAL_STATUS')
  ck(aud['repair_states']==['DONE','DONE','DONE','OFF_FINAL'] and aud['subset_trials']==[15,1,3,7] and aud['real_sigkills']==[-9,-9,-9,-9],'FINAL_CAUSAL_CYCLES')
  ck(aud['legacy_h_empty_verified'] and aud['unrepresentable_h_empty_verified'] and aud['new_ychild_effects_after_extension']==2 and aud['continued_paid_fallbacks_after_empty']==2,'FINAL_LANGUAGE_CAPABILITY')
  ck(aud['physical_origins']=={'GRAPH':76,'SQL':81,'JOIN':73},'FINAL_PHYSICAL_COUNTS')
  ck(aud['total_remote_effects']==7 and aud['paid_postmatches']==6 and aud['post_ack_mismatches_repaired']==1,'FINAL_DELIVERY_AND_POST_REPAIR')
  ck(neg['status']=='PASS_C6M_SEMANTIC_FALSIFICATIONS' and neg['count']==40 and neg['resealed']==9 and all(x['rejected'] for x in neg['cases']),'NEGATIVES_ACCEPTANCE')
  ck(file_sha(parent)==PARENT_SHA and all((code/n).read_bytes()==b for n,b in sources.items()),'PARENT_SOURCES_PRESERVED')
  native={'status':'PASS_NATIVE_BOUNDED_DURABLE_LANGUAGE_RECOVERY_NOT_FULL_P1',
   'ASFILED':'PARTIAL_NOT_FULL_P1','parent_sha256':PARENT_SHA,'release_sha256':args.pin,
   'physical_origins':aud['physical_origins'],'diagnosis_cycles':4,'repaired_cycles':3,
   'correct_empty_h_termination':1,'subset_trials':aud['subset_trials'],
   'real_sigkills':aud['real_sigkills'],'remote_effects':7,'recovered_language_ychild_effects':2,
   'post_ack_mismatches_repaired':1,'continued_fallbacks':2,'negative_count':40,
   'original_sources_preserved':298,'limits':run['limits']}
  write_new(docs/'NATIVE_STATUS_C6M.json',(json.dumps(native,sort_keys=True,indent=2)+'\n').encode())
  count,pin=pack(code,work,docs,result)
  print('C6M_NATIVE=PASS_DURABLE_LANGUAGE_RECOVERY_LATE_POST_REPAIR_AND_EMPTY_H_OFF',flush=True)
  print('C6M_AUDIT=PASS_INDEPENDENT_76_GRAPH_81_SQL_73_JOIN',flush=True)
  print('C6M_NEGATIVES=40_OF_40_REJECTED_9_RESEALED',flush=True)
  print('C6M_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
  print('C6M_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
  print('C6M_RESULT_SHA256='+pin,flush=True)
  print('C6M_RESULT_FILE='+str(result),flush=True)
  print('C6M_FINAL=PASS_NATIVE_BOUNDED_DURABLE_LANGUAGE_RECOVERY_NOT_FULL_P1',flush=True)
 except BaseException as ex:
  try:
   stop_pack(stop,docs,work,ex);print('C6M_STOP_ZIP='+str(stop),flush=True)
  except BaseException as secondary:print('C6M_STOP_ZIP_UNAVAILABLE='+str(secondary),flush=True)
  raise
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 install(p.parse_args())
