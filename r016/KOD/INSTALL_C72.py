"""Append-only, full-pinned C72 native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C74_C72_FROZEN_COST_R001_20261115'
PARENT='P1_R070C73_C71_CONTINUOUS_SCHEMA_R001_20261115'
PARENT_PIN='c9ad17c273c866526bf68f773346a91dc0ac3f0202a40f1443f30d942e7cd5de'
RELEASE_FILES=set(['AUDIT_C72.py', 'BASELINE_C72.py', 'CHALLENGE_C72.json', 'DEPENDENCIES_C72.json', 'ENGINE_FREEZE_C72.json', 'GENERATE_C72.py', 'INSTALL_C72.py', 'NEGATIVES_C72.py', 'README_C72.md', 'REPORT_C72.py', 'RUN_C72.py'])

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
 if not ok:raise RuntimeError('STOP_C72_'+why)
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
  names=validate_zip(z,PARENT,1600,250000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==1308 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_1308')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==495,'PARENT_CODE_495')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C71.json'))
  ck(status['status']=='PASS_EXECUTED_C71_CONTINUOUS_SCHEMA_WITH_C70_REGRESSION','PARENT_NATIVE_STATUS')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C72_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C72_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

def pack(code,work,docs,output):
 files={}
 for d,root in [('KOD',code),('WORK/C72',work),('DOKUMENTACJA',docs)]:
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
   z.writestr('STOP_C72.json',js({'status':'STOP_C72_NOT_PASS','reason':str(e),'traceback':traceback.format_exc()})+'\n')
   for p in sorted(docs.glob('*.log')):
    if p.is_file():z.write(p,'LOGS/'+p.name)
   for p in sorted(work.rglob('*')):
    if p.is_file() and not p.is_symlink() and p.stat().st_size<50000000:z.write(p,'WORK/'+p.relative_to(work).as_posix())
  print('C72_STOP_ZIP='+str(stop),flush=True)
 except Exception as failure:print('C72_STOP_ZIP_COULD_NOT_CREATE='+str(failure),flush=True)

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for n in ('narzedzia','do_odeslania'):secure(base/n);ck((base/n).is_dir(),'BASE_SUBDIR_'+n)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip');old=source_read(parent);new=release_read(Path(args.package),args.pin);dep=json.loads(new['DEPENDENCIES_C72.json'])
 ck(dep['parent_sha256']==PARENT_PIN and dep['parent_code_sha256']=={n:sha(b) for n,b in old.items()} and set(old).isdisjoint(new),'PARENT_495_ADD_ONLY')
 print('C72_PREFLIGHT=PASS_NATIVE_C71_1308_MANIFEST_495_SOURCES_UNCHANGED',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C72';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir();saved=stage/'PARENT_REAUDIT';saved.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for n in ('README_C72.md','DEPENDENCIES_C72.json','ENGINE_FREEZE_C72.json'):write_once(docs/n,new[n])
  with zipfile.ZipFile(parent) as z:
   for n in z.namelist():
    rel=n[len(PARENT+'/'):]
    if rel.startswith('WORK/C71/'):write_once(saved/rel[len('WORK/C71/'):],z.read(n))
  print('C72_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'AUDIT_C6Z.py',['--work',saved/'REFERENCE_PROFILE','--code',code],docs/'PARENT_REFERENCE_REAUDIT.log',600)
  job(code,'AUDIT_SCHEMA_C70.py',['--work',saved/'SCHEMA_PARENT','--code',code],docs/'PARENT_SCHEMA_REAUDIT.log',600)
  job(code,'AUDIT_C71.py',['--work',saved/'LIFECYCLE','--code',code],docs/'PARENT_LIFECYCLE_REAUDIT.log',600)
  measurement=work/'MEASUREMENT'
  job(code,'RUN_C72.py',['--work',measurement,'--code',code,'--challenge',code/'CHALLENGE_C72.json'],docs/'RUN_MEASUREMENT.log',3000)
  job(code,'AUDIT_C72.py',['--work',measurement,'--code',code],docs/'AUDIT_MEASUREMENT.log',300)
  job(code,'NEGATIVES_C72.py',['--work',measurement,'--code',code],docs/'NEGATIVES_MEASUREMENT.log',600)
  job(code,'AUDIT_C72.py',['--work',measurement,'--code',code,'--verify-summary'],docs/'VERIFY_SUMMARY.log',300)
  job(code,'REPORT_C72.py',['--work',measurement],docs/'REPORT.log',60)
  result=json.loads((measurement/'AUDIT_RESULT_C72.json').read_text());neg=json.loads((measurement/'NEGATIVE_RESULT_C72.json').read_text())
  ck(result['arms']==16 and result['worlds']==4 and neg['count']==26,'MEASUREMENT_SCOPE')
  ck(all((code/n).read_bytes()==b for n,b in {**old,**new}.items()) and file_sha(parent)==PARENT_PIN,'ALL_SOURCE_BYTES_UNCHANGED')
  status={'status':'PASS_EXECUTED_C72_FROZEN_COST_MEASUREMENT','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':495,'new_engine_changes':0,'new_fault_injection_sigkills':0,'measurement':result,'measurement_falsifications':neg['count'],'cost_advantage_claim':False,'limits':result['limits']}
  write_once(docs/'NATIVE_STATUS_C72.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode());n,h=pack(code,work,docs,output)
  print('C72_SOURCE=PASS_495_PARENT_FILES_UNCHANGED',flush=True)
  print('C72_PARENT=PASS_NATIVE_C71_REAUDITED_NOT_NEW_FAULT_INJECTION',flush=True)
  print('C72_MEASUREMENT='+js(result['totals']),flush=True)
  print('C72_NEGATIVES=26_OF_26_MEASUREMENT_FALSIFICATIONS_REJECTED',flush=True)
  print('C72_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True);print('C72_RESULT_SHA256='+h,flush=True);print('C72_RESULT_FILE='+str(output),flush=True)
  print('C72_FINAL=PASS_FROZEN_MEASUREMENT_COST_ADVANTAGE_NOT_ESTABLISHED',flush=True)
 except BaseException as e:stop_pack(stop,docs,work,e);raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
