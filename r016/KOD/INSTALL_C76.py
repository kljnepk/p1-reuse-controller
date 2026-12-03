"""Append-only, full-pinned C76 native installation and scientific acceptance."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,traceback,zipfile,signal,platform
from pathlib import Path,PurePosixPath

ID='P1_R070C78_C76_VERIFIED_OUTCOME_R001_20261116'
PARENT='P1_R070C77_C75_FRESH_INPUTS_R001_20261116'
PARENT_PIN='dab8246b900702729b9b0a72a542469ed0a14f42d72d6e36c9eaa0c4b71b3de5'
RELEASE_FILES=set(['AUDIT_C76.py', 'AUDIT_CONTEXT_C76.py', 'AUDIT_LIFECYCLE_C76.py', 'AUDIT_OUTCOMES_C76.py', 'AUDIT_PARENT_LIFECYCLE_C76.py', 'CONTROLLER_C76.py', 'EXPECTED_C75_C76.json', 'INSTALL_C76.py', 'NEGATIVES_C76.py', 'OUTCOMES_C76.py', 'PACKAGE_C76.py', 'README_C76.md', 'REAUDIT_C75_C76.py', 'RUN_C76.py', 'RUN_CONTEXT_C76.py', 'RUN_LIFECYCLE_C76.py', 'RUN_MEASUREMENT_C76.py', 'SELFTEST_C76.py', 'SOURCE_FREEZE_C76.json'])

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
 if not ok:raise RuntimeError('STOP_C76_'+why)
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
  names=validate_zip(z,PARENT,7000,1000000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json';ck(marker in names,'PARENT_MANIFEST_MISSING')
  man=json.loads(z.read(marker));ck(len(man)==4518 and names=={marker}|{PARENT+'/'+n for n in man},'PARENT_SCOPE_4518')
  sources={}
  for n,v in man.items():
   info=z.getinfo(PARENT+'/'+n);data=z.read(info)
   ck(len(data)==v['bytes'] and sha(data)==v['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=data
  ck(len(sources)==553,'PARENT_CODE_553')
  status=json.loads(z.read(PARENT+'/WORK/C75/MEASUREMENT/AUDIT_RESULT_C75.json'))
  ck(status['host']=='Darwin' and status['complete_arms']==60 and status['totals']['C74_P1']['wrong_returned_labels']==2 and status['status']=='INCOMPLETE_OR_WRONG_FINAL_RESULTS_NOT_ACCEPTED','PARENT_NATIVE_REFUSAL')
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
   os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('STOP_C76_'+name+'_TIMEOUT')
 text=log.read_text(errors='replace')
 for line in text.splitlines()[-2:]:print('C76_'+name+'_'+line[:1000],flush=True)
 ck(rc==0,'JOB_'+name+'_EXIT_'+str(rc));return text

sys.path.insert(0,str(Path(__file__).resolve().parent))
from PACKAGE_C76 import pack,stop_pack

def install(args):
 base=Path(args.base);secure(base);ck(base.is_dir(),'BASE_DIR')
 for n in ('narzedzia','do_odeslania'):secure(base/n);ck((base/n).is_dir(),'BASE_SUBDIR_'+n)
 stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP_PELNE.zip')
 for p in (stage,output,stop,Path(str(output)+'.partial')):secure(p);ck(not p.exists(),'DESTINATION_EXISTS_'+p.name)
 parent=base/'do_odeslania'/(PARENT+'_STOP_PELNE.zip');old=source_read(parent);new=release_read(Path(args.package),args.pin)
 freeze=json.loads(new['SOURCE_FREEZE_C76.json'])
 ck(freeze['parent_zip_sha256']==PARENT_PIN and freeze['parent_files_sha256']=={n:sha(b) for n,b in old.items()} and set(old).isdisjoint(new),'PARENT_553_ADD_ONLY')
 print('C76_PREFLIGHT=PASS_NATIVE_C75_4518_MANIFEST_553_SOURCES_REFUSAL_RETAINED',flush=True)
 stage.mkdir();code=stage/'KOD';work=stage/'WORK/C76';docs=stage/'DOKUMENTACJA';code.mkdir();work.mkdir(parents=True);docs.mkdir();saved=stage/'PARENT_REAUDIT';saved.mkdir()
 try:
  for n,b in {**old,**new}.items():write_once(code/n,b)
  for n in ('README_C76.md','SOURCE_FREEZE_C76.json'):write_once(docs/n,new[n])
  with zipfile.ZipFile(parent) as z:
   for n in z.namelist():
    rel=n[len(PARENT+'/'):]
    if rel.startswith('WORK/C75/MEASUREMENT/'):write_once(saved/rel[len('WORK/C75/MEASUREMENT/'):],z.read(n))
  print('C76_EXECUTION_HOST='+platform.system(),flush=True)
  job(code,'REAUDIT_C75_C76.py',['--work',saved,'--code',code,'--output',docs/'PARENT_REAUDIT_C75.json'],docs/'PARENT_REAUDIT.log',900)
  measurement=work/'MEASUREMENT';life=work/'LIFECYCLE';context=work/'CONTEXT'
  job(code,'RUN_C76.py',['--work',measurement,'--code',code],docs/'RUN_MEASUREMENT.log',7200)
  job(code,'AUDIT_C76.py',['--work',measurement,'--code',code],docs/'AUDIT_MEASUREMENT.log',900)
  job(code,'NEGATIVES_C76.py',['--work',measurement,'--code',code],docs/'NEGATIVES.log',900)
  job(code,'RUN_LIFECYCLE_C76.py',['--work',life,'--code',code],docs/'RUN_LIFECYCLE.log',2400)
  job(code,'AUDIT_LIFECYCLE_C76.py',['--work',life,'--code',code],docs/'AUDIT_LIFECYCLE.log',900)
  job(code,'SELFTEST_C76.py',['--work',life],docs/'SELFTEST.log',300)
  job(code,'RUN_CONTEXT_C76.py',['--work',context,'--code',code],docs/'RUN_CONTEXT.log',900)
  job(code,'AUDIT_CONTEXT_C76.py',['--work',context,'--code',code],docs/'AUDIT_CONTEXT.log',600)
  job(code,'AUDIT_C76.py',['--work',measurement,'--code',code,'--verify-summary'],docs/'VERIFY_FINAL.log',900)
  read=lambda p:json.loads(p.read_text())
  result=read(measurement/'AUDIT_RESULT_C76.json');neg=read(measurement/'NEGATIVE_RESULT_C76.json');live=read(life/'AUDIT_RESULT_LIFECYCLE_C76.json');gates=read(life/'SELFTEST_RESULT_C76.json');ctx=read(context/'AUDIT_RESULT_CONTEXT_C76.json')
  ck(result['status']=='PASS_C76_EXPLICIT_VERIFIED_OUTCOMES_HISTORY_RETAINED' and result['complete_arms']==12 and result['same_physical_and_causal_history_pairs']==12 and result['counts']['EFFECT_CONTRADICTED']==14 and not result['original_c75_correctness_gate_passed'] and neg['count']==16 and gates['count']==8 and live['real_sigkills']==22 and ctx['real_sigkills']==4 and ctx['stale_certificates_issued']==0,'OUTCOME_SCOPE_AND_REGRESSION')
  ck(all((code/n).read_bytes()==b for n,b in {**old,**new}.items()) and file_sha(parent)==PARENT_PIN,'ALL_SOURCE_BYTES_UNCHANGED')
  status={'status':'PASS_C76_EXPLICIT_OUTCOMES_HISTORICAL_FAILURES_RETAINED','host':platform.system(),'parent_sha256':PARENT_PIN,'parent_sources_preserved':553,'measurement':result,'semantic_falsifications':16,'runtime_gates':8,'current_sigkills':26,'lifecycle':live,'context':ctx,'limits':result['limits']}
  write_once(docs/'NATIVE_STATUS_C76.json',(json.dumps(status,indent=2,sort_keys=True)+'\n').encode());n,h=pack(code,work,docs,output)
  print('C76_SOURCE=PASS_553_PARENT_FILES_UNCHANGED',flush=True)
  print('C76_MEASUREMENT='+js({'counts':result['counts'],'physical_cost_and_historical_errors':result['physical_cost_and_historical_errors']}),flush=True)
  print('C76_RESULTS=274_WITHOUT_DETECTED_EFFECT_ERROR_14_EXPLICIT_FAILURES',flush=True)
  print('C76_VERIFIED_LABELS=288_OF_288_PHYSICAL_LABELS_NOT_EFFECT_SUCCESS',flush=True)
  print('C76_HISTORY=12_INITIAL_2_LATE_WRONG_EFFECTS_RETAINED_NO_COMPENSATION',flush=True)
  print('C76_TESTS=16_FALSIFICATIONS_8_RUNTIME_GATES_26_REAL_SIGKILLS',flush=True)
  print('C76_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True);print('C76_RESULT_SHA256='+h,flush=True);print('C76_RESULT_FILE='+str(output),flush=True)
  print('C76_FINAL=PASS_EXPLICIT_VERIFIED_RESULTS_HISTORICAL_ERRORS_RETAINED',flush=True)
 except BaseException as e:stop_pack(stop,docs,work,e,code);raise
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('package','pin','base'):p.add_argument('--'+n,required=True)
 install(p.parse_args())
