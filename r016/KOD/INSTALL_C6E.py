"""P1 C6E append-only installer. Preflight checks all parent and release bytes.
Runs fresh local Graph+SQL+Join physical origins; independent audit and real
semantic falsifications; creates a uniquely named result ZIP or STOP ZIP.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6F_C6E_CROSS_DOMAIN_CAUSAL_BIND_R001_20261101'
PARENT='P1_R070C6E_C6D_SHARED_CAUSAL_KERNEL_R001_20261101'
PARENT_PIN='2094f276acb330b3af064dc6d024315817a0553f4d1c35dcd7c844382c1b6b18'
RELEASE_FILES={
 'JOIN_SERVICE_C6E.py','JOINT_C6E.py','RUN_C6E.py','SELFTEST_C6E.py',
 'AUDIT_C6E.py','NEGATIVES_C6E.py','INSTALL_C6E.py','README_C6E.md',
 'PROTOKOL_C6E.md','CLAIM_MATRIX_C6E.json','DEPENDENCIES_C6E.json'}

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(data):return hashlib.sha256(data).hexdigest()
def ck(v,what):
 if not v:raise RuntimeError('STOP_C6E_'+what)

def zipnames(z,root,max_count=600,max_unpacked=10000000):
 ins=z.infolist();names=[v.filename for v in ins]
 ck(len(names)==len(set(names)) and len(names)<max_count,'DUPLICATES')
 ck(sum(v.file_size for v in ins)<max_unpacked,'ZIP_UNPACKED_LIMIT')
 for v in ins:
  p=PurePosixPath(v.filename)
  ck(not v.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root
     and '..' not in p.parts and '\\' not in v.filename
     and stat.S_IFMT(v.external_attr>>16) in (0,stat.S_IFREG),'UNSAFE_MEMBER')
 ck(z.testzip() is None,'ZIP_CRC')
 return names

def parent_sources(path):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<10000000,'PARENT_FILE')
 ck(sha(path.read_bytes())==PARENT_PIN,'PARENT_SHA')
 with zipfile.ZipFile(path) as z:
  names=zipnames(z,PARENT,400,7000000)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(marker in names and len(names)==242,'PARENT_SCOPE')
  mf=json.loads(z.read(marker));ck(type(mf) is dict and len(mf)==241,'PARENT_MANIFEST')
  ck({n[len(PARENT)+1:] for n in names if n!=marker}==set(mf),'PARENT_PATHS')
  sources={}
  for n,metadata in mf.items():
   b=z.read(PARENT+'/'+n)
   ck(type(metadata) is dict and len(b)==metadata['bytes'] and sha(b)==metadata['sha256'],'PARENT_MEMBER_SHA_'+n)
   if n.startswith('KOD/'):sources[n[4:]]=b
  ck(len(sources)==217,'PARENT_SOURCE_COUNT')
  ck(sha(sources['KERNEL_C6D.py'])=='0ac7b010612c1fd4da3e67162db743712d0e94b9c67510193e60439590f37682','ORIGINAL_KERNEL_PIN')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6D.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_DUAL_LIVE_SHARED_KERNEL_NOT_FULL_P1','PARENT_NATIVE_STATUS')
  return sources

def release_sources(path,pin):
 ck(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<1000000,'RELEASE_FILE')
 ck(sha(path.read_bytes())==pin,'RELEASE_SHA')
 with zipfile.ZipFile(path) as z:
  names=zipnames(z,ID,60,2000000)
  marker=ID+'/MANIFEST_SHA256.txt'
  ck(len(names)==len(RELEASE_FILES)+1 and marker in names,'RELEASE_SCOPE')
  ls=z.read(marker).decode('ascii').splitlines();ck(len(ls)==len(RELEASE_FILES),'RELEASE_MANIFEST_COUNT')
  seen=set();contents={}
  for l in ls:
   h,sep,n=l.partition('  ')
   ck(sep=='  ' and len(h)==64 and all(x in '0123456789abcdef' for x in h) and n in RELEASE_FILES and n not in seen,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+n);ck(sha(b)==h,'RELEASE_MEMBER_'+n);seen.add(n);contents[n]=b
  ck(seen==RELEASE_FILES and set(names)=={marker}|{ID+'/'+n for n in RELEASE_FILES},'RELEASE_COVERAGE')
 return contents

def job(name,cmd,logfile):
 p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=1200)
 logfile.write_text(p.stdout)
 print('C6E_'+name+'_EXIT='+str(p.returncode),flush=True)
 for line in p.stdout.splitlines()[-2:]:print('C6E_'+name+'_'+line[:400],flush=True)
 ck(p.returncode==0,'JOB_'+name+'_EXIT_'+str(p.returncode))
 return p.stdout

def pack(code,work,docs,out):
 members={}
 for folder,name in ((code,'KOD'),(work,'WORK/C6E'),(docs,'DOKUMENTACJA')):
  for p in sorted(folder.rglob('*')):
   if not p.is_file() or p.is_symlink():continue
   member=name+'/'+p.relative_to(folder).as_posix();members[member]=p.read_bytes()
 ck(len(members)>230,'RESULT_INCOMPLETE')
 manifest={n:{'bytes':len(b),'sha256':sha(b)} for n,b in sorted(members.items())}
 with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for n,b in sorted(members.items()):z.writestr(ID+'/'+n,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(manifest))
 with zipfile.ZipFile(out) as z:
  ck(z.testzip() is None and len(z.namelist())==len(manifest)+1,'RESULT_CRC')
  ck(all(len(z.read(ID+'/'+n))==m['bytes'] and sha(z.read(ID+'/'+n))==m['sha256'] for n,m in manifest.items()),'RESULT_MANIFEST')
 return len(manifest)

def stopzip(out,err,logs,work=None):
 dest=out/(ID+'_STOP.zip')
 if dest.exists():print('C6E_STOP_EXISTS='+str(dest),flush=True);return
 try:
  with dest.open('xb') as f:
   with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('STOP_REASON.txt',str(err)+'\n'+traceback.format_exc())
    for p in logs:
     if p.is_file() and p.stat().st_size<3000000:z.write(p,'LOGS/'+p.name)
    if work and work.is_dir():
     for n in ('RUN_REPORT_C6E.json','AUDIT_RESULT_C6E.json','NEGATIVE_RESULT_C6E.json','JOINT_REPORT.json','BASELINES_C6E.json'):
      p=work/n
      if p.is_file():z.write(p,'DIAGNOSTIC/'+n)
  print('C6E_STOP_ZIP='+str(dest),flush=True)
 except Exception as ex:print('C6E_STOP_ARCHIVE_ERROR='+repr(ex),flush=True)

def install(args):
 base=Path(args.base);tools=base/'narzedzia';out=base/'do_odeslania';final=tools/ID;result=out/(ID+'_WYNIKI.zip');sfile=out/(ID+'_STOP.zip')
 ck(base.is_dir() and not base.is_symlink() and tools.is_dir() and not tools.is_symlink() and out.is_dir() and not out.is_symlink(),'BASE_DIRS')
 ck(not final.exists() and not result.exists() and not sfile.exists(),'NO_OVERWRITE_EXISTING')
 parent=out/(PARENT+'_WYNIKI.zip')
 # All verification happens before any writes or launching new origin.
 originals=parent_sources(parent);added=release_sources(Path(args.package),args.pin)
 ck(set(originals).isdisjoint(added),'SOURCE_FILENAME_COLLISION')
 print('C6E_INPUTS=PASS_PARENT_241_FILES_217_SOURCE_PINS_RELEASE_11',flush=True)
 logs=[];partialwork=None
 try:
  with tempfile.TemporaryDirectory(dir=str(tools),prefix='.C6E_STAGE_') as td:
   stage=Path(td);code=stage/'KOD';work=stage/'WORK'/'C6E';docs=stage/'DOKUMENTACJA';code.mkdir();work.parent.mkdir();docs.mkdir()
   partialwork=work
   for n,b in originals.items():
    target=code/n;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b)
   for n,b in added.items(): (code/n).write_bytes(b)
   ck(sum(1 for v in code.rglob('*') if v.is_file())==217+len(RELEASE_FILES),'COPIED_SOURCE_COUNT')
   (docs/'PARENT_SHA256.txt').write_text(PARENT_PIN+'\n')
   (docs/'PARENT_SOURCE_PINS.json').write_text(js({n:sha(b) for n,b in sorted(originals.items())})+'\n')
   (docs/'RELEASE_SHA256.txt').write_text(args.pin+'\n')
   for name,script,params in (
    ('SELFTEST','SELFTEST_C6E.py',[]),
    ('RUN','RUN_C6E.py',['--work',str(work),'--code',str(code)]),
    ('AUDIT','AUDIT_C6E.py',['--work',str(work),'--code',str(code)]),
    ('NEGATIVES','NEGATIVES_C6E.py',['--work',str(work),'--code',str(code)])):
    log=docs/(name+'_C6E.log');logs.append(log)
    job(name,[sys.executable,'-I','-B','-S',str(code/script),*params],log)
   selftest=json.loads(logs[0].read_text().splitlines()[-1]);ck(selftest['status']=='PASS_SELFTEST_C6E' and selftest['count']==50,'SELFTEST_FINAL')
   run=json.loads((work/'RUN_REPORT_C6E.json').read_text());aud=json.loads((work/'AUDIT_RESULT_C6E.json').read_text());neg=json.loads((work/'NEGATIVE_RESULT_C6E.json').read_text());bench=json.loads((work/'BASELINES_C6E.json').read_text())
   ck(run['status']=='PASS_LOCAL_C6E_CROSS_DOMAIN_CAUSAL_BOUNDED' and run['effects']==6,'RUN_FINAL')
   ck(aud['status']=='PASS_INDEPENDENT_OFFLINE_C6E' and aud['composite_certified_effects']==2 and aud['physical_origins']=={'GRAPH':19,'SQL':18,'JOIN':5},'AUDIT_FINAL')
   ck(neg['status']=='PASS_C6E_SEMANTIC_FALSIFICATIONS' and neg['count']==26 and neg['rehash_count']==8 and all(x['rejected'] for x in neg['cases']),'NEGATIVE_FINAL')
   ck(bench['result']=={'points':64,'domain_only_wrong':32,'informed_rule_wrong':0,'repaired_joint_h_wrong':0},'BENCH_FINAL')
   native={'status':'PASS_NATIVE_BOUNDED_CROSS_DOMAIN_CAUSAL_NOT_FULL_P1',
    'parent_sha256':PARENT_PIN,'parent_manifest_count':241,'original_code_files':217,
    'kernel_sha256':sha((code/'KERNEL_C6D.py').read_bytes()),'composite_code_sha256':sha((code/'JOINT_C6E.py').read_bytes()),
    'physical_origins':aud['physical_origins'],'joint_durable_effects':2,'all_effects':6,
    'semantic_negative_rejections':26,'rehashed_negative_cases':8,
    'baseline_local_finite':bench['result'],
    'limits':['TRUSTED_LOCAL_GRAPH_SQL_JOIN_SOURCES','BOUND_DOMAIN_H_AND_KNOWN_CERTIFIER_CONTRACT',
    'NO_REMOTE_ATTESTATION','NO_CROSS_HOST_ATOMIC_BUSINESS_EXECUTION',
    'NO_EXCLUSIVE_CAPABILITY_OR_SOTA_SUPERIORITY','NOT_FULL_P1']}
   (docs/'NATIVE_STATUS_C6E.json').write_text(js(native)+'\n')
   internal=stage/'_RESULT_INTERNAL.zip';n=pack(code,work,docs,internal)
   ck(not final.exists() and not result.exists(),'PRE_COMMIT_NO_OVERWRITE')
   os.rename(stage,final)
   try:os.link(final/'_RESULT_INTERNAL.zip',result)
   except BaseException:
    if result.exists():result.unlink()
    raise
   print('C6E_NATIVE=PASS_REAL_GRAPH_SQL_JOIN_CAUSAL_REPAIR',flush=True)
   print('C6E_AUDIT=PASS_19_GRAPH_18_SQL_5_JOIN_PHYSICAL',flush=True)
   print('C6E_NEGATIVES=26_OF_26_REJECTED_8_RESEALED',flush=True)
   print('C6E_BASELINES=64_POINTS_NAIVE_32_ERRORS_INFORMED_0_P1_0',flush=True)
   print('C6E_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
   print('C6E_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
   print('C6E_RESULT_FILE='+str(result),flush=True)
   print('C6E_FINAL=PASS_NATIVE_BOUNDED_CROSS_DOMAIN_CAUSAL_NOT_FULL_P1',flush=True)
 except BaseException as ex:
  stopzip(out,ex,logs,partialwork);raise

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 install(p.parse_args())
