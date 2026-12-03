"""P1 C6D append-only native installer. Verify parents and release before file writes.
Runs two FRESH physical origins, independent audit and mutations. No historical rerun.
"""
from __future__ import annotations
import argparse,hashlib,json,os,shutil,stat,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path,PurePosixPath

ID='P1_R070C6E_C6D_SHARED_CAUSAL_KERNEL_R001_20261101'
PARENT='P1_R070C6D_C6C_SQL_WORKFLOW_TRANSFER_R001_20261031'
PARENT_PIN='17360d2f6b34a94751054894db30610e6aa4f0f331cad4fba1637c3fbadb80a7'
RELEASE_FILES={'KERNEL_C6D.py','ADAPTERS_C6D.py','RUN_C6D.py','SELFTEST_C6D.py',
 'AUDIT_C6D.py','NEGATIVES_C6D.py','INSTALL_C6D.py','README_C6D.md',
 'PROTOKOL_C6D.md','CLAIM_MATRIX_C6D.json','DEPENDENCIES_C6D.json'}

def sha(b):return hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(ok,msg):
 if not ok:raise RuntimeError('STOP_C6D_'+msg)
def safe(z,root,limit_size=110000000):
 infos=z.infolist(); names=[i.filename for i in infos]
 ck(len(names)==len(set(names)) and len(names)<700,'ZIP_DUPLICATES_OR_SIZE')
 ck(sum(i.file_size for i in infos)<limit_size,'ZIP_UNCOMPRESSED_LIMIT')
 for i in infos:
  p=PurePosixPath(i.filename)
  ck(not i.is_dir() and not p.is_absolute() and len(p.parts)>=2 and p.parts[0]==root and
      '..' not in p.parts and '\\' not in i.filename and
      stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'ZIP_UNSAFE_ENTRY')
 ck(z.testzip() is None,'ZIP_CRC')
 return names

def verify_parent(p):
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<150000000,'PARENT_FILE')
 ck(sha(p.read_bytes())==PARENT_PIN,'PARENT_SHA')
 with zipfile.ZipFile(p) as z:
  names=safe(z,PARENT)
  marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
  ck(marker in names and len(names)==348,'PARENT_SCOPE')
  mf=json.loads(z.read(marker));ck(type(mf) is dict and len(mf)==347,'PARENT_MANIFEST_COUNT')
  paths={name[len(PARENT)+1:] for name in names if name!=marker}
  ck(paths==set(mf),'PARENT_MANIFEST_PATHS')
  sources={}
  for path,meta in mf.items():
   b=z.read(PARENT+'/'+path)
   ck(len(b)==meta['bytes'] and sha(b)==meta['sha256'],'PARENT_MEMBER_'+path)
   if path.startswith('KOD/'):
    sources[path[4:]]=b
  ck(len(sources)==206,'PARENT_SOURCE_COUNT')
  status=json.loads(z.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C6C.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_SECOND_SQL_WORKFLOW_NOT_FULL_P1','PARENT_NATIVE_STATUS')
 return sources

def verify_release(p,pin):
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<1000000,'RELEASE_FILE')
 ck(sha(p.read_bytes())==pin,'RELEASE_PIN')
 with zipfile.ZipFile(p) as z:
  names=safe(z,ID,2000000);marker=ID+'/MANIFEST_SHA256.txt'
  ck(len(names)==len(RELEASE_FILES)+1 and marker in names,'RELEASE_MANIFEST_SCOPE')
  lines=z.read(marker).decode('ascii').splitlines()
  ck(len(lines)==len(RELEASE_FILES),'RELEASE_MANIFEST_COUNT')
  covered={};source={}
  for line in lines:
   h,sep,name=line.partition('  ')
   ck(sep=='  ' and len(h)==64 and all(c in '0123456789abcdef' for c in h)
       and name in RELEASE_FILES and name not in covered,'RELEASE_MANIFEST_FORMAT')
   b=z.read(ID+'/'+name);ck(sha(b)==h,'RELEASE_SHA_'+name)
   covered[name]=h;source[name]=b
  ck(set(covered)==RELEASE_FILES and set(names)=={marker}|{ID+'/'+name for name in RELEASE_FILES},'RELEASE_COVERAGE')
 return source

def call(label,args,logfile):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,cwd=str(Path(args[-1]).parent) if False else None)
 Path(logfile).write_text(p.stdout)
 # Limited but useful terminal summary; full logs persist in outcome.
 for line in p.stdout.splitlines()[-3:]:print(label+'_'+line[:700],flush=True)
 ck(p.returncode==0,'JOB_'+label+'_EXIT_'+str(p.returncode))
 return p.stdout

def pack_result(base,stampdir,work,document,output):
 entries={}
 for basefolder,label in ((stampdir,'KOD'),(work,'WORK/C6D'),(document,'DOKUMENTACJA')):
  for p in sorted(basefolder.rglob('*')):
   if not p.is_file() or p.is_symlink():continue
   relative=label+'/'+p.relative_to(basefolder).as_posix();b=p.read_bytes()
   entries[relative]=b
 ck(len(entries)>215,'RESULT_TOO_FEW_FILES')
 manifest={k:{'bytes':len(v),'sha256':sha(v)} for k,v in sorted(entries.items())}
 with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for name,data in sorted(entries.items()):z.writestr(ID+'/'+name,data)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(manifest))
 with zipfile.ZipFile(output) as z:
  ck(z.testzip() is None and len(z.namelist())==len(manifest)+1,'RESULT_CRC')
  mm=json.loads(z.read(ID+'/MANIFEST_RESULT_SHA256.json'))
  ck(mm==manifest and all(sha(z.read(ID+'/'+k))==v['sha256'] for k,v in mm.items()),'RESULT_VERIFY')
 return len(manifest)

def save_stop(base,err,logs):
 path=base/'do_odeslania'/(ID+'_STOP.zip')
 if path.exists():print('C6D_STOP_ARCHIVE_ALREADY_EXISTS='+str(path),flush=True);return
 try:
  with path.open('xb') as f:
   with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('C6D_STOP_REASON.txt',str(err)+'\n'+traceback.format_exc())
    for p in logs:
     if p.is_file() and p.stat().st_size<2000000:z.write(p,'LOGS/'+p.name)
  print('C6D_STOP_ZIP='+str(path),flush=True)
 except Exception as e:print('C6D_STOP_ARCHIVE_FAILED='+str(e),flush=True)

def main(args):
 base=Path(args.base);parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 tools=base/'narzedzia';out=base/'do_odeslania';final=tools/ID;result=out/(ID+'_WYNIKI.zip')
 ck(base.is_dir() and not base.is_symlink() and tools.is_dir() and not tools.is_symlink() and out.is_dir() and not out.is_symlink(),'BASE_DIRS')
 ck(not final.exists() and not result.exists() and not (out/(ID+'_STOP.zip')).exists(),'ALREADY_EXISTS_NO_OVERWRITE')
 # Read-only full verification of native C6C and release, before creating folders.
 parent_sources=verify_parent(parent)
 release_sources=verify_release(Path(args.package),args.pin)
 ck(set(parent_sources).isdisjoint(release_sources),'NEW_SOURCE_COLLISION')
 ck(sha(release_sources['INSTALL_C6D.py'])==sha(Path(__file__).read_bytes()) if Path(__file__).is_file() else True,'INSTALLER_RELEASE_BYTES')
 print('C6D_INPUTS=PASS_PARENT_C6C_SHA_MANIFEST_347_CODE_206_RELEASE_MANIFEST_11',flush=True)
 logs=[]
 try:
  with tempfile.TemporaryDirectory(dir=str(tools),prefix='.C6D_STAGE_') as staging:
   stage=Path(staging);code=stage/'KOD';work=stage/'WORK'/'C6D';docs=stage/'DOKUMENTACJA'
   code.mkdir();work.parent.mkdir();docs.mkdir()
   for name,b in parent_sources.items():
    path=code/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b)
   for name,b in release_sources.items():(code/name).write_bytes(b)
   ck(len(list(code.rglob('*')))>216,'SOURCES_NOT_COPIED')
   (docs/'PARENT_SHA256.txt').write_text(PARENT_PIN+'\n')
   (docs/'SOURCE_PINS.json').write_text(js({k:sha(v) for k,v in sorted(parent_sources.items())})+'\n')
   l=docs/'SELFTEST_C6D.log';logs.append(l)
   call('C6D_SELFTEST', [sys.executable,'-I','-B','-S',str(code/'SELFTEST_C6D.py')],l)
   ck('"count":35' in l.read_text() or '"count": 35' in l.read_text(),'SELFTEST_35')
   l=docs/'RUN_C6D.log';logs.append(l)
   call('C6D_RUN',[sys.executable,'-I','-B','-S',str(code/'RUN_C6D.py'),'--work',str(work),'--code',str(code)],l)
   l=docs/'AUDIT_C6D.log';logs.append(l)
   call('C6D_AUDIT',[sys.executable,'-I','-B','-S',str(code/'AUDIT_C6D.py'),'--work',str(work),'--code',str(code)],l)
   l=docs/'NEGATIVES_C6D.log';logs.append(l)
   call('C6D_NEGATIVES',[sys.executable,'-I','-B','-S',str(code/'NEGATIVES_C6D.py'),'--work',str(work),'--code',str(code)],l)
   aud=json.loads((work/'AUDIT_RESULT_C6D.json').read_text())
   neg=json.loads((work/'NEGATIVE_RESULT_C6D.json').read_text())
   ck(aud['status']=='PASS_INDEPENDENT_OFFLINE_C6D' and aud['physical_origins']=={'GRAPH':14,'SQL':13},'FINAL_AUDIT_STATUS')
   ck(neg['count']==25 and neg['rehash_count']==6 and all(x['rejected'] for x in neg['cases']),'FINAL_NEGATIVES')
   info={'status':'PASS_NATIVE_BOUNDED_DUAL_LIVE_SHARED_KERNEL_NOT_FULL_P1',
    'parent_sha256':PARENT_PIN,'parent_code_files':206,'kernel_sha256':sha((code/'KERNEL_C6D.py').read_bytes()),
    'origin_graph':14,'origin_sql':13,'receiver_effects':4,'semantic_mutations_rejected':25,'rehash_count':6,
    'limits':['BOUNDED_KNOWN_GRAPH_SQL_CONTRACTS','TRUSTED_LOCAL_HOST','NO_REMOTE_ATTESTATION',
     'NO_GENERIC_OUT_OF_DOMAIN_PROOFS','NO_CROSS_DOMAIN_ATOMIC_BUSINESS_TRANSACTION',
     'NOT_ALL_AS_FILED_VARIANTS_ONE_RUN','NO_CAPABILITY_SUPERIORITY_BASELINE','NOT_FULL_P1']}
   (docs/'NATIVE_STATUS_C6D.json').write_text(js(info)+'\n')
   internal=stage/'_RESULT_INTERNAL.zip'
   n=pack_result(base,code,work,docs,internal)
   ck(not final.exists() and not result.exists(),'PRE_COMMIT_NO_OVERWRITE')
   # Copy stage into permanent unique subdirectory first. No historical path touched.
   os.rename(stage,final)
   internal=final/'_RESULT_INTERNAL.zip'
   try:os.link(internal,result)
   except BaseException:
    if result.exists():result.unlink()
    raise
   print('C6D_NATIVE=PASS_SHARED_KERNEL_GRAPH_AND_SQL',flush=True)
   print('C6D_AUDIT=PASS_INDEPENDENT_DINIC_SQL_27_PHYSICAL_ORIGINS',flush=True)
   print('C6D_NEGATIVES=25_OF_25_REJECTED_6_REHASHED',flush=True)
   print('C6D_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
   print('C6D_RESULT_SHA256='+sha(result.read_bytes()),flush=True)
   print('C6D_RESULT_FILE='+str(result),flush=True)
   print('C6D_FINAL=PASS_NATIVE_BOUNDED_DUAL_LIVE_SHARED_KERNEL_NOT_FULL_P1',flush=True)
 except BaseException as e:
  save_stop(base,e,logs)
  raise

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--package',required=True);p.add_argument('--pin',required=True);p.add_argument('--base',required=True)
 main(p.parse_args())
