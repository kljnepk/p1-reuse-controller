"""One-shot, fail-closed native C6H installer. Parent C6G R001R1 is read-only.
The generated result is committed to do_odeslania without overwriting anything.
"""
from __future__ import annotations
import argparse,hashlib,json,os,stat,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
ID='P1_R070C6J_C6H_ASFILED_CP_SUBSETS_CHILD_REUSE_R001_20261104'
PARENT='P1_R070C6I_C6G_LOOPBACK_RECOVERY_R001R1_20261103'
PARENT_SHA='a98fea1069fa8867ff324cd8f04211f13448a0a75c273c87ba793a38cd36045e'
NEW={'RUN_C6H.py','CPBRIDGE_C6H.py','AUDIT_C6H.py','NEGATIVES_C6H.py','SELFTEST_C6H.py',
     'INSTALL_C6H.py','README_C6H.md','PROTOKOL_C6H.md','CLAIM_MATRIX_C6H.json','DEPENDENCIES_C6H.json'}
def sha(b):return hashlib.sha256(b).hexdigest()
def js(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def ck(ok,name):
 if not ok:raise RuntimeError('STOP_C6H_'+name)
def read_pinned_zip(p,root,max_members,max_uncompressed):
 ck(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<35000000,'ZIP_INPUT_FILE')
 with zipfile.ZipFile(p) as z:
  infos=z.infolist();names=[x.filename for x in infos]
  ck(len(infos)<=max_members and len(set(names))==len(names),'ZIP_DUPLICATE_OR_COUNT')
  ck(sum(x.file_size for x in infos)<max_uncompressed,'ZIP_BOMB_BOUND')
  for inf in infos:
   pos=PurePosixPath(inf.filename)
   ck(not inf.is_dir() and not pos.is_absolute() and len(pos.parts)>=2 and pos.parts[0]==root and
      '..' not in pos.parts and '\\' not in inf.filename and stat.S_IFMT(inf.external_attr>>16) in (0,stat.S_IFREG),
      'ZIP_UNSAFE_ENTRY')
  ck(z.testzip() is None,'ZIP_CRC')
  return {n[len(root)+1:]:z.read(n) for n in names}
def inputs(base,release,pin):
 parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
 ck(parent.exists() and parent.is_file() and not parent.is_symlink() and sha(parent.read_bytes())==PARENT_SHA,'PARENT_NATIVE_MISSING_OR_SHA')
 parent_files=read_pinned_zip(parent,PARENT,380,120000000)
 marker=parent_files.pop('MANIFEST_RESULT_SHA256.json',None)
 ck(marker is not None,'PARENT_MANIFEST_MISSING')
 manifest=json.loads(marker)
 ck(len(manifest)==286 and set(manifest)==set(parent_files),'PARENT_MANIFEST_COVERAGE_286')
 for rel,m in manifest.items():
  b=parent_files[rel]
  ck(len(b)==m['bytes'] and sha(b)==m['sha256'],'PARENT_FILE_SHA_'+rel)
 code={n[4:]:b for n,b in parent_files.items() if n.startswith('KOD/')}
 ck(len(code)==244,'PARENT_ORIGINAL_SOURCE_COUNT_244')
 status=json.loads(parent_files['DOKUMENTACJA/NATIVE_STATUS_C6G.json'])
 ck(status['status']=='PASS_NATIVE_BOUNDED_STRUCTURAL_REPAIR_ASFILED_PARTIAL_NOT_FULL_P1' and
    status['challenge_1024_distinct_semantic']==1024 and status['semantic_mutations_rejected']==26,'PARENT_RESEARCH_STATUS')
 ck(release.is_file() and not release.is_symlink() and sha(release.read_bytes())==pin,'RELEASE_SHA')
 files=read_pinned_zip(release,ID,18,1500000)
 lst=files.pop('MANIFEST_SHA256.txt',None);ck(lst is not None,'RELEASE_MANIFEST')
 seen=set();entries=lst.decode('ascii').splitlines()
 ck(len(entries)==len(NEW),'RELEASE_COUNT')
 for line in entries:
  digest,sep,name=line.partition('  ')
  ck(sep=='  ' and len(digest)==64 and all(c in '0123456789abcdef' for c in digest) and
     name in NEW and name not in seen and sha(files[name])==digest,'RELEASE_FILE_PIN_'+name)
  seen.add(name)
 ck(seen==NEW and set(files)==NEW and set(files).isdisjoint(code),'RELEASE_EXACT_SCOPE')
 return code,files

def job(code,what,params,log):
 with log.open('xb') as f:
  try:p=subprocess.run([sys.executable,'-I','-B','-S',str(code/what),*params],
     stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=210)
  except subprocess.TimeoutExpired as exc:
   raise RuntimeError('STOP_C6H_TIMEOUT_'+what) from exc
 output=log.read_text(errors='replace').splitlines()
 if output:print('C6H_'+what.replace('.py','')+'_'+output[-1][:1200],flush=True)
 ck(p.returncode==0,'JOB_FAILED_'+what+'_RETURN_'+str(p.returncode))


def output_pack(stage,output):
 manifest={};root=stage;payload={}
 for part in ('KOD','WORK/C6H','DOKUMENTACJA'):
  for p in sorted((root/part).rglob('*')):
   ck(not p.is_symlink(),'RESULT_SYMLINK')
   if not p.is_file():continue
   name=p.relative_to(root).as_posix();data=p.read_bytes()
   payload[name]=data;manifest[name]={'sha256':sha(data),'bytes':len(data)}
 ck(len(manifest)>250,'RESULT_FILE_COUNT_LOW')
 temp=Path(str(output)+'.partial')
 ck(not temp.exists() and not output.exists(),'RESULT_EXISTS')
 with zipfile.ZipFile(temp,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for name,b in sorted(payload.items()):z.writestr(ID+'/'+name,b)
  z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',js(manifest)+'\n')
 with zipfile.ZipFile(temp) as z:
  ck(z.testzip() is None and len(z.namelist())==len(payload)+1,'RESULT_CRC')
  ck(all(sha(z.read(ID+'/'+k))==v['sha256'] and len(z.read(ID+'/'+k))==v['bytes'] for k,v in manifest.items()),'RESULT_PIN')
 os.link(temp,output);temp.unlink()
 return len(manifest)

def stop_zip(base,docs,exc):
 p=base/'do_odeslania'/(ID+'_STOP.zip')
 if p.exists():return
 with zipfile.ZipFile(p,'x',compression=zipfile.ZIP_DEFLATED) as z:
  z.writestr('STOP_C6H.json',js({'status':'STOP_C6H','error':str(exc),'parent_sha256':PARENT_SHA,'no_native_success':True}))
  if docs.is_dir():
   for x in docs.iterdir():
    if x.is_file() and x.stat().st_size<5000000:z.write(x,'DOKUMENTACJA/'+x.name)
 print('C6H_STOP_ZIP='+str(p),flush=True)

def install(a):
 base=Path(a.base)
 ck(base.is_dir() and not base.is_symlink() and all((base/x).is_dir() and not (base/x).is_symlink() for x in ('narzedzia','do_odeslania')),'BASE_DIRECTORY')
 stage=base/'narzedzia'/ID
 output=base/'do_odeslania'/(ID+'_WYNIKI.zip')
 ck(not stage.exists() and not stage.is_symlink() and not output.exists() and not (base/'do_odeslania'/(ID+'_STOP.zip')).exists(),'ALREADY_INSTALLED')
 orig,new=inputs(base,Path(a.package),a.pin)
 print('C6H_PREFLIGHT=PASS_NATIVE_C6G_286_MANIFEST_244_ORIGINAL_CODE_10_NEW_FILES',flush=True)
 stage.mkdir(exist_ok=False)
 code=stage/'KOD';work=stage/'WORK/C6H';docs=stage/'DOKUMENTACJA'
 code.mkdir();work.parent.mkdir();docs.mkdir()
 try:
  for n,b in orig.items():
   p=code/n;p.parent.mkdir(parents=True,exist_ok=True)
   with p.open('xb') as f:f.write(b)
  for n,b in new.items():
   with (code/n).open('xb') as f:f.write(b)
  (docs/'PARENT_SHA256_C6G.txt').write_text(PARENT_SHA+'\n')
  (docs/'ORIGINAL_SOURCE_PINS.json').write_text(js({n:sha(b) for n,b in orig.items()})+'\n')
  for n in ('README_C6H.md','PROTOKOL_C6H.md','CLAIM_MATRIX_C6H.json'):
   (docs/n).write_bytes(new[n])
  job(code,'SELFTEST_C6H.py',[],docs/'SELFTEST_C6H.log')
  job(code,'RUN_C6H.py',['--work',str(work),'--code',str(code)],docs/'RUN_C6H.log')
  job(code,'AUDIT_C6H.py',['--work',str(work),'--code',str(code)],docs/'AUDIT_C6H.log')
  job(code,'NEGATIVES_C6H.py',['--work',str(work),'--code',str(code)],docs/'NEGATIVES_C6H.log')
  audit=json.loads((work/'AUDIT_RESULT_C6H.json').read_text())
  negative=json.loads((work/'NEGATIVE_RESULT_C6H.json').read_text())
  report=json.loads((work/'RUN_REPORT_C6H.json').read_text())
  ck(audit['status']=='PASS_INDEPENDENT_OFFLINE_C6H' and audit['physical_nonempty_delta_subsets']==15 and
     audit['production_nonexact_ychild_reuses']==2 and audit['post_matches']==2,'AUDIT_STATUS')
  ck(negative['status']=='PASS_C6H_SEMANTIC_FALSIFICATIONS' and negative['count']==28 and negative['rehashed']==5,'NEGATIVE_STATUS')
  ck(report['status']=='PASS_LOCAL_C6H_FROZEN_CP_SUBSETS_REAL_YCHILD','RUN_STATUS')
  (docs/'NATIVE_STATUS_C6H.json').write_text(js({'status':'PASS_NATIVE_BOUNDED_ASFILED_CP_SUBSETS_YCHILD_NOT_FULL_P1',
    'parent_sha256':PARENT_SHA,'delta_subsets':15,'ychild_production_reuses':2,
    'origin_fallbacks':1,'negative_mutations':28,'heldout':'PRIVATE_UNTOUCHED',
    'as_filed_claim_gate':'PARTIAL_NOT_FULL_P1','research_limits':report['limitations']})+'\n')
  n=output_pack(stage,output)
  print('C6H_NATIVE=PASS_GRAPH_SQL_JOIN_CP_SUBSETS_AND_TWO_YCHILD_ROUTES',flush=True)
  print('C6H_AUDIT=PASS_INDEPENDENT_GRAPH_SQL_JOIN_15_REAL_CP_SUBSETS',flush=True)
  print('C6H_NEGATIVES=28_OF_28_REJECTED_5_REHASHED',flush=True)
  print('C6H_ASFILED=PARTIAL_NOT_FULL_P1',flush=True)
  print('C6H_RESULT_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
  print('C6H_RESULT_SHA256='+sha(output.read_bytes()),flush=True)
  print('C6H_RESULT_FILE='+str(output),flush=True)
  print('C6H_FINAL=PASS_NATIVE_BOUNDED_ASFILED_CP_SUBSETS_YCHILD_NOT_FULL_P1',flush=True)
 except BaseException as exc:
  stop_zip(base,docs,exc)
  raise

if __name__=='__main__':
 parser=argparse.ArgumentParser()
 parser.add_argument('--package',required=True);parser.add_argument('--pin',required=True);parser.add_argument('--base',required=True)
 install(parser.parse_args())
