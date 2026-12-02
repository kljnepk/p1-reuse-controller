"""Transport-only packager. Preserve every evidence file, including large databases.
Added after the frozen experiment; does not alter engines, inputs, audits or gates.
"""
import hashlib,json,os,stat,sys,zipfile
from pathlib import Path

ID='P1_R070C78_C76_VERIFIED_OUTCOME_R001_20261116'
def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def safe(path):
    p=Path(path)
    if any(x.is_symlink() for x in (p,*p.parents)):raise RuntimeError('C76_TRANSPORT_SYMLINK')
def pack(code,work,docs,output):
    roots=[('KOD',Path(code)),('WORK/C76',Path(work)),('DOKUMENTACJA',Path(docs))]
    files={};total=0
    for prefix,root in roots:
        safe(root)
        for p in sorted(root.rglob('*')):
            safe(p)
            if p.is_file():
                size=p.stat().st_size
                if size>512*1024*1024:raise RuntimeError('C76_TRANSPORT_MEMBER_LIMIT')
                total+=size;files[prefix+'/'+p.relative_to(root).as_posix()]=p
    if not 1<=len(files)<=10000 or total>2*1024**3:raise RuntimeError('C76_TRANSPORT_SCOPE_LIMIT')
    output=Path(output);safe(output);partial=output.with_name(output.name+'.partial');safe(partial)
    if output.exists() or partial.exists():raise RuntimeError('C76_TRANSPORT_DESTINATION_EXISTS')
    manifest={n:{'bytes':p.stat().st_size,'sha256':digest(p)} for n,p in sorted(files.items())}
    with zipfile.ZipFile(partial,'x',zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
        for n,p in sorted(files.items()):z.write(p,ID+'/'+n)
        z.writestr(ID+'/MANIFEST_RESULT_SHA256.json',json.dumps(manifest,sort_keys=True,separators=(',',':'))+'\n')
    with zipfile.ZipFile(partial) as z:
        if len(z.infolist())!=len(manifest)+1 or z.testzip() is not None:raise RuntimeError('C76_TRANSPORT_CRC')
        for n,value in manifest.items():
            h=hashlib.sha256();size=0
            with z.open(ID+'/'+n) as f:
                for b in iter(lambda:f.read(1024*1024),b''):h.update(b);size+=len(b)
            if h.hexdigest()!=value['sha256'] or size!=value['bytes']:raise RuntimeError('C76_TRANSPORT_SHA')
    os.link(partial,output);partial.unlink()
    return len(manifest),digest(output)
def stop_pack(stop,docs,work,error,code):
    import traceback
    try:
        record={'status':'STOP_C76_NOT_ACCEPTED','reason':str(error),'traceback':traceback.format_exc()}
        with (Path(docs)/'STOP_C76.json').open('x') as f:json.dump(record,f,sort_keys=True,indent=2);f.write('\n')
        n,h=pack(code,work,docs,stop)
        print('C76_STOP_MANIFEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
        print('C76_STOP_SHA256='+h,flush=True)
        print('C76_STOP_ZIP='+str(stop),flush=True)
    except BaseException as failure:print('C76_STOP_PACKAGING_FAILED='+str(failure),flush=True)
