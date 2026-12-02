"""Bounded ZIP validation and deterministic non-timing evidence signatures."""
from __future__ import annotations
import collections,hashlib,io,json,stat,zipfile
from pathlib import Path,PurePosixPath
ID='R063A_P1_COST_PROFILE_20261020_R001'
PREVIOUS='R062A_P1_FULL_CYCLE_COST_20261020_R001'
PREVIOUS_SHA='c27749f60917f46a9c44e21880e5d8e31f62b5169b4f598f7fd8782ac2a36e8b'
PLAN=[(0,'P1_SINGLE'),(0,'VERSION_SPACE'),(1,'VERSION_SPACE'),(1,'P1_SINGLE')]

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def sha(data):return hashlib.sha256(data).hexdigest()
def load(p):return json.loads(p.read_text(encoding='utf-8'))
def save(p,obj):
    with p.open('x',encoding='utf-8') as f:json.dump(obj,f,ensure_ascii=False,indent=2);f.write('\n')
def need(ok,message):
    if not ok:raise ValueError(message)
def regular(p,maximum):
    st=p.lstat();need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=maximum,'UNSAFE_FILE:'+str(p));return p.read_bytes()
def verify_blob(blob,expected,prefix,max_files,max_unpacked):
    need(sha(blob)==expected,'ZIP_SHA256');z=zipfile.ZipFile(io.BytesIO(blob));infos=z.infolist();names=[i.filename for i in infos]
    need(0<len(names)<=max_files and len(names)==len(set(names)),'ZIP_NAMES')
    need(sum(i.file_size for i in infos)<=max_unpacked,'ZIP_SIZE_LIMIT')
    for i in infos:
        p=PurePosixPath(i.filename);mode=(i.external_attr>>16)&0xffff
        need(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and p.as_posix()==i.filename and not i.is_dir() and i.filename.startswith(prefix+'/') and stat.S_IFMT(mode) in (0,stat.S_IFREG),'ZIP_UNSAFE_ENTRY')
    need(z.testzip() is None,'ZIP_CRC')
    m=json.loads(z.read(prefix+'/MANIFEST_SHA256.json'))
    need(isinstance(m,dict) and set(names)=={prefix+'/'+n for n in m}|{prefix+'/MANIFEST_SHA256.json'},'ZIP_MANIFEST_SET')
    for n,r in m.items():
        b=z.read(prefix+'/'+n);need(len(b)==r['bytes'] and sha(b)==r['sha256'],'ZIP_MANIFEST:'+n)
    return z

def semantic_signature(reader,arm):
    j=lambda n:json.loads(reader(n))
    lines=lambda n:[json.loads(s) for s in reader(n).decode().splitlines() if s]
    rows=lines('RESPONSES.jsonl');wire=lines('RAW_HTTP.jsonl')
    # These fields exclude only timers and temporary endpoint port numbers.
    wkeys=('seq','mode','service','payload','request_bytes','status','response','response_bytes')
    resp=[digest({'request':r['request'],'result':r['result'],'index':r['index'],'http_first':r['http_first'],'http_last':r['http_last']}) for r in rows]
    http=[digest({k:r[k] for k in wkeys}) for r in wire]
    answer=dict(responses=resp,http=http,request_count=len(rows),http_count=len(wire),
                services=dict(collections.Counter(r['service'] for r in wire)))
    if arm=='P1_SINGLE':
        answer['classes']=digest(j('FINAL_CLASSES.json'))
        branches=j('FINAL_BRANCHES.json')
        fields=('id','root','mode','revision','state','hypotheses','source_e1','source_results','current_cycle')
        answer['branches']=digest([{k:r[k] for k in fields} for r in branches])
    else:answer['version_space']=digest(j('FINAL_VS.json'))
    return answer

def bindings_from_previous(z):
    result={}
    for task,arm in PLAN:
        key='MESH_'+str(task+1)+'__'+arm;prefix=PREVIOUS+'/'+key+'/'
        result[key]=semantic_signature(lambda n:z.read(prefix+n),arm)
    return {'previous_sha256':PREVIOUS_SHA,'plan':PLAN,'arms':result}
