"""Canonical serialization and structural helpers shared by transport and controller.
Independently-authored AUDIT_M3B does not import decision functions.
"""
from __future__ import annotations
import hashlib,json,os,sqlite3
from pathlib import Path
AXES=('balance','credit','amount','vip')
FIELDS=('tenant_id','node_version','execution_context',*AXES)

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(canon(x).encode('utf-8')).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,why):
    if not v:raise AssertionError('STOP_M3B_'+why)
def put(p,x):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x',encoding='utf-8') as f:f.write(json.dumps(x,sort_keys=True,indent=2,ensure_ascii=False)+'\n');f.flush();os.fsync(f.fileno())
def connect(p):
    c=sqlite3.connect(str(p),timeout=15,isolation_level=None)
    c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA synchronous=FULL');c.execute('PRAGMA busy_timeout=10000')
    return c
def sem(r):return {k:r[k] for k in FIELDS}
def coord(r):return {k:r[k] for k in AXES}
def rebound(p):
    x=json.loads(canon(p));x['request'].pop('request_id',None);return x
