"""Run one method in a new directory. Python 3.9+, stdlib, loopback only."""
import argparse
import ast
import bisect
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

from design import HERE, ROLES, js, digest, save, requests, contract

PINS = {
    'SERVICE_C71.py':'3e25bb67115eda82f6db1fb6ded179069c9123e799175c83b33096e457104f90',
    'RUNTIME_C81.py':'bca79b6c5abef60b1e1e200e61489a1d054e2ac7e71680da9b09c00cf31707d1',
    'CONTROLLER_C81.py':'8fbf08221d5807200cad22d359b6d7a7b4f0ea4dcd872c7616dd4733bd8d9cd4',
}
METHODS=('ACTIVE','CONSENSUS','FULL','EXACT','MONOTONE','INDEX')

def must(value, note):
    if not value:
        raise RuntimeError(note)

def source_block(tree, name):
    for node in ast.walk(ast.parse(tree)):
        if isinstance(node,ast.If) and ast.unparse(node.test) == "path == '/commit'" and name=='commit':
            return ast.dump(node, include_attributes=False)
        if isinstance(node,ast.ClassDef) and node.name=='Handler' and name=='handler':
            return ast.dump(node, include_attributes=False)
    raise ValueError(name)

def prepare(parent, code):
    for name, expected in PINS.items():
        must(digest((parent/name).read_bytes())==expected,'parent checksum '+name)
    shutil.copytree(parent,code,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    service=code/'SERVICE_C71.py'
    original=service.read_text()
    a,b=original.index('def target_truth('),original.index('def fetch(')
    replaced=original[:a]+(HERE/'domain.py').read_text()+'\n'+original[b:]
    mark=" c=sqlite3.connect(work/'PHYSICAL.sqlite'"
    must(replaced.count(mark)==1 and replaced.count("target_truth(decoded,cfg['policy'])")==1,'service substitution')
    replaced=replaced.replace(mark," router=TransferRouter(cfg['timetable']) if role=='TARGET' else None\n"+mark)
    replaced=replaced.replace("target_truth(decoded,cfg['policy'])","router.decide(decoded,version)")
    for name in ('commit','handler'):
        must(source_block(original,name)==source_block(replaced,name),'different transaction or wire handler')
    service.write_text(replaced)
    transport=code/'RUNTIME_C81.py'
    old=transport.read_text()
    must(old.count(PINS['SERVICE_C71.py'])==1,'transport pin')
    transport.write_text(old.replace(PINS['SERVICE_C71.py'],digest(service.read_bytes())))
    changed=[p.name for p in parent.glob('*.py') if p.read_bytes()!=(code/p.name).read_bytes()]
    must(set(changed)=={'SERVICE_C71.py','RUNTIME_C81.py'},'unexpected module change')
    save(code.parent/'BINDING.json',{'parent':PINS,'executed':{n:digest((code/n).read_bytes()) for n in PINS},
          'changed_modules':sorted(changed),'identical_commit_and_handler_ast':True})

def rpc(ready, path, body):
    conn=http.client.HTTPConnection('127.0.0.1',ready['port'],timeout=30)
    try:
        conn.request('POST',path,js(body).encode(),{'Content-Type':'application/json'})
        resp=conn.getresponse()
        content=json.loads(resp.read())
        must(resp.status==200,f'{path}: {resp.status} {content}')
        return content
    finally:
        conn.close()

@contextlib.contextmanager
def workers(code, work, schema, snapshot):
    private=work/'PRIVATE'
    private.mkdir(mode=0o700)
    keys={r:secrets.token_hex(32) for r in ROLES}
    tokens={r:secrets.token_hex(24) for r in ROLES}
    ready={}
    with contextlib.ExitStack() as stack:
        for r in ROLES:
            out=work/('LIVE_'+r)
            out.mkdir()
            cfg={'role':r,'schema':schema,'key':keys[r],'admin_token':tokens[r]}
            if r=='TARGET':
                cfg.update(timetable=snapshot,upstream_keys={s:keys[s] for s in ROLES[:2]},
                           peer_ready={s:str(work/('LIVE_'+s)/'READY.json') for s in ROLES[:2]})
            path=private/(r+'.json')
            save(path,cfg)
            sink=stack.enter_context((out/'worker.log').open('xb'))
            proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C71.py'),
                        '--work',str(out),'--config',str(path)],stdout=sink,stderr=subprocess.STDOUT)
            def stop(proc=proc):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(stop)
            until=time.monotonic()+30
            while not (out/'READY.json').is_file():
                must(proc.poll() is None and time.monotonic()<until,'worker startup '+r)
                time.sleep(.025)
            ready[r]=json.loads((out/'READY.json').read_text())
        yield ready,tokens

def run_controller(code, work, rid):
    cmd=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)]
    with (work/'controller.log').open('ab') as f:
        f.write((rid+'\n').encode())
        f.flush()
        p=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=300)
    must(p.returncode==0,'controller '+rid+' '+(work/'controller.log').read_text()[-2500:])

def full(ready, rid, q):
    def original(role, **extras):
        return rpc(ready[role],'/origin',dict(id=rid+'/'+role,coord=q,mode='BASELINE_FULL',**extras))
    a=original('A')
    b=original('B',prior_prepared=a['prepared'])
    return original('TARGET',upstream={'A':a,'B':b},prepared={**a['prepared'],**b['prepared']})['label']

class Index:
    """Incremental two-leg timetable. Exact reverse lookup for the fixed deadline."""
    def __init__(self,snapshot):
        self.clock=snapshot['clock_anchor']
        self.deadline=snapshot['deadline']
        self.legs=[[],[]]
        self.bounds={}
        self.edits=self.builds=self.lookups=0
        self.processed_rows=0

    def update(self,day):
        for pos,key in enumerate(('first','second')):
            new=sorted(tuple(i) for i in day[key])
            self.processed_rows+=len(new)
            must(all(a[1]<=b[1] for a,b in zip(new,new[1:])),'non-FIFO input')
            old=self.legs[pos]
            # Apply individual removals / insertions; data changes invalidate the cached transfer limits.
            gone,added=set(old)-set(new),set(new)-set(old)
            for ride in gone:
                old.pop(bisect.bisect_left(old,ride))
            for ride in added:
                bisect.insort(old,ride)
            if gone or added:
                self.bounds.clear()
            self.edits+=len(gone)+len(added)
        self.a_arr=[arr for _,arr in self.legs[0]]
        self.b_arr=[arr for _,arr in self.legs[1]]

    def decide(self,q):
        self.lookups+=1
        if q['journey']['changes']==0:
            return 'DENY'
        gap=q['transfer']['minutes']
        if gap not in self.bounds:
            self.builds+=1
            second=bisect.bisect_right(self.b_arr,self.deadline)-1
            first=-1
            if second>=0:
                latest=self.legs[1][second][0]-gap
                first=bisect.bisect_right(self.a_arr,latest)-1
            self.bounds[gap]=self.legs[0][first][0] if first>=0 else None
        t=self.clock+q['passenger']['ready']+q['access']['minutes']
        return 'ALLOW' if self.bounds[gap] is not None and t<=self.bounds[gap] else 'DENY'

def monotone_key(q):
    return (q['passenger']['ready'],q['access']['minutes'],q['transfer']['minutes'],-q['journey']['changes'])

def leq(a,b):
    return all(x<=y for x,y in zip(a,b))

def run(code,work,mode,all_gaps=False):
    work.mkdir(parents=True,exist_ok=False)
    snapshot=json.loads((HERE/'SNAPSHOT.json').read_text())
    rows=json.loads((HERE/'REQUESTS.json').read_text())
    must(rows==requests(),'fixed input stream')
    spec=contract(mode if mode in METHODS[:2] else 'ACTIVE',snapshot)
    if all_gaps:
        must(mode in METHODS[:2],'full-grid control applies to P1')
        gap=next(f for f in spec['schema']['fields'] if f['path']=='transfer.minutes')
        gap['representative_fixed']=False
    save(work/'PUBLIC_CONTRACT.json',spec)
    ledger=sqlite3.connect(work/'RELEASED.sqlite')
    ledger.execute('CREATE TABLE answers(id TEXT PRIMARY KEY,version INTEGER,coord TEXT,answer TEXT,status TEXT,source TEXT)')
    ledger.execute("CREATE TRIGGER no_update BEFORE UPDATE ON answers BEGIN SELECT RAISE(ABORT,'immutable'); END")
    ledger.execute("CREATE TRIGGER no_delete BEFORE DELETE ON answers BEGIN SELECT RAISE(ABORT,'immutable'); END")
    oldver=1
    idx=Index(snapshot)
    memo={}
    bounds=[]
    all_start=time.monotonic()
    p1=mode in METHODS[:2]
    physical=mode!='INDEX'
    cm=workers(code,work,spec['schema'],snapshot) if physical else contextlib.nullcontext(({},{}))
    try:
        with cm as (ready,tokens):
            if p1:
                run_controller(code,work,'initialize')
            if mode=='INDEX':
                idx.update(snapshot['dates'][0])
            for row in rows:
                rid,version,q=row['id'],row['version'],row['coord']
                if version!=oldver:
                    if physical:
                        change=rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})
                        must(change=={'old':oldver,'new':version},'schedule generation change')
                    else:
                        idx.update(snapshot['dates'][version-1])
                    oldver=version
                    bounds.clear()
                    memo.clear()
                status='PHYSICAL_RESULT'
                if p1:
                    with contextlib.closing(sqlite3.connect(work/'MACHINE.sqlite',isolation_level=None)) as db:
                        db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,js(q)))
                    run_controller(code,work,rid)
                    with contextlib.closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
                        rec=json.loads(db.execute('SELECT body FROM c76_results WHERE request_id=?',(rid,)).fetchone()[0])
                    label,status,source=rec['verified_label'],rec['status'],rec['historical_result']['mode']
                elif mode=='INDEX':
                    label,source,status=idx.decide(q),'TIMETABLE_INDEX','DOMAIN_RESULT'
                else:
                    label=None
                    key=js(q)
                    coords=monotone_key(q)
                    if mode in ('EXACT','MONOTONE') and key in memo:
                        label,source=memo[key],'EXACT'
                    elif mode=='MONOTONE':
                        for seen,answer in bounds:
                            if (answer=='ALLOW' and leq(coords,seen)) or (answer=='DENY' and leq(seen,coords)):
                                label,source=answer,'MONOTONE'
                                break
                    if label is None:
                        label,source=full(ready,rid,q),'FULL_CALL'
                        if mode=='MONOTONE':
                            bounds.append((coords,label))
                    memo[key]=label
                    if source!='FULL_CALL':
                        status='DERIVED_RESULT'
                with ledger:
                    ledger.execute('INSERT INTO answers VALUES(?,?,?,?,?,?)',(rid,version,js(q),label,status,source))
            counts={'method':mode,'seconds_single_run_including_startup':round(time.monotonic()-all_start,6),
                    'requests':len(rows),'index_lookups':idx.lookups,'cutoffs_built':idx.builds,
                    'index_edits':idx.edits,'incoming_index_rows':idx.processed_rows}
            save(work/'RUN.json',counts)
            print(mode,len(rows),'done',flush=True)
    finally:
        ledger.close()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    subs=p.add_subparsers(dest='action',required=True)
    b=subs.add_parser('prepare')
    b.add_argument('parent',type=Path)
    b.add_argument('code',type=Path)
    b=subs.add_parser('run')
    b.add_argument('code',type=Path)
    b.add_argument('work',type=Path)
    b.add_argument('mode',choices=METHODS)
    b.add_argument('--all-gaps',action='store_true')
    args=p.parse_args()
    if args.action=='prepare':
        prepare(args.parent.resolve(),args.code.resolve())
    else:
        run(args.code.resolve(),args.work.resolve(),args.mode,args.all_gaps)
