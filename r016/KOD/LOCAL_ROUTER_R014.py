"""One public inbox and one target. Each initial local class owns its repair and its durable outbox."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing,contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from KERNEL_C6D import dg,js,require,sha
from LOCAL_CLASSES_R014 import Catalog,PROFILE
from SCHEMA_C70 import Schema

ROLES=('A','B','TARGET')

def replace_file(path,raw):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            f.write(raw);f.flush();os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True);raise
    try:
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY)
        try:
            try:
                os.fsync(fd)
            except OSError as error:
                if error.errno not in {errno.EINVAL,errno.ENOTSUP,errno.EOPNOTSUPP}:
                    raise
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)

class Router:
    def __init__(self,code,work,fault=None):
        self.code=Path(code).resolve();self.work=Path(work).resolve();self.fault=fault
        self.config=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
        require(self.config['profile']==PROFILE and not (self.work/'MACHINE.sqlite').exists(),'R014_KEEP_SINGLE_CLASS_HISTORY')
        self.catalog=Catalog(Schema(self.config['schema']));self.parts=self.work/'klasy'
        require(set(self.config['sources'])==set(self.catalog.by_name),'R014_MISSING_CLASS_SOURCE')
        self.configs={s:self.catalog.local_source(self.config,s) for s in self.catalog.by_name}
        self.parts.mkdir(exist_ok=True)
        stamp=dg({n:sha((self.code/n).read_bytes()) for n in
                  ('LOCAL_ROUTER_R014.py','LOCAL_ENGINE_R014.py','LOCAL_CLASSES_R014.py','CONTROLLER_C81.py')})
        with self.db() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY, definition TEXT NOT NULL, code TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS class_sources(scope TEXT PRIMARY KEY,anchor TEXT NOT NULL,epoch TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS immutable_source BEFORE UPDATE ON class_sources
                       BEGIN SELECT RAISE(ABORT,'R014_IMMUTABLE_SOURCE'); END;
                CREATE TRIGGER IF NOT EXISTS keep_source BEFORE DELETE ON class_sources
                       BEGIN SELECT RAISE(ABORT,'R014_IMMUTABLE_SOURCE'); END;
                CREATE TABLE IF NOT EXISTS requests(seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
                       scope TEXT NOT NULL, coord TEXT NOT NULL, local_id TEXT NOT NULL UNIQUE,
                       response TEXT,digest TEXT, CHECK((response IS NULL)=(digest IS NULL)));
                CREATE TRIGGER IF NOT EXISTS immutable_route BEFORE UPDATE OF seq,id,scope,coord,local_id ON requests
                       BEGIN SELECT RAISE(ABORT,'R014_IMMUTABLE_ROUTE'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_response BEFORE UPDATE OF response,digest ON requests
                       WHEN OLD.response IS NOT NULL BEGIN SELECT RAISE(ABORT,'R014_IMMUTABLE_RESULT'); END;
                CREATE TRIGGER IF NOT EXISTS no_deletion BEFORE DELETE ON requests
                       BEGIN SELECT RAISE(ABORT,'R014_IMMUTABLE_REQUEST'); END;
                CREATE INDEX IF NOT EXISTS local_pending ON requests(scope,seq) WHERE response IS NULL;
            ''')
            c.execute('INSERT OR IGNORE INTO config VALUES(1,?,?)',(js(self.config),stamp))
            require(tuple(c.execute('SELECT definition,code FROM config WHERE id=1').fetchone())==(js(self.config),stamp),
                    'R014_DIFFERENT_CLASS_CONFIGURATION')

    @contextmanager
    def db(self):
        c=sqlite3.connect(self.work/'LOCAL_ROUTER.sqlite',timeout=30)
        c.row_factory=sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    def reserve(self,ident,q):
        require(type(ident) is str and 0<len(ident.encode())<=512,'R014_EXTERNAL_ID')
        scope=self.catalog.owner(q);inner='client/'+sha(ident.encode())
        with self.db() as c:
            c.execute('INSERT OR IGNORE INTO requests(id,scope,coord,local_id) VALUES(?,?,?,?)',(ident,scope,js(q),inner))
            row=c.execute('SELECT * FROM requests WHERE id=?',(ident,)).fetchone()
            require(row and (row['scope'],row['coord'],row['local_id'])==(scope,js(q),inner),'R014_REQUEST_ID_CONFLICT')
        return row

    @contextmanager
    def own(self,scope,attach=True):
        here=self.parts/scope;here.mkdir(exist_ok=True)
        with (here/'ROUTER.lock').open('a+b') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            spec=here/'PUBLIC_CONTRACT.json';raw=(js(self.configs[scope])+'\n').encode()
            if spec.exists():
                require(spec.read_bytes()==raw,'R014_CHANGED_LOCAL_CLASS')
            else:
                require(not (here/'MACHINE.sqlite').exists(),'R014_MISSING_SAVED_CLASS')
                replace_file(spec,raw)
            for role in ROLES if attach else ():
                name='LIVE_'+role
                dest=here/name/'READY.json';src=self.work/name/'READY.json'
                raw=src.read_bytes();rd=json.loads(raw)
                require(rd['role']==role and rd['catalog_sha']==self.catalog.digest and
                        rd['schema_sha']==self.catalog.schema.digest,'R014_SHARED_NODE')
                dest.parent.mkdir(exist_ok=True)
                if not dest.exists() or dest.read_bytes()!=raw:
                    replace_file(dest,raw)
            yield here,lock

    def source_identity(self,here):
        path=here/'MACHINE.sqlite'
        require(path.is_file(),'R014_MISSING_CLASS_HISTORY')
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            source=db.execute('SELECT body,digest FROM c70_original WHERE id=1').fetchone()
            reg=db.execute('SELECT body FROM c70_binding WHERE id=1').fetchone()
            epoch=db.execute("SELECT epoch FROM epochs WHERE domain='JOINT'").fetchone()
        require(source and dg(json.loads(source[0]))==source[1] and epoch and reg and
                json.loads(reg[0])['contract']==self.configs[here.name] and
                self.catalog.owner(json.loads(source[0])['coord'])==here.name,'R014_LOCAL_HISTORY_BIND')
        return source[1],epoch[0]

    def ensure_initialized(self,here,lock):
        scope=here.name
        with self.db() as c:
            previous=c.execute('SELECT anchor,epoch FROM class_sources WHERE scope=?',(scope,)).fetchone()
        target=here/'MACHINE.sqlite'
        if not target.exists():
            require(previous is None,'R014_MISSING_CLASS_HISTORY')
            # No client request is submitted to a staging database. Interrupted origin calls
            # reconcile by (scope,id) on the persistent node before the complete state is installed.
            with tempfile.TemporaryDirectory(prefix='.initial-',dir=here) as td:
                stage=Path(td);(stage/'PUBLIC_CONTRACT.json').write_bytes((here/'PUBLIC_CONTRACT.json').read_bytes())
                for role in ROLES:
                    local=stage/('LIVE_'+role);local.mkdir()
                    (local/'READY.json').write_bytes((here/local.name/'READY.json').read_bytes())
                self.child(stage,lock)
                with closing(sqlite3.connect(stage/'MACHINE.sqlite')) as db:
                    require(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]==0,'R014_BOOTSTRAP_CHECKPOINT')
                replace_file(target,(stage/'MACHINE.sqlite').read_bytes())
        identity=self.source_identity(here)
        if previous is not None:
            require(tuple(previous)==identity,'R014_DIFFERENT_CLASS_HISTORY')
        else:
            with self.db() as c:
                c.execute('INSERT INTO class_sources VALUES(?,?,?)',(scope,*identity))

    def child(self,here,lock,*args):
        cmd=[sys.executable,'-I','-B','-S',str(self.code/'CONTROLLER_C81.py'),'--code',str(self.code),'--work',str(here)]
        if self.fault:
            cmd+=['--fault',self.fault]
        proc=subprocess.run(cmd+list(args),capture_output=True,text=True,pass_fds=(lock.fileno(),))
        if proc.returncode!=0:
            raise RuntimeError('R014_CLASS_PROCESS '+here.name+' '+str(proc.returncode)+' '+proc.stderr[-2200:])
        if args:
            lines=[line.split('=',1)[1] for line in proc.stdout.splitlines() if line.startswith('C76_RESULT=')]
            require(len(lines)==1,'R014_LOCAL_REPLY')
            return json.loads(lines[0])

    def wrap(self,row,local):
        require(local['request_id']==row['local_id'] and js(local['coord'])==row['coord'] and
                local['class_id']==row['scope']==self.catalog.owner(local['coord']),'R014_RESULT_SCOPE')
        return dict(request_id=row['id'],class_id=row['scope'],result=local)

    def publish(self,row,local):
        body=self.wrap(row,local);raw=js(body);stamp=dg(body)
        with self.db() as c:
            c.execute('UPDATE requests SET response=?,digest=? WHERE seq=? AND response IS NULL',(raw,stamp,row['seq']))
            require(tuple(c.execute('SELECT response,digest FROM requests WHERE seq=?',(row['seq'],)).fetchone())==(raw,stamp),
                    'R014_DIFFERENT_PUBLICATION')
        return body

    def cut(self,here,ident):
        if self.fault=='R014_BEFORE_PUBLICATION':
            replace_file(here/'FAULT_R014_BEFORE_PUBLICATION.json',js(dict(pid=os.getpid(),request_id=ident)).encode())
            while True:
                time.sleep(.1)

    def run_class(self,scope,until=None):
        with self.own(scope) as (here,lock):
            self.ensure_initialized(here,lock)
            while True:
                with self.db() as c:
                    row=c.execute('SELECT * FROM requests WHERE scope=? AND response IS NULL AND (? IS NULL OR seq<=?) '
                                  'ORDER BY seq LIMIT 1',(scope,until,until)).fetchone()
                if not row:
                    return
                answer=self.child(here,lock,'--submit',row['local_id'],'--coord',row['coord'])
                self.cut(here,row['id'])
                result=self.publish(row,answer)
                if row['seq']==until:
                    return result

    def submit(self,ident,q):
        row=self.reserve(ident,q)
        if row['response'] is None:
            answer=self.run_class(row['scope'],row['seq'])
            if answer is not None:
                return answer
        return self.result(ident)

    def result(self,ident):
        with self.db() as c:
            row=c.execute('SELECT * FROM requests WHERE id=?',(ident,)).fetchone()
        require(row and row['response'] is not None,'R014_RESULT_PENDING_OR_UNKNOWN')
        with self.own(row['scope'],attach=False) as (here,lock):
            with self.db() as c:
                identity=c.execute('SELECT anchor,epoch FROM class_sources WHERE scope=?',(row['scope'],)).fetchone()
            require(identity and tuple(identity)==self.source_identity(here),'R014_HISTORY_ON_READ')
            answer=self.wrap(row,self.child(here,lock,'--read-result',row['local_id']))
        require(js(answer)==row['response'] and dg(answer)==row['digest'],'R014_PUBLIC_RESULT_BIND')
        return answer

    def drain(self):
        with ThreadPoolExecutor(max_workers=min(8,len(self.configs))) as pool:
            list(pool.map(self.run_class,self.configs))
    def close(self):
        pass
