"""Durable, host-bound blocks outside the temporary installer tree."""
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import platform
import sqlite3
import sys
import tempfile
import time
import uuid
from zipfile import ZipFile, ZIP_DEFLATED

from host_r007b import host_identity
from common import PROTOCOL, ROOT, SERIES, canonical, check, digest


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def checksum(data):
    return digest(canonical(data).encode('utf-8'))


def binding():
    return dict(format='P1_RDZEN_R007B_BLOCK_V1', manifest=digest((ROOT/'MANIFEST.json').read_bytes()),
                protocol=checksum(PROTOCOL), machine=host_identity(),
                system=platform.system(),kernel=platform.release(),arch=platform.machine(),
                python=platform.python_version(),interpreter=str(Path(sys.executable).resolve()),
                sqlite=sqlite3.sqlite_version)


def atomic(path,data):
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            json.dump(data,f,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY)
        try:
            try:
                os.fsync(fd)
            except OSError as err:
                if err.errno not in {errno.EINVAL,errno.ENOTSUP,errno.EOPNOTSUPP}:
                    raise
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


class Progress:
    def __init__(self,folder):
        self.binding=binding()
        self.key=checksum(self.binding)
        self.root=folder/self.key
        for name in ('blocks','attempts','phases','starts','damaged'):
            (self.root/name).mkdir(parents=True,exist_ok=True,mode=0o700)
        self.session=uuid.uuid4().hex
        self.phase='otwarcie'

    @contextmanager
    def locked(self):
        with (self.root/'run.lock').open('a+b') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            atomic(self.root/'identity.json',self.binding)
            old=os.environ.get('P1_R007B_DIAGNOSTICS')
            os.environ['P1_R007B_DIAGNOSTICS']=str((self.root/'starts').absolute())
            try:
                yield
            finally:
                if old is None:
                    os.environ.pop('P1_R007B_DIAGNOSTICS',None)
                else:
                    os.environ['P1_R007B_DIAGNOSTICS']=old

    def save(self,group,name,data):
        payload=dict(binding=self.key,group=group,name=name,data=data)
        atomic(self.root/group/(name+'.json'),dict(payload=payload,sha256=checksum(payload)))

    def load(self,group,name,validate):
        path=self.root/group/(name+'.json')
        try:
            raw=path.read_text(encoding='utf-8')
        except FileNotFoundError:
            return None
        try:
            record=json.loads(raw)
            payload=record['payload']
            check(checksum(payload)==record['sha256'] and payload['binding']==self.key and
                  payload['group']==group and payload['name']==name,'checkpoint integrity')
            validate(payload['data'])
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as err:
            rejected=self.root/'damaged'/(group+'-'+name+'-'+uuid.uuid4().hex+'.json')
            path.rename(rejected)
            print('R007B_ODRZUCONY_ZAPIS='+name+' '+str(err),flush=True)
            return None
        return payload['data']

    def try_block(self,question,number):
        now=uuid.uuid4().hex
        return dict(id=now,session=self.session,question=question,block=number,
                    started_utc=utc(),status='running',runs=[],current_arm=None,elapsed_s=0.)

    def log_attempt(self,trial,start):
        trial['updated_utc']=utc()
        trial['elapsed_s']=round(time.monotonic()-start,6)
        self.save('attempts',trial['id'],trial)

    def attempt_counts(self,chosen):
        others=[]
        for path in sorted((self.root/'attempts').glob('*.json')):
            if path.stem in chosen:
                continue
            try:
                data=json.loads(path.read_text())['payload']['data']
                others.append(dict(id=path.stem,question=data['question'],block=data['block'],
                                   status=data['status'],audited_arms=len(data['runs']),elapsed_s=data['elapsed_s']))
            except (ValueError,KeyError,TypeError):
                others.append(dict(id=path.stem,status='unreadable'))
        return others

    def diagnostic(self,destination,error):
        destination.mkdir(parents=True,exist_ok=True)
        name='P1_RDZEN_R007B_DIAGNOSTYKA_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+self.session[:10]+'.zip'
        result=destination/name
        blocks=sorted(p.stem for p in (self.root/'blocks').glob('*.json'))
        report=dict(release='P1_RDZEN_R007B',session=self.session,stage=self.phase,completed_block_files=blocks,
                    error=type(error).__name__,message=str(error)[-3000:],binding=self.binding,utc=utc())
        with tempfile.TemporaryDirectory(dir=destination) as tmp:
            archive=Path(tmp)/name
            with ZipFile(archive,'x',compression=ZIP_DEFLATED) as z:
                z.writestr('DIAGNOZA.json',json.dumps(report,sort_keys=True,ensure_ascii=False,indent=2))
                for folder in ('starts','attempts','blocks'):
                    for path in sorted((self.root/folder).glob('*.json')):
                        z.write(path,folder+'/'+path.name)
            with ZipFile(archive) as z:
                check(z.testzip() is None,'diagnostic zip CRC')
            os.link(archive,result)
        return result


def validate_block(block,question,number,expected):
    check(block['question']==question and block['block']==number and block['status']=='complete','balanced block identity')
    for k in ('session','id'):
        check(isinstance(block[k],str) and uuid.UUID(hex=block[k]).hex==block[k],'session / attempt id')
    order=SERIES[number-1]
    rows=block['runs']
    check(len(rows)==len(order) and tuple(r['arm'] for r in rows)==order,'three arms and original order')
    for r in rows:
        arm=r['arm']
        check(r['block']==number and r['evidence']==expected[arm]['semantics_sha256'] and
              r['trace_sha256']==expected[arm]['trace_sha256'],'complete independently verified observations')
        ns=r['ns']
        check(set(ns)=={'total','through_training','after_training','unpack','index'} and
              all(type(v) is int and v>0 for v in ns.values()) and ns['total']==ns['through_training']+ns['after_training']
              and ns['unpack']+ns['index']<ns['through_training'],'clock boundaries')


def block_stamp(block):
    return {k:block[k] for k in ('question','block','id','session')} | {'runs_sha256':checksum(block['runs'])}
