from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import socket
import sys
import tempfile
from unittest.mock import patch
import time
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
R=HERE.parent
sys.path[:0]=[str(R/'RDZEN_R007'),str(R/'CI_GIT')]
from worker_start import start_role,WorkerStartError,wait_ready
from local_service import LocalHTTPServer
from progress_r007b import Progress,checksum
from host_r007b import host_identity
from times_r007 import collect_block
from common import SERIES

# Two fresh isolated interpreters must resolve the same resume key.
import subprocess
probe="import sys; sys.path.insert(0,sys.argv[1]); from host_r007b import host_identity; print(host_identity())"
for _ in range(2):
    got=subprocess.check_output([sys.executable,'-I','-B','-S','-c',probe,str(R/'RDZEN_R007')],text=True).strip()
    assert got==host_identity()
stub_start="""import json,os,signal,sys,time,faulthandler,hashlib
from pathlib import Path
live=Path(sys.argv[2]); conf=json.loads(Path(sys.argv[3]).read_text())
ready={'role':'B','epoch':'1','port':1234,'schema_sha':hashlib.sha256(b'{}').hexdigest()}
"""
cfg={'schema':{},'key':'secret-key-1234567890','admin_token':'private-admin-abcdefghi','role':'B'}
def launch(folder,body,attempts=1,seconds=.6):
    work=folder/'temporary-work'
    work.mkdir()
    conf=folder/'config.json'
    conf.write_text(json.dumps(cfg))
    launcher=folder/'stub.py'
    launcher.write_text(stub_start+body)
    with ExitStack() as stack:
        return start_role(stack,folder,work,'B',cfg,conf,attempts,seconds=seconds,launcher=launcher)

with tempfile.TemporaryDirectory() as td:
    base=Path(td)
    p=Progress(base/'state')
    with p.locked():
        for name,body,kind,returncode in [
                ('empty','os._exit(17)','process_exit',17),
                ('signal','os.kill(os.getpid(), signal.SIGTERM)','process_exit',-signal.SIGTERM),
                ('timeout',"faulthandler.register(signal.SIGUSR1,all_threads=True)\nprint('R007B_PHASE=stack_dump_ready',flush=True)\nprint(conf['key'],conf['admin_token'],flush=True)\ntime.sleep(100)",'deadline',None),
                ('bad',"ready['role']='A'\n(live/'READY.json').write_text(json.dumps(ready))\ntime.sleep(99)",'invalid_ready',None)]:
            folder=base/name
            folder.mkdir()
            try:
                launch(folder,body)
                raise AssertionError('accepted '+name)
            except WorkerStartError as e:
                d=e.detail
                assert d['reason']==kind and d['returncode_before_cleanup']==returncode and d['pid'],d
                assert d['returncode_after_cleanup'] is not None
                if name=='empty':
                    assert d['log_tail']=='' and d['phase']=='before_python'
                if name=='signal':
                    assert d['signal']=='SIGTERM'
                if name=='timeout':
                    assert 'stub.py' in d['log_tail'] and '[redacted]' in d['log_tail'] and d['phase']=='stack_dump_ready'
        f=base/'partial'
        f.mkdir()
        d=launch(f,"(live/'READY.json').write_text('{')\ntime.sleep(.12)\n(live/'READY.json').write_text(json.dumps(ready))\ntime.sleep(99)")
        assert d['role']=='B'
        f=base/'retry'
        f.mkdir()
        body="""if not (live.parent/'START_FAILED_B_1').exists():
    (live/'stale.sqlite').write_text('old')
    os._exit(21)
assert not (live/'stale.sqlite').exists()
(live/'READY.json').write_text(json.dumps(ready))
time.sleep(99)
"""
        assert launch(f,body,attempts=2)['role']=='B'

        # Transport uses the numeric bind address without reverse name resolution.
        from http.server import BaseHTTPRequestHandler
        with patch.object(socket,'getfqdn',side_effect=AssertionError('lookup')):
            with LocalHTTPServer(('127.0.0.1',0),BaseHTTPRequestHandler) as server:
                assert server.server_name=='127.0.0.1' and server.server_port>0

        # At a startup fault discard earlier arms; expose the discarded attempts without mixing them.
        a=('R006','R007','INDEX')
        expected={k:{'semantics_sha256':'actual','trace_sha256':'abc'} for k in a}
        codes={k:k for k in a}
        calls=[]
        def run_arm(base,code,q,num,arm,*rest):
            calls.append(arm)
            if len(calls)==2:
                raise WorkerStartError(dict(role='B',phase='before_python',pid=111,reason='process_exit',elapsed_s=.02,message='fixture',returncode_before_cleanup=42))
            return dict(block=num,arm=arm,evidence='actual',trace_sha256='abc',ns=dict(total=20+len(calls),through_training=8,after_training=12+len(calls),unpack=1,index=1))
        with patch('times_r007.measure_arm',side_effect=run_arm):
            block=collect_block(p,f,codes,'pickup',1,None,None,None,expected)
        assert calls==['R006','R007','R006','R007','INDEX'] and block['runs'][0]['ns']['total']==23
        attempts=p.attempt_counts({block['id']})
        assert len(attempts)==1 and attempts[0]['status']=='startup_failed' and attempts[0]['audited_arms']==1
        # Broken seal cannot be resumed as measured evidence.
        bfile=p.root/'blocks/pickup-1.json'
        data=json.loads(bfile.read_text())
        data['payload']['data']['runs'][0]['ns']['total']=1
        bfile.write_text(json.dumps(data))
        assert p.load('blocks','pickup-1',lambda b:None) is None
        assert len(list((p.root/'damaged').glob('*.json')))==1
        counts=[]
        def fail(*args):
            counts.append(1)
            raise WorkerStartError(dict(role='B',phase='before_python',pid=111,reason='process_exit',elapsed_s=.02,message='fixture',returncode_before_cleanup=42))
        with patch('times_r007.measure_arm',side_effect=fail):
            try:
                collect_block(p,f,codes,'pickup',2,None,None,None,expected)
                raise AssertionError()
            except WorkerStartError as e:
                assert len(counts)==2 and not (p.root/'blocks/pickup-2.json').exists()
                path=p.diagnostic(base,e)
        with ZipFile(path) as z:
            assert not z.testzip() and len([x for x in z.namelist() if x.startswith('starts/')])==5
            raw=b''.join(z.read(n) for n in z.namelist())
            assert cfg['key'].encode() not in raw and cfg['admin_token'].encode() not in raw
        with patch('times_r007.measure_arm',side_effect=ValueError('bad observed effect')) as op:
            try:
                collect_block(p,f,codes,'pickup',3,None,None,None,expected)
                raise AssertionError()
            except ValueError:
                assert op.call_count==1
print('PASS: exit/17, SIGTERM, actual hung process + stack + redaction, wrong READY, partial ready, recovery with fresh database, numeric loopback, full block retry, corrupt checkpoint rejection, two failures give diagnostic, semantic error never retried.')
