"""Run the frozen R006 worker with atomic READY publication at process launch."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


_WORKER_WRAPPER = """
import runpy, sys
from pathlib import Path
service=Path(sys.argv[1]).resolve()
worker_args=sys.argv[2:]
work=Path(worker_args[worker_args.index('--work')+1]).resolve()
original=Path.write_text
def atomic_ready_write(self,data,*args,**kwargs):
    if self.resolve()==work/'READY.json':
        temporary=work/'READY.json.tmp'
        if temporary.exists():
            temporary.unlink()
        written=original(temporary,data,*args,**kwargs)
        temporary.replace(self)
        return written
    return original(self,data,*args,**kwargs)
Path.write_text=atomic_ready_write
sys.path.insert(0,str(service.parent))
sys.argv=[str(service),*worker_args]
runpy.run_path(str(service),run_name='__main__')
"""

_MEASURE_WRAPPER = """
import runpy, subprocess, sys
from pathlib import Path
worker_wrapper=__WORKER_WRAPPER__
original_popen=subprocess.Popen
def intercept_service_start(args,*positional,**kwargs):
    if (isinstance(args,(list,tuple)) and len(args)>4 and args[1:4]==['-I','-B','-S']
            and Path(args[4]).name=='SERVICE_C71.py'):
        args=list(args)
        service=args[4]
        args[4:5]=['-c',worker_wrapper,service]
    return original_popen(args,*positional,**kwargs)
subprocess.Popen=intercept_service_start
measure=Path(sys.argv[1]).resolve()
sys.argv=[str(measure),*sys.argv[2:]]
runpy.run_path(str(measure),run_name='__main__')
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def launcher_sources():
    measure_wrapper=_MEASURE_WRAPPER.replace('__WORKER_WRAPPER__',repr(_WORKER_WRAPPER))
    return measure_wrapper,_WORKER_WRAPPER


def verify_r006_runtime_sources(repository, tree):
    repository=Path(repository).resolve()
    tree=Path(tree).resolve()
    manifest_path=repository/'provenance/r006-profile.json'
    manifest_bytes=manifest_path.read_bytes()
    profile=json.loads(manifest_bytes)
    rows=profile.get('files',{})
    required=('KOD/SERVICE_C71.py','KOD/RUNTIME_C81.py','CI_GIT/run_ci.py','POMIAR_R006/measure.py')
    actual={}
    for relative in required:
        row=rows.get(relative)
        if not row:
            raise ValueError('R006 provenance entry is missing: '+relative)
        source=tree/relative
        if not source.resolve().is_relative_to(tree):
            raise ValueError('R006 source path escapes materialized tree: '+relative)
        digest=_sha(source.read_bytes())
        if digest!=row['sha256']:
            raise ValueError('R006 source differs from pinned profile: '+relative)
        actual[relative]={'from':row['from'],'sha256':digest}
    service_sha=actual['KOD/SERVICE_C71.py']['sha256']
    runtime=(tree/'KOD/RUNTIME_C81.py').read_text(encoding='utf-8')
    pins=re.findall(r"(?m)^SERVICE_PIN = '([0-9a-f]{64})'$",runtime)
    if pins!=[service_sha]:
        raise ValueError('R006 runtime service pin does not match the pinned worker')
    return {
        'profile_manifest_sha256':_sha(manifest_bytes),
        'verified_files':actual,
        'runtime_service_pin_matches':True,
    }


def run_measure_with_atomic_ready(repository, tree, measure, output):
    identity=verify_r006_runtime_sources(repository,tree)
    measure_wrapper,worker_wrapper=launcher_sources()
    command=[sys.executable,'-I','-B','-S','-c',measure_wrapper,str(Path(measure).resolve()),
             '--wynik',str(Path(output).resolve())]
    subprocess.run(command,check=True)
    return {
        **identity,
        'measure_wrapper_sha256':_sha(measure_wrapper.encode('utf-8')),
        'worker_wrapper_sha256':_sha(worker_wrapper.encode('utf-8')),
        'runtime_behavior':'intercept only SERVICE_C71.py launch; atomically replace the exact work/READY.json path after writing a same-directory temporary file',
        'historical_source_files_modified':False,
    }
