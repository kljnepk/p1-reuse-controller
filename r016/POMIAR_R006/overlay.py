"""Build the benchmark-specific worker binding while preserving the shipped R005 tree."""
import hashlib
from pathlib import Path
import shutil

HERE=Path(__file__).resolve().parent
def replace_once(s,old,new):
    if s.count(old)!=1:
        raise ValueError('unexpected source for binding')
    return s.replace(old,new,1)

def materialize(base,dest):
    shutil.copytree(base,dest,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()
    worker=dest/'SERVICE_C71.py'
    old_worker=sha(worker)
    module=dest/'GTFS_R006.py'
    shutil.copyfile(HERE/module.name,module)
    old=" if job.get('profile')=='file_read_R005':"
    new=""" if job.get('profile')=='gtfs_R006':
  require(hashlib.sha256(Path(__file__).with_name('GTFS_R006.py').read_bytes()).hexdigest()=='ADAPTER_SHA','R006_GTFS_WORKER_PIN')
  from GTFS_R006 import ScheduleStages
  stages=ScheduleStages(job)
 elif job.get('profile')=='file_read_R005':""".replace('ADAPTER_SHA',sha(module))
    worker.write_text(replace_once(worker.read_text(),old,new))
    binding=dest/'RUNTIME_C81.py'
    binding.write_text(replace_once(binding.read_text(),old_worker,sha(worker)))
    # Both arms may wait for the very first real index construction on a slower disk.
    transport=dest/'RUNTIME_C71.py'
    transport.write_text(replace_once(transport.read_text(),'timeout=20)','timeout=300)'))
    return {p.name:sha(p) for p in (module,worker,binding,transport)}
