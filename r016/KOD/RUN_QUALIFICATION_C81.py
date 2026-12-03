"""Single current qualification plan, shared by local release and native run."""
import argparse
import subprocess
import sys
from pathlib import Path

PLAN=[
    ('RUN_POLICY_C81.py','POLICY',[]),('AUDIT_POLICY_C81.py','POLICY',[]),
    ('NEGATIVES_POLICY_C81.py','POLICY',[]),('SELFTEST_C81.py','POLICY',[]),
    ('RUN_REGRESSION_C81.py','REGRESSION',[]),('AUDIT_REGRESSION_C81.py','REGRESSION',[]),
    ('NEGATIVES_C76.py','REGRESSION',[]),
    ('RUN_CHECKPOINTS_C81.py','CHECKPOINTS',[]),('AUDIT_CHECKPOINTS_C81.py','CHECKPOINTS',[]),
    ('NEGATIVES_CHECKPOINTS_C81.py','CHECKPOINTS',[]),('SELFTEST_C77.py','CHECKPOINTS',[]),
    ('RUN_LIFECYCLE_C81.py','LIFECYCLE',[]),('AUDIT_LIFECYCLE_C81.py','LIFECYCLE',[]),
    ('SELFTEST_C76.py','LIFECYCLE',[]),('RUN_CONTEXT_C81.py','CONTEXT',[]),('AUDIT_CONTEXT_C81.py','CONTEXT',[]),
    ('AUDIT_INHERITED_C81.py','',[]),
    ('RUN_RECOVERY_C81.py','RECOVERY/CONSENSUS',['--mode','CONSENSUS']),
    ('AUDIT_RECOVERY_C81.py','RECOVERY/CONSENSUS',[]),
    ('RUN_RECOVERY_C81.py','RECOVERY/ACTIVE',['--mode','ACTIVE']),
    ('AUDIT_RECOVERY_C81.py','RECOVERY/ACTIVE',[]),
    ('SELFTEST_RECOVERY_C81.py','RECOVERY',[]),('NEGATIVES_RECOVERY_C81.py','RECOVERY',[]),
    ('AUDIT_QUALIFICATION_C81.py','',[]),
]


def run(code,work,docs):
    code,work,docs=Path(code),Path(work),Path(docs)
    for index,(name,sub,extra) in enumerate(PLAN):
        log=docs/(str(index).zfill(2)+'_'+name+'.log')
        args=[sys.executable,'-I','-B','-S',str(code/name),'--work',str(work/sub)]
        if not name.startswith('SELFTEST_') or name=='SELFTEST_RECOVERY_C81.py':args+=['--code',str(code)]
        args+=extra
        print('C81_STEP='+str(index+1)+'/'+str(len(PLAN))+'_'+name,flush=True)
        with log.open('xb') as output:
            child=subprocess.Popen(args,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            try:rc=child.wait(timeout=7200)
            except BaseException:
                import os,signal
                if child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait()
                raise
        for line in log.read_text(errors='replace').splitlines()[-2:]:print('C81_'+name+'_'+line[:1800],flush=True)
        if rc:raise RuntimeError('STOP_C81_JOB_'+name+'_EXIT_'+str(rc))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in ('code','work','docs'):p.add_argument('--'+name,required=True)
    a=p.parse_args();run(a.code,a.work,a.docs)
