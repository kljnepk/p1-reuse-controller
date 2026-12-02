"""Run public profiles in separate processes and retain fresh summaries and diagnostics."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
REPO=HERE.parent
FAST=('unit','demo','quickstart','classes','values','files')
ALL=(*FAST,'r016','r017','sql','policy','parser','git','gtfs')


def run(name, folder):
    if name=='unit':
        command=['-I','-B','-S','-m','unittest','discover','-s','tests/r016','-v']
    elif name=='demo':
        command=['-B','-m','unittest','discover','-s','tests','-p','test_controller.py','-v']
    else:
        command=['-I','-B','-S',str(HERE/'science.py'),name,'--work',str(folder/name)]
    started=time.monotonic()
    env={k:v for k,v in os.environ.items() if not k.startswith(('PYTHON','P1_'))}
    env.update(PYTHONDONTWRITEBYTECODE='1',LC_ALL='C')
    log=folder/(name+'.log')
    with log.open('wb') as stream:
        result=subprocess.run([sys.executable,*command],cwd=REPO,stdout=stream,stderr=subprocess.STDOUT,env=env)
    row={'exit':result.returncode,'seconds':round(time.monotonic()-started,2)}
    summary=folder/name/'summary.json'
    if result.returncode==0 and name not in ('unit','demo'):
        row['summary_sha256']=hashlib.sha256(summary.read_bytes()).hexdigest()
    print(f'{name}: exit {result.returncode}, {row["seconds"]} s',flush=True)
    if result.returncode:
        print(log.read_text(errors='replace')[-1600:],flush=True)
    return row


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work',type=Path,required=True)
    group=p.add_mutually_exclusive_group()
    group.add_argument('--suite',choices=('fast','all'),default='fast')
    group.add_argument('--profiles',nargs='+',choices=ALL)
    p.add_argument('--jobs',type=int,choices=range(1,5),default=1)
    args=p.parse_args()
    names=args.profiles or (ALL if args.suite=='all' else FAST)
    if len(set(names))!=len(names):
        p.error('Choose each profile once')
    folder=args.work.resolve()
    if folder.is_relative_to(REPO) or folder.exists():
        p.error('Choose a new results directory outside the checkout')
    folder.mkdir(parents=True,mode=0o700)
    env={'system':platform.system(),'architecture':platform.machine(),'python':platform.python_version(),'sqlite':sqlite3.sqlite_version}
    info={'environment':env,'started_utc':datetime.now(timezone.utc).isoformat(),'results':{}}
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        tasks={executor.submit(run,n,folder):n for n in names}
        for future in as_completed(tasks):
            name=tasks[future]
            info['results'][name]=future.result()
            temp=folder/'receipt.tmp'
            temp.write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
            temp.replace(folder/'receipt.json')
    if {'sql','policy'} <= set(names) and all(info['results'][n]['exit']==0 for n in ('sql','policy')):
        with (folder/'r018-joint.log').open('wb') as log:
            check=subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'r018_check.py'),
                                  str(folder/'sql'),str(folder/'policy')],stdout=log,stderr=subprocess.STDOUT)
        info['results']['r018-joint']={'exit':check.returncode}
        temp=folder/'receipt.tmp'
        temp.write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
        temp.replace(folder/'receipt.json')
    sys.exit(int(any(row['exit']!=0 for row in info['results'].values())))

