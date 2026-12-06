"""Run public profiles in separate processes and retain fresh summaries and diagnostics."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
REPO=HERE.parent
FAST=('unit','demo','quickstart','classes','values','files')
ALL=(*FAST,'r016','r017','sql','policy','parser','git','gtfs')


_SECRET_ASSIGNMENT=re.compile(r'''(?i)(["']?(?:authorization|token|password|passwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|controller[_-]?key|dispatch[_-]?key|key)["']?\s*[:=]\s*)(["']?)([^\s,"';]+)(["']?)''')
_BEARER=re.compile(r'(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+')
_GITHUB_TOKEN=re.compile(r'(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b')
_AWS_KEY=re.compile(r'\bAKIA[0-9A-Z]{16}\b')
_URI_CREDENTIALS=re.compile(r'(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@')
_PRIVATE_KEY=re.compile(r'-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----',re.S)


def sanitize_log_text(text):
    text=_BEARER.sub(lambda m:m.group(1)+' [REDACTED]',text)
    text=_SECRET_ASSIGNMENT.sub(lambda m:m.group(1)+m.group(2)+'[REDACTED]'+m.group(4),text)
    text=_GITHUB_TOKEN.sub('[REDACTED_GITHUB_TOKEN]',text)
    text=_AWS_KEY.sub('[REDACTED_AWS_KEY]',text)
    text=_URI_CREDENTIALS.sub(lambda m:m.group(1)+'[REDACTED]@',text)
    return _PRIVATE_KEY.sub('[REDACTED_PRIVATE_KEY]',text)


def run(name, folder, diagnostics=None):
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
    if diagnostics is not None:
        destination=diagnostics/(name+'.log')
        destination.write_text(sanitize_log_text(log.read_text(errors='replace')),encoding='utf-8')
    row={'exit':result.returncode,'seconds':round(time.monotonic()-started,2)}
    summary=folder/name/'summary.json'
    if result.returncode==0 and name not in ('unit','demo'):
        row['summary_sha256']=hashlib.sha256(summary.read_bytes()).hexdigest()
    print(f'{name}: exit {result.returncode}, {row["seconds"]} s',flush=True)
    if result.returncode:
        print(sanitize_log_text(log.read_text(errors='replace')[-1600:]),flush=True)
    return row


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work',type=Path,required=True)
    group=p.add_mutually_exclusive_group()
    group.add_argument('--suite',choices=('fast','all'),default='fast')
    group.add_argument('--profiles',nargs='+',choices=ALL)
    p.add_argument('--jobs',type=int,choices=range(1,5),default=1)
    p.add_argument('--diagnostics-dir',type=Path)
    args=p.parse_args()
    names=args.profiles or (ALL if args.suite=='all' else FAST)
    if len(set(names))!=len(names):
        p.error('Choose each profile once')
    folder=args.work.resolve()
    if folder.is_relative_to(REPO) or folder.exists():
        p.error('Choose a new results directory outside the checkout')
    folder.mkdir(parents=True,mode=0o700)
    diagnostics=args.diagnostics_dir.resolve() if args.diagnostics_dir else None
    if diagnostics is not None:
        if diagnostics.is_relative_to(REPO) or diagnostics.is_relative_to(folder):
            p.error('Choose a diagnostics directory outside the checkout and results directory')
        diagnostics.mkdir(parents=True,mode=0o700,exist_ok=True)
    env={'system':platform.system(),'architecture':platform.machine(),'python':platform.python_version(),'sqlite':sqlite3.sqlite_version}
    info={'environment':env,'started_utc':datetime.now(timezone.utc).isoformat(),'results':{}}
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        tasks={executor.submit(run,n,folder,diagnostics):n for n in names}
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
