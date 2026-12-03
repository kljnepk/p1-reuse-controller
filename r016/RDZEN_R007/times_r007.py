"""Paired end-to-end measurement using only complete, independently verified blocks."""
import argparse
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
from time import monotonic, perf_counter_ns

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import (FEED,IMAC_SHA,OLD_HARNESS,PROTOCOL,QUESTIONS,SERIES,check,digest,
                    parent_result,summary,versions,workdir,workers)
from audit import audit,read_source
from progress_r007b import Progress,atomic,block_stamp,checksum,utc,validate_block
from worker_start import WorkerStartError


def compact(record):
    return dict(semantics_sha256=checksum(record),trace_sha256=record['trace_sha256'],
                verified=record['verified'],early=record['early_after_training'],
                wrong=record['wrong_effects'],target_origins=record['origins']['TARGET'])


def measure_arm(base,code,question,number,arm,parent,oracle,inventory):
    label='INDEX' if arm=='INDEX' else 'P1'
    with tempfile.TemporaryDirectory(prefix='arm-',dir=base) as temp:
        work=Path(temp)/'work'
        cfg,job=workdir(work,question)
        check(digest((OLD_HARNESS/'GTFS.zip').read_bytes())==FEED,'same prewarmed feed')
        print('R007B %s, blok %d/6, %s'%(question,number,arm),flush=True)
        start=perf_counter_ns()
        with workers(code,work,cfg['schema'],job,startup_attempts=1):
            cmd=[sys.executable,'-I','-B','-S',str(OLD_HARNESS/'client.py'),str(code),str(work),label,question]
            with (work/'client.log').open('wb') as log:
                finished=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=1800)
            end=perf_counter_ns()
            if finished.returncode:
                raise RuntimeError('client '+str(finished.returncode)+' '+(work/'client.log').read_text(errors='replace')[-2500:])
        first=int((work/'training.ns').read_text())
        record,built,trace=audit(work,label,question,oracle,inventory)
        check(record==parent['semantics'][label] and trace==parent['traces'][label],
              'native R006 full traces, effects and answers '+question+'/'+arm)
        evidence=compact(record)
        ns=dict(total=end-start,through_training=first-start,after_training=end-first,unpack=built['A'],index=built['B'])
        print('R007B %s %.3f s'%(arm,ns['total']/1e9),flush=True)
        return dict(block=number,arm=arm,ns=ns,evidence=evidence['semantics_sha256'],trace_sha256=evidence['trace_sha256'])


def collect_block(progress,base,codes,question,number,parent,oracle,inventory,expected):
    name=question+'-'+str(number)
    validate=lambda block: validate_block(block,question,number,expected)
    saved=progress.load('blocks',name,validate)
    if saved is not None:
        print('R007B_WZNOWIONO_BLOK='+name,flush=True)
        return saved
    for attempt in range(2):
        trial=progress.try_block(question,number)
        start=monotonic()
        try:
            for arm in SERIES[number-1]:
                trial['current_arm']=arm
                progress.phase='%s/%d/%s'%(question,number,arm)
                progress.log_attempt(trial,start)
                trial['runs'].append(measure_arm(base,codes[arm],question,number,arm,parent,oracle,inventory))
                progress.log_attempt(trial,start)
            trial.update(status='complete',current_arm=None,finished_utc=utc())
            validate(trial)
            progress.log_attempt(trial,start)
            progress.save('blocks',name,trial)
            print('R007B_ZAPISANO_BLOK='+name,flush=True)
            return trial
        except (Exception,KeyboardInterrupt) as exc:
            startup=isinstance(exc,WorkerStartError)
            trial.update(status='startup_failed' if startup else 'interrupted' if isinstance(exc,KeyboardInterrupt) else 'failed',
                         error=type(exc).__name__,message=str(exc)[-2000:])
            progress.log_attempt(trial,start)
            if not startup or attempt:
                raise
            print('R007B_POWTORZENIE_CALEGO_BLOKU='+name,flush=True)


def measure(progress):
    native=parent_result()
    oracle,inventory=read_source(OLD_HARNESS/'GTFS.zip')
    check(inventory==native['inventory'],'complete CSV and chosen trips')
    questions={}
    stamps=[]
    with tempfile.TemporaryDirectory(prefix='p1-r007b-') as td:
        base=Path(td)
        codes,codes_binding=versions(base)
        for question in QUESTIONS:
            parent=native['questions'][question]
            expected={a:compact(parent['semantics']['INDEX' if a=='INDEX' else 'P1']) for a in SERIES[0]}
            runs=[]
            for number in range(1,len(SERIES)+1):
                block=collect_block(progress,base,codes,question,number,parent,oracle,inventory,expected)
                stamps.append(block_stamp(block))
                runs.extend(block['runs'])
            questions[question]=dict(runs=runs,evidence=expected,summary=summary(runs))
    return dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version,
                protocol_sha256=checksum(PROTOCOL),parent_imac_sha256=IMAC_SHA,bindings=codes_binding,questions=questions,
                collection=dict(identity=progress.binding,binding=progress.key,session=progress.session,blocks=stamps,
                                previous_blocks=sum(s['session']!=progress.session for s in stamps),
                                excluded_attempts=progress.attempt_counts({s['id'] for s in stamps})))


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--wynik',required=True,type=Path)
    ap.add_argument('--stan',type=Path)
    args=ap.parse_args()
    args.wynik.parent.mkdir(parents=True,exist_ok=True)
    state=Progress(args.stan or args.wynik.parent/(args.wynik.stem+'_stan_R007B'))
    with state.locked():
        atomic(args.wynik,measure(state))
