"""End-to-end paired timings with a common GTFS index, public contract, and qualified R005 controller."""
import argparse
import json
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from time import perf_counter_ns

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(HERE),str(ROOT/'CI_GIT')]
from protocol import FEED,NATIVE,ORDER,QUESTIONS,canonical,contract,design,digest
from audit import check,read_source,audit,summarize
from overlay import materialize
from diagnose_history import diagnostic
from run_ci import workers

def run(output):
    feed=HERE/'GTFS.zip'
    check(digest(feed.read_bytes())==FEED and digest((ROOT/'POMIARY/RDZEN_R005/IMAC_R005.zip').read_bytes())==NATIVE,'source and parent')
    oracle,inventory=read_source(feed)
    results={}
    with tempfile.TemporaryDirectory(prefix='p1-r006-') as temp:
        base=Path(temp).resolve()
        code=base/'KOD'
        binding=materialize(ROOT/'KOD',code)
        historical=ROOT/'POMIARY/POMIAR_R006/KONTROLER_R006.py'
        check(digest(historical.read_bytes())=='08286d60ff76710d2e186533574ab7c629af90e82f5fb6d18f15904fc160287b','historical R006 controller')
        shutil.copyfile(historical,code/'CONTROLLER_C81.py')
        (code/'RESULT_REVIEW_R007.py').unlink(missing_ok=True)
        for question in QUESTIONS:
            cfg=contract(question)
            runs=[]; semantics={}; traces={}
            for pair,arms in enumerate(ORDER,1):
                for arm in arms:
                    work=base/('%s-%d-%s'%(question,pair,arm))
                    work.mkdir()
                    (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
                    job={'profile':'gtfs_R006','question':question,'feed':str(feed),'folder':str(work/'PRIVATE')}
                    check(digest(feed.read_bytes())==FEED,'same prewarmed archive')
                    print('R006 %s, para %d/4, %s'%(question,pair,arm),flush=True)
                    start=perf_counter_ns()
                    with workers(code,work,cfg['schema'],job):
                        cmd=[sys.executable,'-I','-B','-S',str(HERE/'client.py'),str(code),str(work),arm,question]
                        with (work/'client.log').open('wb') as log:
                            proc=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=1800)
                        stop=perf_counter_ns()
                        if proc.returncode:
                            raise RuntimeError((work/'client.log').read_text()[-2500:])
                    training=int((work/'training.ns').read_text())
                    record,build,trace=audit(work,arm,question,oracle,inventory)
                    if arm in semantics:
                        check(semantics[arm]==record and traces[arm]==trace,'repeatability of results and diagnostics '+arm)
                    else:
                        semantics[arm]=record
                        traces[arm]=trace
                    durations=dict(total=stop-start,through_training=training-start,after_training=stop-training,unpack=build['A'],index=build['B'])
                    runs.append(dict(pair=pair,arm=arm,timing_ns=durations))
                    print('R006 %s %.3f s, %d etykiet, %d blednych skutkow'%(arm,(stop-start)/1e9,record['verified'],len(record['wrong_effects'])),flush=True)
                    shutil.rmtree(work)
            check(semantics['P1']['labels_digest']==semantics['INDEX']['labels_digest'],'matched decisions')
            results[question]=dict(semantics=semantics,traces=traces,runs=runs,summary=summarize(runs))
        history=diagnostic(code,base,feed,oracle,inventory,results['all_stops']['semantics']['P1'])
    result=dict(host=platform.system(),arch=platform.machine(),python=platform.python_version(),sqlite=sqlite3.sqlite_version,
                design_sha256=digest(canonical(design()).encode()),source=FEED,parent_native_sha256=NATIVE,
                bindings=binding,inventory=inventory,questions=results,history_diagnostic=history)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
    print('R006_POMIAR=ZAKONCZONY',flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--wynik',required=True,type=Path)
    run(ap.parse_args().wynik)
