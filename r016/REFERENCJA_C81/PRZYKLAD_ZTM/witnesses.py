"""Targeted checkpoint and context cases. These cases do not enter the 99-query score."""
import argparse
import contextlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from experiment import workers, run_controller, rpc, must
from design import HERE, contract, requests, save, js

def execute(code,root,case):
    work=root/case;work.mkdir(parents=True,exist_ok=False)
    snap=json.loads((HERE/'SNAPSHOT.json').read_text())
    spec=contract('CONSENSUS',snap)
    save(work/'PUBLIC_CONTRACT.json',spec)
    def enqueue(row):
        with contextlib.closing(sqlite3.connect(work/'MACHINE.sqlite',isolation_level=None)) as c:
            c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(row['id'],js(row['coord'])))
    with workers(code,work,spec['schema'],snap) as (ready,tokens):
        run_controller(code,work,'init')
        r1,r2=requests()[:2]
        enqueue(r1);run_controller(code,work,r1['id'])
        if case in ('EARLIER_CP','NO_CP'):
            changed=('B',) if case=='EARLIER_CP' else ('A','B')
            for role in changed:
                must(rpc(ready[role],'/advance',{'token':tokens[role]})=={'old':1,'new':2},'transition')
        enqueue(r2)
        if case=='NEW_DAY_DURING_REPAIR':
            flag=work/'FAULT_SUBSET_DURABLE.json'
            args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work),'--fault','SUBSET_DURABLE']
            with (work/'fault.log').open('xb') as sink:
                proc=subprocess.Popen(args,stdout=sink,stderr=subprocess.STDOUT)
                try:
                    end=time.monotonic()+45
                    while not flag.is_file():
                        must(proc.poll() is None and time.monotonic()<end,'checkpoint fault marker')
                        time.sleep(.025)
                    must(json.loads(flag.read_text())['pid']==proc.pid,'own controller')
                    proc.kill()
                    rc=proc.wait(timeout=10)
                    must(rc==-9,'actual process restart')
                    save(work/'RESTART.json',{'pid':proc.pid,'returncode':rc,'marker':json.loads(flag.read_text())})
                finally:
                    if proc.poll() is None:proc.kill();proc.wait()
            must(rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})=={'old':1,'new':2},'calendar switch')
        run_controller(code,work,r2['id'])
    with contextlib.closing(sqlite3.connect(work/'MACHINE.sqlite')) as c:
        phases=[json.loads(r[0])['stage'] for r in c.execute('SELECT body FROM c70_replays')]
        reasons=[json.loads(r[0])['reason'] for r in c.execute('SELECT body FROM c77_checkpoint_refusals')]
        results=[{'stage':s,'reason':json.loads(d).get('off_reason'),'hypotheses':len(json.loads(d).get('models',[]))} for s,d in c.execute('SELECT stage,data FROM l_repairs')]
        out={'case':case,'replay_stages':phases,'explicit_refusals':reasons,'repairs':results,'joint_child_certificates':c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND revision>1").fetchone()[0],
             'verified_results':c.execute('SELECT count(*) FROM c76_results').fetchone()[0],'real_controller_kills':int(case=='NEW_DAY_DURING_REPAIR')}
    must(out['verified_results']==2,'incomplete results')
    if case=='EARLIER_CP':must(phases==[1,1,1],'earlier checkpoint')
    elif case=='NO_CP':must(not phases and reasons==['NO_LEGAL_ORIGINAL_CHECKPOINT'],'no legal checkpoint must refuse')
    else:must(results[0]['reason']=='VALIDATION_CONTEXT_CHANGED' and not out['joint_child_certificates'],'new timetable must refuse old validation')
    save(work/'WITNESS.json',out)
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('code',type=Path)
    p.add_argument('root',type=Path)
    a=p.parse_args()
    res=[execute(a.code.resolve(),a.root.resolve(),s) for s in ('EARLIER_CP','NO_CP','NEW_DAY_DURING_REPAIR')]
    save(a.root/'WITNESSES.json',res)
    print(json.dumps(res),flush=True)
