"""Control: execute the identical 15 probes from scratch and from the available checkpoint."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CODE = HERE.parent/'KOD'


def compare(work, original, spec, source):
    from run_ci import workers
    from uruchom import invoke, save
    trials = [q for mode,q,label in original if mode=='DELTA_SUBSET']
    expected = [lab for mode,q,lab in original if mode=='DELTA_SUBSET']
    def ledger(folder):
        with closing(sqlite3.connect((folder/'PHYSICAL.sqlite').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            return {path:n for path,n in db.execute('select path,count(*) from wire group by path')}
    arms = {}
    for mode in ('FULL','DELTA_SUBSET'):
        temp = work/('same_probes_'+mode)
        temp.mkdir()
        save(temp/'PUBLIC_CONTRACT.json',spec)
        save(temp/'inputs.json',trials)
        with workers(CODE,temp,spec['schema'],{'source':str(source)}):
            invoke(CODE,temp,'setup')
            before = {r:ledger(temp/('LIVE_'+r)) for r in ('A','B','TARGET')}
            proc = subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'wznowienie.py'),str(temp),mode],
                                  capture_output=True,text=True,timeout=180)
            if proc.returncode:
                raise ValueError('checkpoint control: '+proc.stderr[-1400:])
            after = {r:ledger(temp/('LIVE_'+r)) for r in before}
            paths = {r:{k:n-before[r].get(k,0) for k,n in v.items() if n!=before[r].get(k,0)} for r,v in after.items()}
            with closing(sqlite3.connect((temp/'LIVE_TARGET'/'PHYSICAL.sqlite').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                records = [json.loads(t[0]) for t in db.execute("select receipt from origins where id like 'comparison/%' order by seq")]
            if [(a['coord'],a['label']) for a in records]!=list(zip(trials,expected)):
                raise ValueError('checkpoint result mismatch')
            arms[mode] = {'wire':paths,'setup_wire':before,'target':len(records),
                          'upstream_executions':sum(paths[r].get('/origin',0) for r in ('A','B')),
                          'all_http':sum(sum(v.values()) for v in paths.values()),
                          'replay_stages':[r['replay']['stage'] for r in records if 'replay' in r]}
    return arms


if __name__=='__main__':
    sys.path.insert(0,str(CODE))
    from CONTROLLER_C81 import Controller
    work=Path(sys.argv[1])
    mode=sys.argv[2]
    if mode not in ('FULL','DELTA_SUBSET'):
        raise ValueError('unknown comparison')
    points=json.loads((work/'inputs.json').read_text())
    controller=Controller(CODE,work)
    try:
        controller.init()
        for index,point in enumerate(points):
            controller.paid('comparison/'+str(index),point,mode)
    finally:
        controller.close()
