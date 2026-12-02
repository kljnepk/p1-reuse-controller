"""A serial matched timing block with fresh storage and workers for each arm."""
import argparse
from pathlib import Path
import sys
import tempfile
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
from plan_r015 import PLAN,METHODS,WORLDS,check,laboratory,save,stamp
from measure_r015 import run_arm
from audit_r015 import analyze

def block(code,pin,world,index):
    order=PLAN['orders'][index];arms={}
    for method in order:
        with tempfile.TemporaryDirectory(prefix='p1-r015-ramie-') as work:
            data=run_arm(code,pin,Path(work),world,method)
        metrics=analyze(data,pin)
        arms[method]=dict(metrics=metrics,time=data['time'],evidence=data,evidence_sha256=stamp(data))
        print(f"R015 {world} {index+1}/4 {method} parser={metrics['target']} bledne_koncowe={metrics['wrong_final']} czas={data['time']['total_ns']/1e9:.3f} s",flush=True)
    return dict(world=world,block=index,order=order,arms=arms)

def check_block(record,world,index,pin):
    check((record['world'],record['block'],record['order'])==(world,index,PLAN['orders'][index]) and set(record['arms'])==set(METHODS),'blok czasu')
    for method,arm in record['arms'].items():
        d=arm['evidence']
        check((d['world'],d['method'],d['variant'])==(world,method,'fixed') and arm['evidence_sha256']==stamp(d) and
              arm['time']==d['time'] and arm['metrics']==analyze(d,pin),'ponowny audyt '+world+' '+method)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--katalog',type=Path,required=True);args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r015-stanowisko-') as td:
        code=Path(td)/'KOD';pin=laboratory(code)
        for i in range(PLAN['blocks']):
            for j in range(len(WORLDS)):
                world=WORLDS[(i+j)%len(WORLDS)]
                path=args.katalog/(world+'_'+str(i)+'.json')
                if path.exists():
                    import json
                    check_block(json.loads(path.read_text()),world,i,pin)
                    continue
                result=block(code,pin,world,i);check_block(result,world,i,pin)
                save(path,result)
