import hashlib,json,os,sys,traceback
from pathlib import Path
from contextlib import contextmanager
from math import prod
root=Path(sys.argv[1]).resolve(); work=Path(sys.argv[2]).resolve(); work.mkdir(exist_ok=False)
sys.path[:0]=[str(root/'r016/KLASY_R014'),str(root/'r016/KOD')]
import gates_r014 as g
original_case=g.case
source=Path(g.__file__).read_text()
old="neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=5))['result']"
new="neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=6))['result']"
assert source.count(old)==1
ns=dict(__name__='diagnostic_gate',__file__=g.__file__)
exec(compile(source.replace(old,new),str(g.__file__)+'#test-fixture-only', 'exec'),ns)
def widened(name):
    cfg,job,data=original_case(name); schema=cfg['schema']
    axis=next(f for f in schema['fields'] if f['path']=='number.zeros')
    assert axis['values']==[1,2,3,4,5] and schema['validation_sampling']['calibration']==[1,5]
    axis['values']=list(range(1,8));schema['validation_sampling']['calibration']=[1,7]
    schema['point_budget']=prod(len(f['values']) for f in schema['fields'])
    schema['context']=hashlib.sha256((schema['context']+':r2-independent-test-fixture-1-7').encode()).hexdigest()
    return cfg,job,data
ns['case']=widened
checks=[];original_check=ns['check']
def check(ok,msg):
    checks.append((bool(ok),str(msg)));print('CHECK',bool(ok),msg,flush=True);return original_check(ok,msg)
ns['check']=check
original_interrupt=ns['interrupted']
@contextmanager
def observed_interrupt(work,scope,fault,args,router=False):
    with original_interrupt(work,scope,fault,args,router=router) as detail:
        print('REACHED',scope,fault,'pid',detail.get('pid'),flush=True)
        yield detail
    print('KILLED',scope,fault,flush=True)
ns['interrupted']=observed_interrupt
try:
    result=ns['shared'](work)
    print('RESULT',json.dumps(result,sort_keys=True),flush=True)
except Exception:
    traceback.print_exc();sys.exit(1)
finally:
    print('CHECKS',len(checks),sum(x[0] for x in checks),flush=True)
