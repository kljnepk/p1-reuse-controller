"""Run the original R2 assertions with a corrected, source-pinned test fixture."""
import os,sys,runpy,hashlib
from pathlib import Path
from math import prod
root=Path(sys.argv[1]).resolve();test=Path(sys.argv[2]).resolve()
def require(ok, message):
    if not ok:
        raise ValueError(message)
require(hashlib.sha256((root/'r016/KLASY_R014/gates_r014.py').read_bytes()).hexdigest() ==
        'f1d016c995be6580976ba9dcd6cc76da3728f209bddd9ffa5f2cf9e413b49755', 'fixture hash mismatch')
require(hashlib.sha256(test.read_bytes()).hexdigest() ==
        '7ba8446b8a8c99c7816df9164bc44c73dcec294d6fc03b2efec84f7639921003', 'original test hash mismatch')
os.environ['R016_AUTH_R2_ROOT']=str(root)
sys.path[:0]=[str(root/'r016/KLASY_R014'),str(root/'r016/KOD')]
import gates_r014 as g
source=Path(g.__file__).read_text(encoding='utf-8');original_case=g.case
old="neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=5))['result']"
new="neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=6))['result']"
require(source.count(old)==1, 'unexpected fixture source')
ns={'__name__':'fixture_gate','__file__':g.__file__}
exec(compile(source.replace(old,new),str(g.__file__)+'#fixture-only','exec'),ns)
def widened(name):
 cfg,job,data=original_case(name); schema=cfg['schema'];axis=next(f for f in schema['fields'] if f['path']=='number.zeros')
 require(axis['values']==[1,2,3,4,5] and schema['validation_sampling']['calibration']==[1,5], 'unexpected fixture domain')
 axis['values']=list(range(1,8));schema['validation_sampling']['calibration']=[1,7]
 schema['point_budget']=prod(len(f['values']) for f in schema['fields'])
 schema['context']=hashlib.sha256((schema['context']+':r2-independent-test-fixture-1-7').encode()).hexdigest()
 return cfg,job,data
ns['case']=widened;g.shared=ns['shared']
sys.argv=[str(test)]
runpy.run_path(str(test),run_name='__main__')
