"""Check joint endpoints for more than one fixed coordinate in both certificate formats."""
import json,sqlite3,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'KOD')]
from proby import check
from SCHEMA_C70 import Schema
import REPAIR_SCOPE_R009 as scope


def run():
    f=[dict(path=n,values=vs,role='A',multiplier=1,offset=0,representative_fixed=m) for n,vs,m in [
       ('a',[0,1,2],True),('b',[0,1,2],True),('x',[0,1],False),('z',[1],False)]]
    g1={'terms':[{'field':'z','coefficient':1}],'value':1}
    models=[{'kind':'RELATIONAL_LINEAR','op':'<=','g1':g1,'threshold':2,
             'terms':[{'field':'a','coefficient':1},{'field':'x','coefficient':1}]}]
    q=lambda a,b,x:{'a':a,'b':b,'x':x,'z':1}
    data={'source':{'coord':q(0,2,0)},'e2':q(2,0,1),'old_revision':1,'revision':2,
          'models':models,'validations':{'ALLOW':{'coord':q(0,2,0)},'DENY':{'coord':q(2,0,1)}}}
    with sqlite3.connect(':memory:') as db:
        db.executescript('CREATE TABLE l_repairs(data TEXT); CREATE TABLE events(op,domain,payload,prev,digest);')
        db.execute('INSERT INTO l_repairs VALUES(?)',(json.dumps(data),))
        for kind in ('single_box','unanimous_cells_v1'):
            sc=Schema(dict(fields=f,g1=g1,certificate_region=kind,point_budget=18))
            check(scope.paired(db,'REPAIR:1',sc,data),'different joint tuple')
            measured=scope.grid(sc,data,True)
            check(len(measured)==4 and {(k['a'],k['b']) for k in measured}=={(0,2),(2,0)},'no cross-product')
            for lab in data['validations']:
                box=scope.region(sc,data,lab,True)
                check(all((p['a'],p['b']) in {(0,2),(2,0)} and sc.consensus(models,p)==lab for p in sc.box_points(box)),
                      'all authorized points tested jointly')
            child={**data,'old_revision':2,'e2':q(0,2,1)}
            check(not scope.paired(db,'REPAIR:2',sc,child) and scope.inherited_limit(db,'REPAIR:2',sc,child),
                  'descendant cannot reopen third tuple')
            allow=scope.region(sc,child,'ALLOW',True)
            check(all((p['a'],p['b'])==(0,2) for p in sc.box_points(allow)), 'one-slice descendant')
    return {'correlated_fields':2,'tested_joint_slices':2,'checked_regions':['single_box','unanimous_cells_v1'],'descendant_scope':1}
