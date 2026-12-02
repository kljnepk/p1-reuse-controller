"""Fixed shared parser and an independently executable stream for both local classes."""
from itertools import product
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parent;CODE=ROOT/'KOD';E=ROOT/'POMIARY/KLASY_R014'
sys.path[:0]=[str(CODE),str(ROOT/'WARTOSC_R013'),str(ROOT/'CI_GIT'),str(ROOT/'RDZEN_R004')]
from LOCAL_CLASSES_R014 import KEY,PROFILE
from study_design import encoded,digest
from uruchom import save,sql
from run_ci import workers
from VALUE_R013 import KIND,application_id
from math import prod
SPEC_SHA='b1f8ace521198eea898a059f085ccddc16ef6972471361afae7b197ae54c68bf'
SOURCE=ROOT/'RDZEN_R004/vendor/argparse_cpython.py'
def check(ok,msg):
    if not ok:
        raise ValueError('R014 '+msg)
raw=(E/'PROTOKOL.json').read_bytes();check(digest(raw)==SPEC_SHA,'protokół');SPEC=json.loads(raw)
def q(mag,alias,sign=0,zeros=1,enabled=1,sep=0,exp=0):
    return dict(number=dict(magnitude=mag,negative=sign,exponent=exp,zeros=zeros),cli=dict(alias=alias,separate=sep),
                client=dict(enabled=enabled))
def case(name):
    data=SPEC['ordinary' if name=='before' else name];mags=data['magnitudes'];names=data['classes']
    job=dict(profile='parser_value_R013',source=str(SOURCE),control_literal=data['exception'],control_on='declared_exception')
    rule=dict(kind=KIND,source_id='original/target/E1',application_sha256=application_id(job),audit_every=1)
    if name!='before':
        rule['delivery']='sampled'
    fields=[]
    for path,role,values in [('cli.alias','A',[0,1]),('cli.separate','B',[0,1]),('number.exponent','B',[0,1]),
                             ('number.negative','A',[0,1]),('number.magnitude','A',mags),('number.zeros','B',[1,2,3,4,5]),
                             ('client.enabled','A',[0,1])]:
        fields.append(dict(path=path,values=values,role=role,representative_fixed=path not in ('number.magnitude','number.negative','number.zeros'),
                           certificate_requires_validated_value=path=='cli.alias',multiplier=2 if role=='A' else 3,offset=1 if role=='A' else -1))
    schema=dict(schema_id='P1_CLASSES_R014',context=digest((SPEC_SHA+name).encode()),fields=fields,
                g1=dict(terms=[dict(field='client.enabled',coefficient=1)],value=1),point_budget=prod(len(f['values']) for f in fields),
                certificate_region='unanimous_cells_v1',validation_sampling=dict(kind='bracketed_axis_v1',axis='number.zeros',calibration=[1,5]),
                result_contract=rule,**{KEY:dict(field='cli.alias',classes=[dict(id=n,value=i) for i,n in enumerate(names)])})
    cfg=dict(profile=PROFILE,hypothesis_mode='ACTIVE',schema=schema,sources={
        n:dict(e1=q(data['first_values'][i],i),seed_negative=q(mags[1],i,enabled=0)) for i,n in enumerate(names)},
        max_subset_budget=15,max_linear_terms=4,linear_coefficients=[-2,-1,1,2],linear_search_budget=20000000,candidate_budget=2048,
        max_adaptive_queries=64)
    return cfg,job,data
