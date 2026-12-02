"""Fixed input stream; the parser outcomes are unavailable to the controller."""
from itertools import product
from math import prod
from pathlib import Path
import hashlib,json,sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parent;CODE=ROOT/'KOD'
E=ROOT/'POMIARY/WARTOSC_R013';SOURCE=ROOT/'RDZEN_R004/vendor/argparse_cpython.py'
SPEC_SHA='8521cd482841f9763a6c971766ad87660451e7057bf5ad182f8ccbfe19f62f7c'
sys.path[:0]=[str(CODE),str(ROOT/'CI_GIT'),str(ROOT/'RDZEN_R004')]
from study_design import encoded,digest
from uruchom import save,sql,invoke
from run_ci import workers
from VALUE_R013 import KIND,application_id

def check(v,msg):
    if not v:
        raise ValueError('R013 '+msg)

raw=(E/'PROTOKOL.json').read_bytes();check(digest(raw)==SPEC_SHA,'protokół')
SPEC=json.loads(raw);check(digest(SOURCE.read_bytes())==SPEC['parser'],'parser')

def q(mag,negative=0,separate=0,exponent=0,zeros=1,alias=0,enabled=1):
    return dict(number=dict(magnitude=mag,negative=negative,exponent=exponent,zeros=zeros),
                cli=dict(alias=alias,separate=separate),client=dict(enabled=enabled))

def profile(name):
    main='liczba' if name.startswith('wyjatek') else name
    panel=SPEC['panels'][main];mags=panel['magnitudes'];first=mags[0];source_id='original/R013/'+name
    numeric=main=='liczba'
    e1=q(first) if numeric else q(first,1,1,1)
    train=q(mags[1],1) if numeric else q(first)
    negative=q(mags[1],enabled=0)
    active={'number.magnitude','number.negative'} if numeric else {'cli.separate','number.negative','number.exponent'}
    active.add('number.zeros')
    entries=[]
    for path,role,values in [('cli.alias','A',[0,1]),('cli.separate','B',[0,1]),('number.exponent','B',[0,1]),
                             ('number.negative','A',[0,1]),('number.magnitude','A',mags),('number.zeros','B',[1,2,3,4,5]),
                             ('client.enabled','A',[0,1])]:
        entries.append(dict(path=path,values=values,role=role,representative_fixed=path not in active,
                            multiplier=2 if role=='A' else 3,offset=1 if role=='A' else -1))
    schema=dict(schema_id='P1_VALUE_R013_'+name,context=digest((SPEC_SHA+name).encode()),fields=entries,
                g1=dict(terms=[dict(field='client.enabled',coefficient=1)],value=1),
                point_budget=prod(len(f['values']) for f in entries),certificate_region='unanimous_cells_v1',
                validation_sampling=dict(kind='bracketed_axis_v1',axis='number.zeros',calibration=[1,5]),
                result_contract=dict(kind=KIND,source_id=source_id,application_sha256=application_id(job(name)),audit_every=1 if name=='wyjatek_kazdy' else panel['audit_every']))
    if name!='wyjatek_przed_wydaniem':
        schema['result_contract']['delivery']='sampled'
    cfg=dict(profile='SCHEMA_LIFECYCLE_C71',hypothesis_mode='ACTIVE',schema=schema,source_id=source_id,e1=e1,
             seed_negative=negative,max_subset_budget=15,max_linear_terms=4,linear_coefficients=[-2,-1,1,2],
             linear_search_budget=20000000,candidate_budget=2048,max_adaptive_queries=64)
    held=[]
    for z in (2,3,4):
        if numeric:
            for m,sign in product(mags,(0,1)):
                held.append((f'z{z}-m{m}-n{sign}','nowe',q(m,sign,zeros=z)))
        else:
            for sep,sign,exp in product((0,1),repeat=3):
                held.append((f'z{z}-s{sep}-n{sign}-e{exp}','nowe',q(first,sign,sep,exp,z)))
    held.extend([('inny_zakres','poza',q(first,0 if numeric else 1,0 if numeric else 1,0 if numeric else 1,zeros=2,alias=1)),
                 ('poza_g1','poza',q(first,zeros=4,alias=1,enabled=0))])
    return cfg,train,held

def job(name):
    args=dict(profile='parser_value_R013',source=str(SOURCE))
    if name.startswith('wyjatek'):
        literal='40.00' if name=='wyjatek' else '40.000'
        args.update(control_literal=literal,control_on='declared_exception')
    return args
