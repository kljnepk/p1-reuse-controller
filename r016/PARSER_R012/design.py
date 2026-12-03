"""Public, frozen experiment inputs and an adapter for numeric literals."""
from hashlib import sha256
from itertools import product
import importlib.util
import json
from math import prod
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PARENT = ROOT/'KOD'
EVIDENCE = ROOT/'POMIARY/PARSER_R012'
SOURCE = ROOT/'RDZEN_R004/vendor/argparse_cpython.py'
SPEC_SHA = '251938ee288a5aca4cb051ef2d18b4490756f40b85586cb3e04a5d9a4a706138'
sys.path[:0] = [str(ROOT/'RDZEN_R004'), str(PARENT), str(ROOT/'CI_GIT')]
from study_design import FIELDS, coord, contract, digest, encoded

def must(value, message):
    if not value:
        raise ValueError('R012 '+message)

raw = (EVIDENCE/'PROTOKOL.json').read_bytes()
must(digest(raw)==SPEC_SHA,'protocol digest')
SPEC = json.loads(raw)
must(digest(SOURCE.read_bytes())==SPEC['parser_sha256'] and list(FIELDS)==SPEC['delta_fields'],'parser and interventions')
PANELS = tuple(SPEC['panels'])
PATTERNS = tuple(product((0,1), repeat=len(FIELDS)))

def point(bits, magnitude, spelling, present=1):
    return coord(*bits, spelling=spelling, sample=magnitude, present=present)

def bits_of(q):
    return tuple(q[root][field] for root,field in (f.split('.') for f in FIELDS))

def inputs(name):
    panel=SPEC['panels'][name]
    low,high=panel['calibration']
    spelling=panel['spelling']
    cfg=contract('relation')
    cfg.update(source_id='original/R012/'+name+'/E1', e1=point(PATTERNS[0],low,spelling),
               seed_negative=point(PATTERNS[0],low,spelling,0))
    schema=cfg['schema']
    schema.update(schema_id='ARGPARSE_R012_'+name, context=digest((SPEC_SHA+name).encode()),
                  validation_sampling=dict(kind='bracketed_axis_v1',axis='data.sample',calibration=[low,high]))
    for item in schema['fields']:
        if item['path']=='data.sample':
            item.update(values=sorted([low,high,*panel['interior'],panel['alternative']]),representative_fixed=False)
        elif item['path']=='number.spelling':
            item['values']=[0,1]
    schema['point_budget']=prod(len(f['values']) for f in schema['fields'])
    train=point(PATTERNS[-1],low,spelling)
    held=[]
    for group,values,form in [('w_zakresie',panel['interior'],spelling),('inna_pisownia',[panel['alternative']],1-spelling)]:
        for magnitude in values:
            for bits in PATTERNS:
                rid='test-%d-%s' % (magnitude,''.join(map(str,bits)))
                held.append((rid,group,point(bits,magnitude,form)))
    return cfg,train,held

def one(text,old,new):
    must(text.count(old)==1,'binding marker '+old[:70])
    return text.replace(old,new)

def make_code(dest):
    shutil.copytree(PARENT,dest,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    domain,worker,adapter=(dest/n for n in ('ARGPARSE_DOMAIN.py','SERVICE_C71.py','RUNTIME_C81.py'))
    old_domain=digest(domain.read_bytes())
    old_worker=digest(worker.read_bytes())
    text=domain.read_text()
    start=text.index('SPELLINGS = (')
    end=text.index('\n\n\ndef check',start)
    table={}
    for cfg in SPEC['panels'].values():
        for n in [*cfg['calibration'],*cfg['interior'],cfg['alternative']]:
            s=str(n)
            grouped='_'.join(s)
            table[n]=((s+'.0',s+'e0',grouped+'.0',grouped+'e0'),float(n))
    text=text[:start]+'SPELLINGS = '+repr(dict(sorted(table.items())))+text[end:]
    text=one(text,'        self.source_bytes = None',
             '        self.deployment = Path(config["budget_switch"])\n'
             '        self.used = 0\n        self.source_bytes = None')
    limits=SPEC['budget']
    text=one(text,'        check(artifact == self.prepare(),',
             f'        limit = {limits["whole_panel"]} if self.deployment.is_file() else {limits["training"]}\n'
             '        check(self.used < limit, "physical target budget exceeded")\n        self.used += 1\n'
             '        check(artifact == self.prepare(),')
    domain.write_text(text)
    worker.write_text(one(worker.read_text(),old_domain,digest(domain.read_bytes())))
    adapter.write_text(one(adapter.read_text(),old_worker,digest(worker.read_bytes())))
    return {p.name:digest(p.read_bytes()) for p in [domain,worker,adapter]}

def load_file(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def worker_job(switch):
    return dict(source=str(SOURCE),budget_switch=str(switch))

def reference_argv(q):
    """Independent token construction; also used to audit membership without consulting a label."""
    alias,separate,exponent,negative=bits_of(q)
    name=('-a' if alias else '--Value')
    if not q['input']['present']:
        return [name]
    tens,units=divmod(q['data']['sample'],10)
    spacer='_' if q['number']['spelling'] else ''
    token=('-' if negative else '')+f'{tens}{spacer}{units}'+('e0' if exponent else '.0')
    return [name,token] if separate else [f'{name}={token}']

def oracle(module,q):
    parser=module.ArgumentParser(prog='independent',add_help=False,allow_abbrev=False,exit_on_error=False)
    parser.add_argument('--Value','-a',type=float,required=True,dest='measured')
    argv=reference_argv(q)
    try:
        number=parser.parse_args(argv).measured
    except module.ArgumentError as err:
        must(err.message=='expected one argument','independent parser failure '+str(err))
        return dict(argv=argv,label='DENY',parsed=None,error=err.message)
    expected=q['data']['sample']*(-1 if q['number']['negative'] else 1)
    must(number==expected,'independent numeric value')
    return dict(argv=argv,label='ALLOW',parsed=number,error=None)
