"""Published inputs, fixed decision rules and the isolated physical fixture for the comparison."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
CODE=ROOT/'KOD'
E=ROOT/'POMIARY/POROWNANIE_R015'
sys.path.insert(0,str(ROOT/'KLASY_R014'))
from design import case,q,encoded,SOURCE
from VALUE_R013 import application_id

PROTOCOL_SHA='8ce45b4009d989d6741d982edfe3ed39bd31cd93f445bc6c9b00f299515fb4ca'
PARENT_MANIFEST='1f2da026375dafbcb6d4d242926e450c430fbf7cbb8fb64537dab837f90be301'
PARENT_PACKAGE='8b8a0793a8800b5c90e0a8503959c025409eba3d8f5274ae9fd7756e48b3a402'
PARENT_NATIVE='c53ce0ec4abd266ddd3bd6512baf147a438a738e1fe7d690b618f3b9e460d876'
PARENT_JSON='be7b93fa072cb7266c6bb225aebfe5ee23ed7d966bb24362191ca8dc499a3c85'
PARENT_RESULT='P1_KLASY_R014_WYNIK_20261122T001812Z_a7053613d3.zip'
RELEASE='P1_POROWNANIE_R015'
SERVICE='e613a44d1a1b522663e4fb98e47bf03d5d070b17c3d15eb8996a24faa4b8c0f4'
ENGINE='152eb84de9a3de3feb2d3aeabe922a843f0e4cb6b289880bf8fa422d46001632'

def check(v,message):
    if not v:
        raise ValueError('R015 '+message)

def sha(raw):
    return sha256(raw).hexdigest()

def stamp(data):
    return sha(encoded(data).encode())

raw=(E/'PROTOKOL.json').read_bytes()
check(sha(raw)==PROTOCOL_SHA,'protokół')
PLAN=json.loads(raw)
SCOPES=('long','short')
METHODS=PLAN['methods']
WORLDS=PLAN['panels']
NUM=PLAN['numbers']
check(NUM['long']==80+sha256(('P1/R015/odlozone/'+PARENT_NATIVE).encode()).digest()[0]%20 and
      [NUM['mid'],NUM['short']]==[NUM['long']+3,NUM['long']+7],'zamrożone wartości')

def save(path,data):
    path.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n',encoding='utf-8')

def contract(method,work):
    cfg,_,_=case('ordinary')
    job=dict(profile='parser_value_R013',source=str(SOURCE),control_on='r015_private_table',
             r015_private_table=str(work/'PRIVATE/R015_data.json'))
    schema=cfg['schema']
    schema.update(schema_id='R015_SCOPED_PARSER',context=sha(b'R015_SHARED_PUBLIC_CONTEXT'))
    for f in schema['fields']:
        if f['path']=='number.magnitude':
            f['values']=[NUM['long'],NUM['mid'],NUM['short']]
    rule=schema['result_contract'];rule.update(application_sha256=application_id(job),audit_every=3)
    if method.endswith('_before'):
        rule.pop('delivery')
    for i,scope in enumerate(SCOPES):
        cfg['sources'][scope]={'e1':q(NUM[scope],i),'seed_negative':q(NUM['mid'],i,enabled=0)}
    return cfg,job

def stream(variant="fixed"):
    rows=[]
    for step,tag in enumerate(PLAN['steps']):
        for i in ((0,1) if step%2==0 else (1,0)):
            scope=SCOPES[i]
            if tag.startswith('own_z'):
                point=q(NUM[scope],i,zeros=int(tag[-1]))
            elif tag.startswith('outside_g1'):
                point=q(NUM[scope],i,zeros=3,enabled=0)
            else:
                point=q(NUM['mid'],i,sign=int('negative' in tag),zeros=int(tag[-1]))
            if variant=='unseen' and step in (1,2):
                point['number']['zeros']={1:2,2:4}[step]
            rows.append(dict(id=f'q{step:02d}-{scope}',step=step,scope=scope,point=point))
    return rows

def affected(world):
    check(world in WORLDS,'świat')
    return None if world=='staly' else world.split('_',1)[1]

def rule_file(work,world,enabled):
    from LOCAL_ROUTER_R014 import replace_file
    scope=affected(world) if enabled else None
    data={'class_id':scope,'literal':str(NUM[scope])+'.000' if scope else None}
    replace_file(work/'PRIVATE/R015_data.json',(encoded(data)+'\n').encode())
    return stamp(data)

def one_change(text,old,new):
    check(text.count(old)==1,'zmiana niejednoznaczna '+old[:40])
    return text.replace(old,new)

def laboratory(dest):
    """Change the workload and classical receipt endpoint only inside a disposable copy."""
    def ignore(folder,names):
        return [n for n in names if n=='__pycache__' or n.endswith('.pyc')]
    shutil.copytree(CODE,dest,ignore=ignore)
    node=dest/'SERVICE_R014.py';bridge=dest/'LOCAL_ENGINE_R014.py'
    check(sha(node.read_bytes())==SERVICE and sha(bridge.read_bytes())==ENGINE,'kod źródłowy R014')
    src=node.read_text();extensions=(HERE/'physical_extension.py').read_text()
    src=one_change(src,'class Node:',extensions+'\n\nclass Node:')
    place="        base.update(in_service(self.stages,decoded,base['phase'],b,cp))"
    src=one_change(src,place,"        set_private_converter(self,scope)\n"+place)
    place="        owner=self.catalog.owner(b['coord'])"
    src=one_change(src,place,place+"\n        if path=='/cache-commit':\n            return classic_delivery(self,owner,b)")
    node.write_text(src)
    effective=sha(node.read_bytes())
    bridge.write_text(one_change(bridge.read_text(),SERVICE,effective))
    check(sha(bridge.read_text().replace(effective,SERVICE).encode())==ENGINE,'tożsamość algorytmu sterowania')
    return effective

def identity():
    src=(E/'R014/MANIFEST.json').read_bytes();check(sha(src)==PARENT_MANIFEST,'manifest R014')
    old=json.loads(src)['files'];current={p.relative_to(ROOT).as_posix():sha(p.read_bytes()) for p in CODE.rglob('*')
                    if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc'}
    check(len(current)==671 and current=={n:h for n,h in old.items() if n.startswith('KOD/')},'671 plików wydania bazowego')
    return stamp(current)
