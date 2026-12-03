"""Frozen same-trip requests and one disclosed non-GTFS counterexample."""
from pathlib import Path
import json
import math
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = ROOT/'POMIARY/RDZEN_R011'
sys.path[:0] = [str(ROOT/'RDZEN_R009'), str(ROOT/'POMIARY/RDZEN_R010/P1_R009_AUDYT_1-15.zip')]
import proby as gtfs
from protocol import canonical, digest, point
from odtworz import trial_evidence

SPEC_SHA = 'dab9e80712e641e9a8a0a4bbe182413a9fd02db53a5c275c0737242cde5678c2'
raw = (EVIDENCE/'PROTOKOL.json').read_bytes()
if digest(raw) != SPEC_SHA:
    raise ValueError('R011 zmieniony protokół')
SPEC = json.loads(raw)
SCENARIOS = ('rozwojowy','odlozony_18','odlozony_21','odlozony_24','wszystkie_postoje','wyjatek_kontrolny')
PRIMARY = ('odlozony_18','odlozony_21','odlozony_24')
ARMS = tuple(SPEC['methods'])


def check(value, message):
    if not value:
        raise ValueError('R011 '+message)


def contract(name):
    question, cohort = SPEC['scenarios'][name]
    cfg = gtfs.contract(question)
    source = point(*SPEC['source'], SPEC['size'], SPEC['member'])
    cfg.update(e1=source, seed_negative={**source,'input':{'present':0}})
    schema = cfg['schema']
    schema['schema_id'] += '_R011_'+name
    schema['context'] += '_R011_'+name
    domains = {'range.offset':SPEC['offsets'],'range.length':SPEC['lengths'],'trip.size':[SPEC['size']]}
    for field in schema['fields']:
        if field['path'] in domains:
            field['values'] = domains[field['path']]
        if field['path'] in ('trip.member','trip.size'):
            field['representative_fixed'] = True
            field['certificate_requires_validated_value'] = True
    schema['point_budget'] = math.prod(len(f['values']) for f in schema['fields'])
    schema['validation_sampling'] = {'kind':'bracketed_axis_v1','axis':'range.offset','calibration':SPEC['calibration_offsets']}
    items = [('training',point(*SPEC['training'],SPEC['size'],SPEC['member']))]
    items += [(f'odcinek-{o}-{n}',point(o,n,SPEC['size'],SPEC['member'])) for o in SPEC['holdout_offsets'] for n in SPEC['lengths']]
    items.append(('obcy_kurs',point(*SPEC['foreign'],SPEC['size'],SPEC['foreign_member'])))
    return cfg, items


def sources(base, dest, name):
    gtfs.cohort_code(base,dest,SPEC['scenarios'][name][1])
    if name != 'wyjatek_kontrolny':
        return
    module, worker, adapter = [dest/n for n in ('GTFS_R006.py','SERVICE_C71.py','RUNTIME_C81.py')]
    old_worker = digest(worker.read_bytes())
    old_module = digest(module.read_bytes())
    old = '        payload=json.dumps(found,ensure_ascii=False'
    insert = ('        if (size,member,offset,length)==(14,2,5,2):\n'
              '            found=[]  # Declared control: this single window is closed.\n')
    content = module.read_text()
    check(content.count(old)==1,'adapter for the controlled exception')
    module.write_text(content.replace(old,insert+old))
    for path, prior, target in [(worker,old_module,module),(adapter,old_worker,worker)]:
        source = path.read_text()
        check(source.count(prior)==1,'bind controlled test worker')
        path.write_text(source.replace(prior,digest(target.read_bytes())))


def oracle(name):
    question,cohort = SPEC['scenarios'][name]
    feed = ROOT/'POMIAR_R006/GTFS.zip'
    check(digest(feed.read_bytes())==SPEC['feed_sha256'],'source feed')
    calc,inventory = gtfs.oracle_for_next(feed,cohort) if cohort else gtfs.audit.read_source(feed)
    if name != 'wyjatek_kontrolny':
        return calc,inventory
    def closed(_task,q):
        lab,window = calc(question,q)
        if q == point(5,2,14,2):
            return 'DENY',dict(trip=window['trip'],rows=0,sha256=digest(b'[]'))
        return lab,window
    return closed,inventory
