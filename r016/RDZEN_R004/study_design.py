"""Declared inputs, model language, validation scope and comparison order."""
import hashlib
import itertools
import json

FIELDS = ('cli.alias', 'cli.separate', 'number.exponent', 'number.negative')
PROFILES = ('rectangle', 'relation', 'relation_unrestricted')


def encoded(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def coord(alias=0, separate=0, exponent=0, negative=0, spelling=0, sample=0, present=1):
    return {'cli': {'alias': alias, 'separate': separate},
            'number': {'exponent': exponent, 'negative': negative, 'spelling': spelling},
            'data': {'sample': sample}, 'input': {'present': present}}


def subset(fields):
    return coord(*(int(f in fields) for f in FIELDS))


def cases():
    rows = [('training', 'initial', subset(FIELDS))]
    for sample in (1, 2):
        for bits in itertools.product((0, 1), repeat=4):
            rows.append(('decimal-%s-%s' % (sample, ''.join(map(str,bits))),
                         'decimal', coord(*bits, sample=sample)))
    for sample, spelling, negative in itertools.product((1, 2), (1, 2), (0, 1)):
        rows.append(('stress-%s-%s-%s' % (sample,spelling,negative), 'other_spelling',
                     coord(alias=0,separate=1,negative=negative,spelling=spelling,sample=sample)))
    return rows


def contract(profile):
    if profile not in PROFILES:
        raise ValueError(profile)
    entries = []
    for path, role in zip((*FIELDS, 'number.spelling', 'data.sample', 'input.present'),
                          ('A','B','B','A','B','A','A')):
        three = path in ('number.spelling','data.sample')
        row = dict(path=path,values=[0,1,2] if three else [0,1],role=role,
                   representative_fixed=path not in FIELDS,multiplier=2 if role=='A' else 3,
                   offset=1 if role=='A' else -1)
        if path == 'number.spelling' and profile != 'relation_unrestricted':
            row['certificate_requires_validated_value'] = True
        entries.append(row)
    schema = dict(schema_id='ARGPARSE_FORMAT_R004',context=digest(b'R004-pinned-parser-v1'),
                  fields=entries,point_budget=288,
                  g1={'terms':[{'field':'input.present','coefficient':1}],'value':1})
    if profile != 'rectangle':
        schema['certificate_region'] = 'unanimous_cells_v1'
    return dict(profile='SCHEMA_LIFECYCLE_C71',hypothesis_mode='ACTIVE',schema=schema,
                source_id='original/R004/E1',e1=coord(),seed_negative=coord(present=0),
                max_subset_budget=15,max_linear_terms=4,linear_coefficients=[-2,-1,1,2],
                linear_search_budget=20000000,candidate_budget=2048,max_adaptive_queries=64)


def protocol():
    return dict(profiles={p:contract(p) for p in PROFILES},requests=cases(),
                output='Parser accepted or rejected the arguments. The parsed number is also physically checked on acceptance.',
                primary='Rectangle R003 vs complete joint consensus with identical range and observations, then direct and ddmin with the same range.',
                stress='Same relation with the spelling restriction disabled. Eight requests change the spelling after repair. Configured deliberate stress, no independent population claim.',
                checkpoint_control='Replay the same 15 physically observed delta-subset trials also by full recomputation, with identical target inputs. Count A/B origins, TARGET origins and all HTTP calls after identical setup.',
                matched_monitors='Separately replay and charge the same real canary observations to ddmin as both scoped P1 versions, in addition to its 40 result checks/fallbacks. No simulated service commits attributed to ddmin.',
                measurements='All TARGET executions counted including original, diagnosis, monitors, fallback, verification and further repairs. A/B and wire counts separate.',
                order='Freeze all inputs and policies before training; freeze first family, both child conditions and predictions before 40 follow-ups. No labels from controls fed back.',
                scope='Two numeric magnitudes new to this study, multiple combinations per magnitude. Same pinned CPython program as the earlier study. Public spelling category is experimental input.')
