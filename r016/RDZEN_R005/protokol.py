"""Frozen public inputs. Labels and definitions of candidate rules are not supplied to P1."""
import hashlib
import itertools
import json

SCENARIOS = ('active','replacement','older_version','no_version','late_context',
             'no_context','fresh_b_changed','already_read')
CONTEXT = 'R005_FILE_READ_V1'


def encode(data):
    return json.dumps(data,sort_keys=True,ensure_ascii=False,separators=(',',':'))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def coord(offset,length,extent,copy=0,present=1):
    return {'range':{'offset':offset,'length':length},'file':{'extent':extent,'copy':copy},'input':{'present':present}}


def contract(scenario):
    if scenario not in SCENARIOS:
        raise ValueError(scenario)
    fields = []
    for path,values,role,fixed in [('range.offset',[0,1,2],'A',False),('range.length',[1,2,3],'B',False),
                                   ('file.extent',[2,3,4],'B',False),('file.copy',[0,1,2],'A',True),
                                   ('input.present',[0,1],'A',True)]:
        fields.append(dict(path=path,values=values,role=role,representative_fixed=fixed,
                           multiplier=2 if role=='A' else 3,offset=-1 if role=='A' else 2))
    return dict(profile='SCHEMA_LIFECYCLE_C71',hypothesis_mode='ACTIVE' if scenario=='active' else 'CONSENSUS',
                source_id='original/R005/E1',e1=coord(0,1,4),seed_negative=coord(0,1,4,present=0),
                max_subset_budget=7,max_linear_terms=3,linear_coefficients=[-2,-1,1,2],linear_search_budget=100000,
                candidate_budget=2048,max_adaptive_queries=10,
                schema=dict(schema_id='R005_RANGE_READ',context=CONTEXT,fields=fields,point_budget=162,
                            certificate_region='unanimous_cells_v1',g1={'terms':[{'field':'input.present','coefficient':1}],'value':1}))


def requests(scenario):
    train=[('training',coord(2,3,2))]
    if scenario=='active':
        return train+[('new-%d-%d-%d'%(a,b,c),coord(a,b,c,copy=1))
                      for a,b,c in itertools.product(range(3),(1,2,3),(2,3,4))]
    if scenario=='replacement':
        return train+[('v2-valid',coord(0,1,4,1)),('dispute',coord(0,2,2,1)),
                      ('v3-valid',coord(1,1,4,1)),('short-copy',coord(0,2,2,2)),
                      ('off-1',coord(0,1,3,1)),('off-2',coord(2,3,4,1)),('off-3',coord(0,2,2,2))]
    return train+[('after-change',coord(0,1,3,1))]


def materialize(folder):
    folder.mkdir()
    hashes={}
    for copy,extent in itertools.product(range(3),(2,3,4)):
        # Third immutable copy is intentionally a byte short for nominal extent 2.
        n=1 if (copy,extent)==(2,2) else extent
        name='sample-%d-%d.bin'%(copy,extent)
        data=bytes(17*copy+7*extent+i for i in range(n))
        (folder/name).write_bytes(data)
        hashes[name]=sha(data)
    return hashes


def design():
    return dict(scenarios={s:{'contract':contract(s),'requests':requests(s)} for s in SCENARIOS},
                initial_file_bank='copy 0 and 1 have actual size equal to nominal extent; copy 2 size is one byte for nominal extent two. Files fixed before controller starts.',
                result='Boolean complete read. Actual bytes and lengths checked independently for every observed worker call.',
                policy='ACTIVE chooses its probes from disagreement; CONSENSUS is used to test family exchange and exhaustion.',
                scope='Qualification with controlled files on one host; classification of complete read only. No timing or overall cost advantage claim.')
