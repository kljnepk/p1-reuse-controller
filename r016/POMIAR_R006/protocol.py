"""R006. Sampling, request order, comparisons and decision rule fixed before timing."""
import hashlib
import itertools
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FEED = 'ce5a7492dc343501cd559419ad085bfb4eee84a9c0bc66872f7cbd925c97d287'
RAW = 'a46770f526758b2f1c16f460aa160d136befdc36ff60dc930730eb4f07dc08e9'
NATIVE = 'c2cdfbd1aa96fd1cbe544c0a946261b1885dbbcb0ed3149e78fc7f5ffb75ec8c'
PARENT = 'c408b2e9f82972a87c2f910dafe163e5a07e9200f6d2902c71f3ad9a8e23543d'
ORDER = (('P1','INDEX'),('INDEX','P1'),('INDEX','P1'),('P1','INDEX'))
MIN_TIME_FRACTION = 0.05
EXTENTS = (12,13,14)
SALT = b'R006-public-trips-by-raw-row-count-v1/'

def digest(b):
    return hashlib.sha256(b).hexdigest()

def canonical(j):
    return json.dumps(j,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def point(offset,length,extent,member=0,present=1):
    return {'range':{'offset':offset,'length':length},'trip':{'size':extent,'member':member},'input':{'present':present}}

QUESTIONS=('pickup','all_stops')

def contract(question):
    if question not in QUESTIONS:
        raise ValueError(question)
    fields = []
    for path, vals, role, fixed in [('range.offset',[8,9,10],'A',False),('range.length',[3,4,5],'B',False),
                                   ('trip.size',list(EXTENTS),'B',False),('trip.member',[0,1,2],'A',True),
                                   ('input.present',[0,1],'A',True)]:
        fields.append(dict(path=path,values=vals,role=role,representative_fixed=fixed,
                           multiplier=2 if role=='A' else 3,offset=-1 if role=='A' else 2))
    return dict(profile='SCHEMA_LIFECYCLE_C71',hypothesis_mode='ACTIVE',source_id='original/R006/E1',
                e1=point(8,3,14),seed_negative=point(8,3,14,present=0),max_subset_budget=7,max_linear_terms=3,
                linear_coefficients=[-2,-1,1,2],linear_search_budget=100000,candidate_budget=2048,max_adaptive_queries=10,
                schema=dict(schema_id='GTFS_WINDOW_R006_'+question,context='GTFS_'+question+'_'+FEED,fields=fields,point_budget=162,
                            certificate_region='unanimous_cells_v1',g1={'terms':[{'field':'input.present','coefficient':1}],'value':1}))

def requests():
    return [('training',point(10,5,12))]+[
        ('trip-%d-%d-%d-%d'%(member,offset,length,size),point(offset,length,size,member))
        for member,offset,length,size in itertools.product((1,2),(8,9,10),(3,4,5),EXTENTS)]

def design():
    return dict(feed=FEED,raw=RAW,salt=SALT.decode(),schemas={q:contract(q) for q in QUESTIONS},requests=requests(),order=ORDER,
                minimum_time_fraction=MIN_TIME_FRACTION,
                rule='Faster in all four paired runs and median paired saving at least five percent. Whole-task advantage also requires correct labels and no extra wrong committed effects.',
                baseline='Direct verified SQL via latest valid source checkpoint with fresh context and a durable remote effect after the answer; same source and workers. Both arms publish every verified business answer to the same remote endpoint and durable client sink.',
                supplemental='all_stops is a positive control on the same trips added after observing pickup fail validation. Both use the same public total stop count. The direct client also evaluates the complete-window arithmetic before verified delivery for all_stops.',
                clock='perf_counter_ns from before workers start through controller close and durable sink, before audit and worker shutdown. Physical build and all diagnostics included. Compressed feed pre-read equally, no flushing OS cache; each arm fresh on-disk application state.')
