"""Fixed design for the C83T pilot. Generates inputs without using any labels."""
import hashlib
import itertools
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROLES = ('A', 'B', 'TARGET')
READY = (-4, -2, 0, 2, 4)
ACCESS = (0, 2, 4)
TRANSFER = (2, 4, 8)

def js(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + '\n')

def coord(ready, walk, change, changes=1):
    return {'passenger': {'ready': ready}, 'access': {'minutes': walk},
            'transfer': {'minutes': change}, 'journey': {'changes': changes}}

def contract(mode, snapshot):
    fields = []
    for path, values, role, fixed in (
        ('passenger.ready', READY, 'A', False), ('access.minutes', ACCESS, 'B', False),
        ('transfer.minutes', TRANSFER, 'B', True), ('journey.changes', (0,1), 'A', True)):
        fields.append(dict(path=path, values=list(values), role=role, representative_fixed=fixed,
                           multiplier=2 if role=='A' else 3, offset=1 if role=='A' else -1))
    schema = {'schema_id':'C83T_CONNECTION_FEASIBILITY','context':digest(js(snapshot).encode()),
              'fields':fields,'point_budget':1000,
              'g1':{'terms':[{'field':'journey.changes','coefficient':1}], 'value':1}}
    return {'profile':'SCHEMA_LIFECYCLE_C71','hypothesis_mode':mode,'schema':schema,
            'source_id':'original/C83T/transit','e1':coord(-4,0,2),'seed_negative':coord(-4,0,2,0),
            'max_subset_budget':15,'max_linear_terms':4,'linear_coefficients':[-4,-3,-2,-1,1,2,3,4],
            'linear_search_budget':20000000,'candidate_budget':2048,'max_adaptive_queries':64}

def requests():
    # The corner isolates a joint change. The following pair varies transfer time at fixed inputs.
    first = [(-4,0,4), (0,4,2), (-4,0,4), (-4,2,4), (-4,2,8)]
    grid = list(itertools.product(READY, ACCESS, TRANSFER))
    rows=[]
    for version in (1,2):
        # Stable permutation, independent of platform, labels, certificates and algorithm output.
        ordered=sorted(grid, key=lambda v:digest(js([83,version,v]).encode()))
        sequence=(first if version==1 else []) + ordered + [ordered[0],ordered[-1]]
        for ix, triple in enumerate(sequence,1):
            rows.append({'id':'q%d-%03d'%(version,ix),'version':version,'coord':coord(*triple)})
    return rows

if __name__=='__main__':
    save(HERE/'REQUESTS.json',requests())
