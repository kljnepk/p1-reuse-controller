"""Check what physically reached TARGET before each committed use of a child."""
from contextlib import closing
import json
import sqlite3


def verify(work, arm):
    def rows(path, query):
        with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
            return list(db.execute(query))
    def key(q):
        return json.dumps(q,sort_keys=True,separators=(',',':'))
    live = work/'LIVE_TARGET'/'PHYSICAL.sqlite'
    first_origin, origins, commits = {}, {}, {}
    for seq, path, raw in rows(live,"select seq,path,body from wire where status=200 and path in ('/origin','/commit') order by seq"):
        body=json.loads(raw)
        if path=='/origin':
            first_origin.setdefault(key(body['coord']),seq)
            origins[body['id']]=seq
        else:
            commits[body['id']]=seq
    local_ack, local_paid = {}, {}
    for seq, op, raw in rows(work/'MACHINE.sqlite',"select seq,op,payload from events where domain='JOINT' and op in ('DURABLE_ACK','PAID') order by seq"):
        body=json.loads(raw)
        (local_ack if op=='DURABLE_ACK' else local_paid)[body['id']]=seq
    checks = []
    for out in arm['outputs']:
        if out['mode']!='YCHILD_REUSE':
            continue
        rid = out['id']
        post = out['paid_id']
        if not (commits[rid] < first_origin[key(out['point'])] == origins[post] and local_ack[rid] < local_paid[post]):
            raise ValueError('a new child has no evidence of use before target: '+rid)
        checks.append(rid)
    if len(checks)!=arm['acks'] or len(commits)!=len(checks):
        raise ValueError('unaccounted commit')
    return checks


def coverage(spec, arm):
    """Independent finite enumeration. No controller membership or prediction functions."""
    import itertools
    schema=spec['schema']
    frozen=arm['frozen']
    models=frozen['models']
    paths=[e['path'] for e in schema['fields']]
    legal=[e['values'] for e in schema['fields']]
    fixed=[e['path'] for e in schema['fields'] if e.get('certificate_requires_validated_value')]
    def source_value(path):
        cursor=spec['e1']
        for name in path.split('.'):
            cursor=cursor[name]
        return cursor
    def expression(values, terms):
        return sum(term['coefficient']*values[term['field']] for term in terms)
    count=allowed=authorized=0
    for idx, coords in enumerate(itertools.product(*legal)):
        count+=1
        values=dict(zip(paths,coords))
        g1=expression(values,schema['g1']['terms'])==schema['g1']['value']
        admitted=g1 and all(values[p]==source_value(p) for p in fixed)
        labels=set()
        for h in models:
            if h['kind']!='RELATIONAL_LINEAR' or h['g1']!=schema['g1'] or h['op'] not in ('>=','<='):
                raise ValueError('unsupported hypothesis in independent audit')
            v=expression(values,h['terms'])
            yes=v>=h['threshold'] if h['op']=='>=' else v<=h['threshold']
            labels.add('ALLOW' if g1 and yes else 'DENY')
        expected=labels if admitted and len(labels)==1 else set()
        actual=set()
        for lab,region in frozen['certificates'].items():
            if region.get('kind')=='unanimous_cells_v1':
                inside=idx in region['cells']
            else:
                inside=all(region[p][0]<=v<=region[p][1] for p,v in values.items())
            if inside:
                actual.add(lab)
        if not actual<=expected or (schema.get('certificate_region')=='unanimous_cells_v1' and actual!=expected):
            raise ValueError('invalid class at '+str(coords))
        allowed+=bool(expected)
        authorized+=bool(actual)
    return {'domain_points':count,'allowed_by_scope_and_models':allowed,'authorized_by_conditions':authorized}
