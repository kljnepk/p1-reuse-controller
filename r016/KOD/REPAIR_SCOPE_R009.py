"""Validation on the observed E1/E2 slices of one repair, with source-bound replays."""
import json
import VALIDATION_R011 as sampling
from KERNEL_C6D import dg, event, js, require, txn
from RELATIONS_C6Z import value
from RUNTIME_C71 import NoCheckpoint


def fixed_fields(schema):
    return [f['path'] for f in schema.entries if f.get('representative_fixed')]


def key(coord, fields):
    return tuple(value(coord, path) for path in fields)


def paired(db, job, schema, data):
    first, second = data['source']['coord'], data['e2']
    fields = fixed_fields(schema)
    if key(first, fields) == key(second, fields):
        return False
    return job not in legacy_jobs(db)


def legacy_jobs(db):
    migration = db.execute("SELECT payload,prev,digest FROM events WHERE domain='JOINT' AND op='R009_VERIFIED_SCOPE_UPGRADE'").fetchall()
    require(len(migration) <= 1, 'R009_AMBIGUOUS_UPGRADE')
    if not migration:
        return ()
    payload,prev,digest = migration[0]
    stored = json.loads(payload)
    require(dg({'domain':'JOINT','op':'R009_VERIFIED_SCOPE_UPGRADE','payload':stored,'prev':prev}) == digest,
            'R009_LEGACY_JOB_SET')
    return tuple(stored['legacy_jobs'])


def outside_legacy_slice(controller, revision, coord):
    # Completed results retain their original proof. A new decision must stay within
    # the slice actually measured if that historical repair changed representatives.
    if not hasattr(controller,'r009_legacy_ids'):
        controller.r009_legacy_ids = legacy_jobs(controller.c)
    for ident in controller.r009_legacy_ids:
        row = controller.c.execute('SELECT data FROM l_repairs WHERE id=?',(ident,)).fetchone()
        require(row, 'R009_MISSING_LEGACY_JOB')
        data = json.loads(row['data'])
        if data.get('revision') == revision:
            fields = fixed_fields(controller.sc)
            first = key(data['source']['coord'],fields)
            return first != key(data['e2'],fields) and first != key(coord,fields)
    return False


def inherited_limit(db, job, schema, data):
    revision = data['old_revision']
    if revision <= 1 or job in legacy_jobs(db):
        return False
    fields = fixed_fields(schema)
    history = {r['revision']:r for (raw,) in db.execute('SELECT data FROM l_repairs')
               if (r := json.loads(raw)).get('revision') is not None}
    while revision > 1:
        previous = history.get(revision)
        require(previous and previous['old_revision'] < revision, 'R009_REPAIR_LINEAGE')
        if key(previous['source']['coord'],fields) != key(previous['e2'],fields):
            return True
        revision = previous['old_revision']
    return False


def grid(schema, data, both):
    points = list(schema.points(data['source']['coord'], True))
    if both:
        points.extend(schema.points(data['e2'], True))
    return sampling.grid(schema, points)


def region(schema, data, label, limited):
    anchor = data['validations'][label]['coord']
    box = schema.region(anchor, data['models'], label)
    if not limited:
        return box
    fields = fixed_fields(schema)
    valid = {key(data['source']['coord'], fields), key(data['e2'], fields)}
    if box.get('kind') == 'unanimous_cells_v1':
        cells = [i for i in box['cells'] if key(schema._point_for_cell(i), fields) in valid]
        return {'kind':'unanimous_cells_v1','cells':cells}
    # A rectangle cannot encode two arbitrary correlated tuples of representatives.
    # Use the actual anchor's slice even if a middle tuple lies between the two.
    for path in fields:
        x = value(anchor, path)
        box[path] = [x, x]
    return box


def is_relational(models):
    return bool(models) and all(h.get('kind') == 'RELATIONAL_LINEAR' and
        len({t['field'] for t in h['terms'] if t['coefficient']}) >= 2 for h in models)


def sides(data):
    return [('E1', data['source']['coord'], data['source']['id']),
            ('E2', data['e2'], data['e2_id'])]


def replay_witness(db, job, data, tag, coord, observed):
    ident = job+'/R009/SIDE/'+tag
    paid = db.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone()
    first = db.execute('SELECT * FROM paid WHERE id=?',(observed,)).fetchone()
    replay = db.execute('SELECT * FROM c70_replays WHERE id=?',(ident,)).fetchone()
    call = db.execute('SELECT * FROM c70_calls WHERE id=?',(ident,)).fetchone()
    require(paid and first and replay and call and ident != observed, 'R009_MISSING_PHYSICAL_SIDE')
    raw, plan, request = (json.loads(paid['receipt']),json.loads(replay['body']),json.loads(call['body']))
    source = data['source']
    cp = next((c for c in source['checkpoints'] if c['body']['id']==plan['checkpoint']['id']),None)
    rec = raw['join_receipt']
    require(first['coord']==paid['coord']==js(coord) and first['receipt_sha']==dg(json.loads(first['receipt']))
            and raw['request_sha']==call['digest']==dg(request) and replay['digest']==dg(plan)
            and paid['receipt_sha']==dg(raw) and paid['epoch']==first['epoch']==rec['epoch']
            and paid['mode']==request['mode']==rec['mode']==raw['mode']=='ACTIVE_CHECKPOINT'
            and ident==raw['id']==request['id']==plan['id']==rec['id']
            and coord==request['coord']==plan['coord']==rec['coord']==raw['coord']
            and plan['source']==source['id'] and plan['source_binding_sha']==dg(source)
            and cp and cp['digest']==plan['checkpoint']['digest'] and request['checkpoint']==plan['checkpoint']
            and rec['replay']['stage']==cp['body']['stage']==plan['stage']
            and rec['label']==paid['label']==raw['label'], 'R009_WRONG_SIDE_BINDING')
    return {'side':tag,'id':ident,'coord':coord,'earlier':observed,'earlier_label':first['label'],
            'label':paid['label'],'receipt_sha':paid['receipt_sha'],'replay_sha':replay['digest'],
            'source_sha':dg(source),'checkpoint':plan['checkpoint']}


def next_side(controller, job, row, data):
    checked = data.setdefault('r009_sides', {})
    for tag,coord,observed in sides(data):
        if tag in checked:
            continue
        ident = job+'/R009/SIDE/'+tag
        try:
            controller.paid(ident,coord,'ACTIVE_CHECKPOINT')
        except NoCheckpoint as error:
            # The C78/C81 entry point supplies its existing durable, typed refusal.
            if hasattr(controller,'checkpoint_refusal') and hasattr(error,'refusal'):
                controller.checkpoint_refusal(job,row,data,error)
            else:
                data['off_reason']='NO_LEGAL_ORIGINAL_CHECKPOINT'
                controller.c.execute("UPDATE l_repairs SET stage='OFF',data=? WHERE id=?",(js(data),job))
            return True
        found = replay_witness(controller.c,job,data,tag,coord,observed)
        controller.pause('R009_SIDE_OBSERVED_BEFORE_RECORD_'+tag,{'id':ident})
        def record():
            require(ident not in data['evidence'], 'R009_DUPLICATE_SIDE')
            data['evidence'].append(ident)
            checked[tag] = found
            data['models'] = [h for h in data['models'] if controller.sc.hypothesis(h,coord)==found['label']]
            stage = 'VALIDATE' if data['models'] else 'OFF'
            if found['label'] != found['earlier_label']:
                data['off_reason'] = 'R009_SIDE_CHANGED_ON_REPLAY'
                stage = 'OFF'
            elif not data['models']:
                data['off_reason'] = 'R009_NO_MODEL_AFTER_SIDE_REPLAY'
            controller.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(stage,js(data),job))
            event(controller.c,'JOINT','R009_SIDE_OBSERVED',{'job':job,'side':tag,'witness_sha':dg(found)})
        txn(controller.c,record)
        return True
    return False


def proof_sides(db, job, data, source):
    require(data['source'] == source and is_relational(data['models']), 'R009_LOCAL_RELATION_REQUIRED')
    result = {}
    for tag,coord,observed in sides(data):
        item = replay_witness(db,job,data,tag,coord,observed)
        require(item == data['r009_sides'][tag] and item['label']==item['earlier_label'] and
                item['id'] in data['evidence'] and observed in data['evidence'], 'R009_FRESH_SIDE_EVIDENCE')
        result[tag] = dg(item)
    return result
