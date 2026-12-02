"""Bind a repaired rule and the set of representative tuples it may cover."""
import json
import VALIDATION_R011 as sampling
from KERNEL_C6D import require
from REPAIR_SCOPE_R009 import fixed_fields, is_relational, key


def joint_values(schema, data, paired):
    representatives = fixed_fields(schema)
    values = {key(data['source']['coord'], representatives)}
    if paired:
        values.add(key(data['e2'], representatives))
    return representatives, values


def region(schema, data, label, paired):
    anchor = data['validations'][label]['coord']
    fields, allowed = joint_values(schema, data, paired)
    require(key(anchor, fields) in allowed, 'R010_ANCHOR_OUTSIDE_VALIDATION')
    box = schema.region(anchor, data['models'], label)
    if box.get('kind') == 'unanimous_cells_v1':
        cells = [i for i in box['cells'] if key(schema._point_for_cell(i), fields) in allowed]
        if sampling.KEY in schema.spec:
            cells = list(sampling.brackets(schema, cells))
        return {'kind': box['kind'], 'cells': cells}
    # A single rectangle is represented by the slice of its physical anchor.
    for field, number in zip(fields, key(anchor, fields)):
        box[field] = [number, number]
    return box


def proof_scope(schema, data, paired, points, observed):
    require(is_relational(data['models']), 'R010_RELATION_REQUIRED')
    fields, admitted = joint_values(schema, data, paired)
    verified = {key(json.loads(raw), fields) for raw in observed}
    require(admitted <= verified and points and all(key(q, fields) in admitted for q in points),
            'R010_UNVERIFIED_SCOPE')
    result = {'contract': 'R010_RELATION_AND_SCOPE_V1', 'fields': fields,
              'representatives': [list(v) for v in sorted(admitted)], 'context': schema.spec['context']}
    if sampling.KEY in schema.spec:
        cells = [schema._cell_number(q) for q in points]
        measured = {schema._cell_number(json.loads(raw)) for raw in observed}
        result['sampling'] = sampling.bind(schema, cells, measured)
    return result


def legacy_certificates(db, revision):
    rows = db.execute("SELECT proof FROM certificates WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",
                      (revision,))
    return any(json.loads(proof).get('r010_scope', {}).get('contract') != 'R010_RELATION_AND_SCOPE_V1'
               for (proof,) in rows)
