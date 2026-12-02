"""Configurable physical validation on one coordinate axis of a finite schema."""
from bisect import bisect_left
from math import prod

from KERNEL_C6D import require
from RELATIONS_C6Z import value

KEY = 'validation_sampling'
KIND = 'bracketed_axis_v1'


def validate(spec):
    if KEY not in spec:
        return
    rule = spec[KEY]
    require(isinstance(rule, dict) and set(rule) == {'kind', 'axis', 'calibration'} and
            rule['kind'] == KIND and spec.get('certificate_region') == 'unanimous_cells_v1',
            'R011_SAMPLING_CONTRACT')
    fields = [entry for entry in spec['fields'] if entry['path'] == rule['axis']]
    require(len(fields) == 1 and not fields[0].get('representative_fixed'), 'R011_SAMPLING_AXIS')
    ticks = rule['calibration']
    require(isinstance(ticks, list) and len(ticks) >= 2 and all(type(v) is int for v in ticks) and
            ticks == sorted(set(ticks)) and set(ticks) <= set(fields[0]['values']), 'R011_CALIBRATION_VALUES')


def grid(schema, points):
    rule = schema.spec.get(KEY)
    if rule is None:
        return points
    calibration = set(rule['calibration'])
    return [q for q in points if value(q, rule['axis']) in calibration]


def brackets(schema, cells):
    """Map each eligible cell to its measured neighbours at fixed other coordinates."""
    rule = schema.spec[KEY]
    axis = schema.names.index(rule['axis'])
    domain = schema.entries[axis]['values']
    digit = {number:i for i,number in enumerate(domain)}
    stride = prod(len(e['values']) for e in schema.entries[axis+1:])
    calibration = rule['calibration']
    admissible = set(cells)
    accepted = {}
    for cell in cells:
        current = (cell // stride) % len(domain)
        number = domain[current]
        idx = bisect_left(calibration, number)
        if idx < len(calibration) and calibration[idx] == number:
            accepted[cell] = [cell, cell]
            continue
        if idx == 0 or idx == len(calibration):
            continue
        lower, upper = calibration[idx-1], calibration[idx]
        base = cell - current * stride
        segment = [base + i * stride for i,v in enumerate(domain) if lower <= v <= upper]
        if all(candidate in admissible for candidate in segment):
            accepted[cell] = [base + digit[lower]*stride, base + digit[upper]*stride]
    return accepted


def bind(schema, cells, checked_cells):
    mapping = brackets(schema, cells)
    require(len(mapping) == len(cells) and all(a in checked_cells and b in checked_cells for a,b in mapping.values()),
            'R011_MISSING_PHYSICAL_BRACKET')
    rule = schema.spec[KEY]
    return {'kind': KIND, 'axis': rule['axis'], 'calibration': rule['calibration'],
            'cell_witnesses': [[cell, *mapping[cell]] for cell in sorted(mapping)]}
