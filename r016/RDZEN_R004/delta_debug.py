"""Contiguous ddmin with an exact per-run memo and a fixed heldout projection."""
from study_design import FIELDS, subset
from ARGPARSE_DOMAIN import ParserStages, check


def reduce_case(order, source, stages=None):
    if stages is None:
        stages = ParserStages({'source': source})
    artifact = stages.prepare()
    cache = {}
    queries = []

    def test(fields):
        key = frozenset(fields)
        if key not in cache:
            point = subset(fields)
            obs = stages.target(point, 1, artifact)
            cache[key] = obs['label']
            queries.append({'fields':[f for f in FIELDS if f in key],
                            'label':obs['label'], 'argv':obs['argv']})
        return cache[key]

    changes = list(order)
    check(test([]) == 'ALLOW' and test(changes) == 'DENY', 'ddmin contrast')
    granularity = 2
    while len(changes) >= 2:
        size = len(changes)
        chunks = [changes[i*size//granularity:(i+1)*size//granularity] for i in range(granularity)]
        part = next((block for block in chunks if test(block) == 'DENY'), None)
        if part is not None:
            changes, granularity = part, 2
            continue
        complements = [[f for f in changes if f not in block] for block in chunks]
        match = next((rest for rest in complements if test(rest) == 'DENY'), None)
        if match is not None:
            changes, granularity = match, max(2, granularity - 1)
            continue
        if granularity == size:
            break
        granularity = min(size, granularity * 2)
    total = len(queries)
    check(test(changes) == 'DENY' and all(test([k for k in changes if k != f]) == 'ALLOW'
                                          for f in changes), 'not 1-minimal')
    return dict(order=order, minimal=sorted(changes), calls_with_anchors=total,
                extra_after_anchors=total-2, additional_witness_checks=len(queries)-total, queries=queries)


def projection(changes, q):
    return 'DENY' if all(q[a][b] for a,b in (f.split('.') for f in changes)) else 'ALLOW'
