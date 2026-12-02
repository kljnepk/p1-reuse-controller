"""Submit a coordinate to the unmodified C81 and read its durable result."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'r016/KLASY_R014'))
from design import CODE, case, encoded, q, save, workers
from evidence_r014 import argv, parser, reference
from scope_trial import invoke, last_seq


def example(work, request_id, coord=None):
    if work.resolve().is_relative_to(ROOT) or work.exists():
        raise ValueError('Use a new work directory outside this checkout')
    cfg, job, spec = case('ordinary')
    if coord is None:
        coord = q(spec['first_values'][0], 0, zeros=2)
    work.mkdir(parents=True, mode=0o700)
    save(work/'PUBLIC_CONTRACT.json', cfg)
    with workers(CODE, work, cfg['schema'], job):
        invoke(work)
        args = ('--submit', request_id, '--coord', encoded(coord))
        answer = invoke(work, *args)
        mark = last_seq(work)
        read_back = invoke(work, '--read-result', request_id)
        replay = invoke(work, *args)
        observed = answer['result']['client_value']
        expected = reference(parser(), argv(coord), job['control_literal'])
        if answer != read_back or answer != replay or last_seq(work) != mark or observed != expected:
            raise ValueError('Durable result, retry or independent parser verification failed')
        report = dict(request_id=request_id, coordinate=coord, value=observed, reference=expected,
                      scope=answer['class_id'] if 'class_id' in answer else answer['result'].get('local_class'),
                      retry_extra_wire_events=last_seq(work)-mark, durable_read=True)
    save(work/'example.json', report)
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--work', type=Path, required=True)
    p.add_argument('--profile', choices=('ordinary',), default='ordinary')
    source = p.add_mutually_exclusive_group()
    source.add_argument('--example', action='store_true')
    source.add_argument('--coord', type=json.loads, help='JSON coordinate for the ordinary parser contract')
    p.add_argument('--id', default='first-public-client')
    args = p.parse_args()
    print(json.dumps(example(args.work.resolve(), args.id, args.coord), ensure_ascii=False, indent=2))

