"""Local adapter for one immutable CPython parser. No expected classification table."""
import hashlib
import importlib.util
from pathlib import Path
from time import perf_counter_ns


SOURCE_SHA = '7cc582dcb3b76e2c957f78a3f74e9809d6c311d6aab7bcaa2c9954d0cbff5f30'
# Plain, grouped and trailing-point pairs, in fixed-point and exponent notation.
SPELLINGS = (
    (('100000','1e5','100_000','10_0e3','100000.','100000.e0'), 100000.0),
    (('42.0','4.2e1','4_2.0','4_2e0','42.','42.e0'), 42.0),
    (('73.0','7.3e1','7_3.0','7_3e0','73.','73.e0'), 73.0),
)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def arguments(point):
    flags = point['cli']
    number = point['number']
    forms, expected = SPELLINGS[point['data']['sample']]
    magnitude = forms[number['exponent'] + 2 * number['spelling']]
    token = ('-' if number['negative'] else '') + magnitude
    option = '-a' if flags['alias'] else '--Value'
    if not point['input']['present']:
        return [option], None
    argv = [option, token] if flags['separate'] else [option + '=' + token]
    return argv, (-expected if number['negative'] else expected)


class ParserStages:
    def __init__(self, config):
        self.source = Path(config['source'])
        self.source_bytes = None
        self.module = None

    def asset(self):
        if self.source_bytes is None:
            data = self.source.read_bytes()
            check(hashlib.sha256(data).hexdigest() == SOURCE_SHA, 'wrong CPython source')
            self.source_bytes = data
        return {'parser_sha256': SOURCE_SHA}

    def prepare(self):
        asset = self.asset()
        if self.module is None:
            spec = importlib.util.spec_from_loader('p1_pinned_argparse', loader=None)
            module = importlib.util.module_from_spec(spec)
            module.__file__ = str(self.source)
            exec(compile(self.source_bytes, str(self.source), 'exec'), module.__dict__)
            self.module = module
        return {'source': asset, 'compiled': SOURCE_SHA}

    def upstream(self, role, request):
        start = perf_counter_ns()
        hit = self.source_bytes is not None if role == 'A' else self.module is not None
        artifact = self.asset() if role == 'A' else self.prepare()
        return {'artifact': artifact, 'stage_cache_hit': hit, 'stage_ns': perf_counter_ns() - start}

    def target(self, point, version, artifact):
        start = perf_counter_ns()
        check(artifact == self.prepare(), 'parser binding')
        parser = self.module.ArgumentParser(prog='p1-numeric', add_help=False,
                                            allow_abbrev=False, exit_on_error=False)
        parser.add_argument('-a', '--Value', dest='value', required=True, type=float)
        argv, expected = arguments(point)
        try:
            value = parser.parse_args(argv).value
        except self.module.ArgumentError as error:
            check(error.message == 'expected one argument', 'unexpected parser diagnostic: ' + str(error))
            return dict(label='DENY', argv=argv, parsed=None, parser_error=error.message,
                        parser_sha256=SOURCE_SHA, stage_ns=perf_counter_ns() - start)
        check(value == expected, 'incorrect numeric result')
        return dict(label='ALLOW', argv=argv, parsed=value, parser_error=None,
                    parser_sha256=SOURCE_SHA, stage_ns=perf_counter_ns() - start)


def in_service(stages, point, version, request, checkpoint):
    if checkpoint is None:
        ends = request['upstream']
        a, b = ends['A']['artifact'], ends['B']['artifact']
    else:
        ends = checkpoint['upstream_receipts']
        a = ends['A']['artifact']
        b = (request['fresh_b'] if checkpoint['stage'] == 1 else ends['B'])['artifact']
    check(a == b['source'], 'mismatched parser artifacts')
    return stages.target(point, version, b)
