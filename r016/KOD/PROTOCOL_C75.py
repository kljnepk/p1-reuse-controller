"""Prespecified experiment checks; no production controller imports."""
import json, hashlib
from pathlib import Path

PARENT = 'P1_R070C76_C74_GRID_EVIDENCE_R001_20261115'
PARENT_SHA = '2028280de134dd1374f3a81902aa37b71a54695eab8a6d26cd8cefeb911741d0'
ID = 'P1_R070C77_C75_FRESH_INPUTS_R001_20261116'
VARIANTS = ['C73_P1', 'C74_P1', 'C74_P1_RESTRICTED', 'FULL', 'EXACT']

def read(p): return json.loads(Path(p).read_text())
def js(x): return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
def sha(b): return hashlib.sha256(b).hexdigest()
def ck(v, why):
    if not v: raise AssertionError('C75_' + why)
def write(p, value):
    with Path(p).open('x') as f: f.write(json.dumps(value, indent=2, sort_keys=True) + '\n')
def location(root, dataset, world, variant):
    revision = 'C73' if variant == 'C73_P1' else 'C74'
    arm = 'P1_RESTRICTED' if variant == 'C74_P1_RESTRICTED' else ('P1' if variant.endswith('_P1') else variant)
    return Path(root) / dataset / revision / world / arm, arm, revision
def source_check(code):
    code = Path(code)
    f = read(code / 'SOURCE_FREEZE_C75.json')
    ck(f['parent_zip_sha256'] == PARENT_SHA, 'PARENT_PIN')
    for section in ('parent_files_sha256', 'experiment_files_sha256'):
        ck(all((code/n).is_file() and sha((code/n).read_bytes()) == h for n,h in f[section].items()), 'FROZEN_' + section)
    ck(not set(f['parent_files_sha256']) & set(f['experiment_files_sha256']), 'ADDITIVE_ONLY')
    return f
def challenge_check(code):
    code = Path(code); freeze = source_check(code)
    c = read(code / 'CHALLENGE_C75.json')
    ck(c['freeze_sha256'] == sha((code/'SOURCE_FREEZE_C75.json').read_bytes()), 'CHALLENGE_FREEZE_BIND')
    ck(c['protocol'] == read(code/'PREREG_C75.json'), 'PREREG_BIND')
    ck(c['protocol']['seed_count'] == 3 and c['protocol']['variants'] == VARIANTS, 'FIXED_SCOPE')
    ck(c['screened_seeds'] == 0 and c['external_private_benchmark'] is False, 'HONEST_SCOPE')
    ck(len(c['datasets']) == 3 and [d['id'] for d in c['datasets']] == ['SEED_0','SEED_1','SEED_2'], 'ALL_SEEDS')
    seeds = [d['challenge']['seed'] for d in c['datasets']]
    ck(len(set(seeds)) == 3 and read(code/'CHALLENGE_C72.json')['seed'] not in seeds, 'FRESH_DISTINCT_SEEDS')
    from GENERATE_C72 import generate
    for d in c['datasets']:
        original = generate(code, code/'ENGINE_FREEZE_C72.json', d['challenge']['seed'])
        ck(original == d['challenge'], 'GENERATOR_REPRODUCTION_' + d['id'])
        ck(sha(js(original).encode()) == d['sha256'], 'DATASET_DIGEST')
    return c, freeze
