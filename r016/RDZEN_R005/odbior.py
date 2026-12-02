"""Portable acceptance binds the entire public trace for each scenario and the native R004 parent."""
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import zipfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
PARENT='3695d0293ec5186d846213a6da81d6b6bb1b46dd536f45a6495fa43a7962515f'
NATIVE='718d006e5071366cdcd4a94f8a0b95fc4688e816623f6ac3e4a59f232d7d3df2'


def canonical_sha(obj):
    import hashlib
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()


def semantics(result):
    scenarios=result['scenarios']
    return {'protocol':result['protocol'],'source':result['source'],'parent':result['parent'],
            'regression':result['regression'],'prior_comparison':result['prior_comparison'],
            'cases':{name:{'evidence_sha256':canonical_sha(case),'requests':len(case['outputs']),
                           'wrong_effects':case['audit']['initial_and_late_errors'],
                           'physical_target':case['audit']['target_calls'],
                           'before_first_read':case['audit']['child_calls_before_first_read'],
                           'real_sigkills':len(case['faults'])} for name,case in scenarios.items()}}


def parent_evidence():
    folder=ROOT/'POMIARY/RDZEN_R004'
    p=folder/'IMAC_R004.zip'
    if hashlib.sha256(p.read_bytes()).hexdigest()!=NATIVE:
        raise ValueError('R004 iMac archive')
    with zipfile.ZipFile(p) as arch:
        if arch.testzip() is not None or sorted(arch.namelist())!=['ODBIOR_NATYWNY.json','WYNIK_NATYWNY.json']:
            raise ValueError('R004 members')
        receipt=json.loads(arch.read('ODBIOR_NATYWNY.json'));raw=arch.read('WYNIK_NATYWNY.json')
    obj=json.loads(raw); expected=json.loads((folder/'ODBIOR.json').read_text())
    if (hashlib.sha256(raw).hexdigest()!=receipt['native_sha256'] or receipt['package_sha256']!=PARENT
        or receipt['release']!='P1_RDZEN_R004' or receipt['environment']['host']!='Darwin'
        or obj['host']!='Darwin' or obj['summary']!=expected):
        raise ValueError('R004 native receipt')
    return {'developer_sha256':PARENT,'native_zip_sha256':NATIVE,'native_json_sha256':receipt['native_sha256'],
            'portable_evidence_sha256':canonical_sha(expected)}


def check_regression(path):
    r=json.loads(path.read_text())
    expected=json.loads((ROOT/'POMIARY/RDZEN_R004/ODBIOR.json').read_text())
    # R004 computes its portable evidence from actual ledgers and direct CPython invocations.
    if r['summary']!=expected:
        raise ValueError('R004 parser regression')
    return {'normalized_sha256':canonical_sha(expected),'profiles':len(r['arms']),'verified_per_profile':len(r['direct']),
            'current_target_calls':r['arms']['relation']['target_calls'],
            'ddmin_with_same_monitors':r['ddmin']['physical_with_checks_and_same_monitors']}


def regression(folder):
    target=folder/'regresja_r004.json'
    subprocess.run([sys.executable,'-I','-B','-S',str(ROOT/'RDZEN_R004/uruchom.py'),'--wynik',str(target)],
                   check=True,timeout=1800)
    return check_regression(target)
