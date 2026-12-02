"""Independently compare a completed public suite with the published portable results."""
import argparse
import hashlib
import json
from pathlib import Path


def compare(work, publication):
    expected=json.loads((publication/'acceptance.json').read_bytes())['portable_summary_sha256']
    copies=json.loads((publication/'portable-results.json').read_bytes())
    receipt=json.loads((work/'receipt.json').read_bytes())['results']
    required=set(expected)|{'unit','demo','r018-joint'}
    if set(receipt)!=required or set(copies)!=set(expected):
        raise ValueError('A complete suite and its joint R018 result are required')
    if any(entry['exit']!=0 for entry in receipt.values()):
        raise ValueError('The suite recorded a failed check')
    for profile,pin in expected.items():
        raw=(work/profile/'summary.json').read_bytes()
        if hashlib.sha256(raw).hexdigest()!=pin or receipt[profile].get('summary_sha256')!=pin:
            raise ValueError(f'Portable digest mismatch for {profile}')
        if json.loads(raw)!=copies[profile]:
            raise ValueError(f'Portable scientific result differs for {profile}')
    return len(expected)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work',type=Path)
    args=parser.parse_args()
    published=Path(__file__).resolve().parents[1]/'evidence/validation'
    print(f'{compare(args.work,published)} fresh portable summaries match the publication.')

