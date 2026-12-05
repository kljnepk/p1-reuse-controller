#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path
import shutil

ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
PINS=HERE/'source-pins.json'


def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):
            h.update(chunk)
    return h.hexdigest()


def reconstruct(dest):
    pins=json.loads(PINS.read_text(encoding='utf-8'))
    dest=dest.expanduser().resolve()
    root=ROOT.resolve()
    if dest.exists():
        raise ValueError(f'destination already exists: {dest}')
    if dest==root or dest.is_relative_to(root):
        raise ValueError('destination must be outside the repository')
    for rel,row in pins['files'].items():
        base=root/rel
        variant=HERE/'sources'/rel
        if sha(base)!=row['base_sha256']:
            raise ValueError(f'base source mismatch: {rel}')
        if sha(variant)!=row['variant_sha256']:
            raise ValueError(f'variant source mismatch: {rel}')
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copytree(root/'r016',dest/'r016',symlinks=True)
    for rel,row in pins['files'].items():
        target=dest/'r016/KOD'/Path(rel).name
        shutil.copyfile(HERE/'sources'/rel,target)
        if sha(target)!=row['variant_sha256']:
            raise ValueError(f'materialized source mismatch: {rel}')
    return {'status':'PASS','base_commit':pins['base_commit'],'tag':pins['tag'],
            'destination':str(dest),'overlaid_files':sorted(pins['files']),
            'sha256':{rel:sha(dest/'r016/KOD'/Path(rel).name) for rel in sorted(pins['files'])}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description='Reconstruct Issue 01 on a copy of immutable R016.')
    parser.add_argument('--dest',required=True,type=Path)
    args=parser.parse_args()
    print(json.dumps(reconstruct(args.dest),indent=2,sort_keys=True))
