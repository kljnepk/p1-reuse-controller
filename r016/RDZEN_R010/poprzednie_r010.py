"""Recover each exact R009 file from its manifest and the preserved originals."""
from hashlib import sha256
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/'POMIARY/RDZEN_R010'
PARENT_MANIFEST='df87b2571a9723e2a78f9eda193380083c57e9aba2cecacb921fcfdc28a73edb'


def restore(dest,code_only=True):
    archive=EVIDENCE/'R009'
    raw=(archive/'MANIFEST.json').read_bytes()
    if sha256(raw).hexdigest()!=PARENT_MANIFEST:
        raise ValueError('niezgodny manifest źródeł R009')
    dest.mkdir(parents=True,exist_ok=False)
    files=json.loads(raw)['files']
    for name,expected in files.items():
        if code_only and not name.startswith('KOD/'):
            continue
        source=archive/name
        data=(source if source.is_file() else ROOT/name).read_bytes()
        if sha256(data).hexdigest()!=expected:
            raise ValueError('niezgodny plik R009 '+name)
        path=dest/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
    if not code_only:
        (dest/'MANIFEST.json').write_bytes(raw)
    return dest/'KOD' if code_only else dest


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('katalog',type=Path)
    a=p.parse_args()
    restore(a.katalog,False)
