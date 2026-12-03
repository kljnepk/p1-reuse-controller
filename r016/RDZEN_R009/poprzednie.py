"""Recover each exact R008 file from its manifest and the preserved originals."""
from hashlib import sha256
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/'POMIARY/RDZEN_R009'
PARENT_MANIFEST='5d6366570180d0691e7ea1ddd1a411911d4c308ef9a370a8c5e84952f8f8e968'


def restore(dest,code_only=True):
    archive=EVIDENCE/'R008'
    raw=(archive/'MANIFEST.json').read_bytes()
    if sha256(raw).hexdigest()!=PARENT_MANIFEST:
        raise ValueError('niezgodny manifest źródeł R008')
    dest.mkdir(parents=True,exist_ok=False)
    files=json.loads(raw)['files']
    for name,expected in files.items():
        if code_only and not name.startswith('KOD/'):
            continue
        source=archive/name
        data=(source if source.is_file() else ROOT/name).read_bytes()
        if sha256(data).hexdigest()!=expected:
            raise ValueError('niezgodny plik R008 '+name)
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
