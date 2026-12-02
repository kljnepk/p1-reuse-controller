"""Recover each exact R010 file from its manifest and the preserved originals."""
from hashlib import sha256
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/'POMIARY/RDZEN_R011'
PARENT_MANIFEST='c28ce7fa74fa3721be99f28faa01408462bb6e674501e0d5d77570a1799a17ad'


def restore(dest,code_only=True):
    archive=EVIDENCE/'R010'
    raw=(archive/'MANIFEST.json').read_bytes()
    if sha256(raw).hexdigest()!=PARENT_MANIFEST:
        raise ValueError('niezgodny manifest źródeł R010')
    dest.mkdir(parents=True,exist_ok=False)
    files=json.loads(raw)['files']
    for name,expected in files.items():
        if code_only and not name.startswith('KOD/'):
            continue
        source=archive/name
        data=(source if source.is_file() else ROOT/name).read_bytes()
        if sha256(data).hexdigest()!=expected:
            raise ValueError('niezgodny plik R010 '+name)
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
