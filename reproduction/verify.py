"""Verify the publication and reconstruct a historical source layout in a new directory."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'provenance/public-sha256.json'
REGISTRY = 'provenance/r016/paths.json'


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def member(root, name):
    rel = PurePosixPath(name)
    if rel.is_absolute() or not rel.parts or '..' in rel.parts or rel.as_posix() != name:
        raise ValueError(f'Invalid manifest path {name!r}')
    path = root / rel
    if path.resolve() != path or not path.is_file():
        raise ValueError(f'Missing file or symbolic link: {name}')
    return path


def verify(root=ROOT):
    manifest = json.loads(member(root, MANIFEST).read_bytes())
    listed = manifest['files']
    actual = set()
    for path in root.rglob('*'):
        parts = path.relative_to(root).parts
        if parts[0] == '.git' or '__pycache__' in parts or path.suffix == '.pyc':
            continue
        if path.is_symlink():
            raise ValueError(f'Unexpected symlink: {path}')
        if path.is_file() and path.relative_to(root).as_posix() != MANIFEST:
            actual.add(path.relative_to(root).as_posix())
    if actual != set(listed):
        raise ValueError(f'File set differs. Missing {sorted(set(listed)-actual)[:8]}. Extra {sorted(actual-set(listed))[:8]}')
    for name, pin in listed.items():
        if sha(member(root, name)) != pin:
            raise ValueError(f'SHA-256 mismatch: {name}')
    reg = json.loads(member(root, REGISTRY).read_bytes())
    source = json.loads(member(root, 'provenance/r016/source-manifest.json').read_bytes())['files']
    if source != {name: row['sha256'] for name, row in reg.items()}:
        raise ValueError('The source ledger differs from the original R016 manifest')
    for row in reg.values():
        if row['status'] in ('shipped','alias'):
            path = row.get('from') or row['path']
            if listed.get(path) != row['sha256']:
                raise ValueError(f'Invalid source mapping: {path}')
        elif row['status']=='code-only-archive' and listed.get(row['path'])!=row['public_sha256']:
            raise ValueError('Invalid technical archive digest')
    supplement=json.loads(member(root,'provenance/r016/supplement.json').read_bytes())
    for path, source in supplement.items():
        if listed.get(path)!=source['sha256']:
            raise ValueError(f'Changed measurement source: {path}')
    return len(listed)


def materialize(prefix, dest):
    if prefix not in ('KOD_GIT_R003', 'REFERENCJA_C81/KOD'):
        raise ValueError('Unknown history profile')
    dest = dest.resolve()
    if dest.exists() or dest.is_relative_to(ROOT):
        raise ValueError('Use a new directory outside the checkout')
    registry = json.loads(member(ROOT, REGISTRY).read_bytes())
    count = 0
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        stage = Path(temp)/'tree'
        stage.mkdir()
        for name, row in registry.items():
            if not name.startswith(prefix+'/') or row['status'] not in ('shipped','alias'):
                continue
            src = member(ROOT, row.get('from') or row['path'])
            if sha(src) != row['sha256']:
                raise ValueError(f'Invalid historical input: {name}')
            relative = PurePosixPath(name).relative_to(prefix)
            if '..' in relative.parts:
                raise ValueError(name)
            out = stage/relative
            out.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,out)
            count += 1
        if count == 0:
            raise ValueError('Empty history profile')
        stage.rename(dest)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--materialize', choices=['KOD_GIT_R003','REFERENCJA_C81/KOD'])
    parser.add_argument('--dest', type=Path)
    args = parser.parse_args()
    print(f'Publication verified: {verify()} SHA-256 entries.')
    if args.materialize:
        if args.dest is None:
            parser.error('--dest is required for materialization')
        print(f'Reconstructed {materialize(args.materialize,args.dest)} technical files.')

