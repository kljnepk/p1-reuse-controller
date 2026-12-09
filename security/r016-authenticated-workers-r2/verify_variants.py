"""Reconstruct and test R2 alone and in combination with Issue 01."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PYTHON = [sys.executable, '-I', '-B', '-S']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_tree(root, expected):
    files = {}
    for path in (root / 'r016').rglob('*'):
        require(not path.is_symlink(), 'unexpected symlink: ' + str(path))
        if path.is_file():
            files[path.relative_to(root).as_posix()] = sha(path)
    require(files == expected, 'materialized R016 inventory or SHA-256 mismatch')
    return len(files)


def run(args, cwd=ROOT):
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--variant', choices=('r2', 'combined', 'both'), default='both')
    parser.add_argument('--e1', action='store_true', help='run selected variants with the E1 HTTP launcher overlay')
    args = parser.parse_args()
    work = args.work.resolve()
    require(not work.exists() and work != ROOT and not work.is_relative_to(ROOT),
            'use a new work directory outside the checkout')
    run(PYTHON + [ROOT / 'reproduction/verify.py'])
    public = json.loads((ROOT / 'provenance/public-sha256.json').read_bytes())['files']
    base = {name: pin for name, pin in public.items() if name.startswith('r016/')}
    r2 = json.loads((HERE / 'manifest.json').read_bytes())
    issue_dir = ROOT / 'variants/issue-01-idempotent-dispatch'
    issue = json.loads((issue_dir / 'source-pins.json').read_bytes())
    require(r2['parent_commit'] == issue['base_commit'], 'historical parents differ')
    r2_changes = {row['path']: row['result_sha256'] for row in r2['files']}
    issue_changes = {name: row['variant_sha256'] for name, row in issue['files'].items()}
    require(len(r2_changes) == 7 and len(issue_changes) == 4 and not r2_changes.keys() & issue_changes.keys(),
            'unexpected or overlapping source inventories')
    for row in r2['files']:
        require(base[row['path']] == row['parent_sha256'], 'R2 parent mismatch')
    for name, row in issue['files'].items():
        require(base[name] == row['base_sha256'], 'Issue 01 parent mismatch')
    patch = HERE / 'source.patch'
    require(sha(patch) == r2['source_patch_sha256'], 'R2 patch mismatch')
    work.mkdir(parents=True, exist_ok=False)
    receipt = {'historical_parent': r2['parent_commit'], 'e1_http_launcher': bool(args.e1), 'variants': {}}
    selected = ('r2', 'combined') if args.variant == 'both' else (args.variant,)
    with tempfile.TemporaryDirectory(prefix='p1-r2-variants-', dir=work) as tmp:
        for name in selected:
            dest = Path(tmp) / name
            if name == 'r2':
                run(PYTHON + [HERE / 'assemble.py', '--repository', ROOT, '--destination', dest])
                expected = base | r2_changes
            else:
                run(PYTHON + [issue_dir / 'reconstruct.py', '--dest', dest])
                check_tree(dest, base | issue_changes)
                run(['git', 'apply', '--check', patch], cwd=dest)
                run(['git', 'apply', patch], cwd=dest)
                expected = base | issue_changes | r2_changes
            n = check_tree(dest, expected)
            fixture = HERE / ('tests/run_runtime_fixture_e1.py' if args.e1 else 'tests/run_runtime_fixture.py')
            result = subprocess.run([*PYTHON, str(fixture), str(dest),
                                     str(HERE / 'tests/test_runtime.py')], cwd=ROOT, capture_output=True, text=True)
            (work / (name + '.log')).write_text(result.stdout + '\n' + result.stderr, encoding='utf-8')
            print(result.stdout, end='', flush=True)
            print(result.stderr, end='', flush=True)
            summaries = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
            passed = result.returncode == 0 and summaries == [{'errors': 0, 'failures': 0, 'successful': True, 'testsRun': 5}]
            receipt['variants'][name] = {'r016_files': n, 'modified_files': len(r2_changes) + (len(issue_changes) if name == 'combined' else 0),
                                        'exit_code': result.returncode, 'summary': summaries, 'pass': passed}
            (work / 'receipt.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            require(passed, name + ' integration gate failed')
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
