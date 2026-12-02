"""Build a one-file offline Bash starter from a frozen C77 release ZIP."""
import argparse
import base64
import hashlib
from pathlib import Path
import textwrap

ID = 'P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116'

SHELL = r'''#!/bin/bash
set -euo pipefail
umask 077
P1_C77_PY=""
for P1_C77_CANDIDATE in python3 /usr/local/bin/python3 /opt/homebrew/bin/python3 /usr/bin/python3; do
  if command -v "$P1_C77_CANDIDATE" >/dev/null 2>&1 && "$P1_C77_CANDIDATE" -I -B -S -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' >/dev/null 2>&1; then
    P1_C77_PY="$P1_C77_CANDIDATE"
    break
  fi
done
if [ -z "$P1_C77_PY" ]; then
  echo 'STOP_C77_PYTHON_310_REQUIRED'
  exit 2
fi
"$P1_C77_PY" -I -B -S - "$@" <<'P1_C77_PYTHON'
'''

BOOTSTRAP = r'''
import argparse
import base64
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ID = @ID@
PIN = @PIN@
PAYLOAD = """@PAYLOAD@"""

def ck(value, reason):
    if not value:
        raise RuntimeError('STOP_C77_BOOTSTRAP_' + reason)

def safe(path):
    path = Path(path)
    ck(path.is_absolute() and not any(p.is_symlink() for p in (path, *path.parents)), 'SYMLINK_PATH_' + path.name)

parser = argparse.ArgumentParser(description='Offline C77 installation; preserves every previous stage.')
parser.add_argument('--base', default=str(Path.home() / 'implementacja_p1'))
parser.add_argument('--bootstrap-only', action='store_true', help='Verify/extract the release only; do not install or claim scientific acceptance.')
args = parser.parse_args()
base = Path(args.base).expanduser().absolute()
decoded = base64.b64decode(PAYLOAD, validate=False)
ck(hashlib.sha256(decoded).hexdigest() == PIN, 'EMBEDDED_RELEASE_SHA')
print('C77_BUNDLE=PASS_EMBEDDED_RELEASE_SHA', flush=True)
# macOS commonly presents /var as an alias of /private/var. Canonicalize
# only this new temporary root; installation paths remain symlink-checked.
temporary_root = Path(os.environ.get('TMPDIR') or tempfile.gettempdir()).resolve(strict=True)
safe(temporary_root)
with tempfile.TemporaryDirectory(prefix='P1_C77.', dir=str(temporary_root)) as temporary:
    root = Path(temporary)
    safe(root)
    package = root / 'release.zip'
    with package.open('xb') as stream:
        stream.write(decoded)
    with zipfile.ZipFile(package) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        ck(1 <= len(infos) <= 100 and len(names) == len(set(names)), 'MEMBER_COUNT')
        ck(sum(info.file_size for info in infos) < 10000000, 'UNCOMPRESSED_LIMIT')
        for info in infos:
            p = PurePosixPath(info.filename)
            ck(not info.is_dir() and not p.is_absolute() and len(p.parts) == 2
               and p.parts[0] == ID and '..' not in p.parts and '\\' not in info.filename
               and '/'.join(p.parts) == info.filename
               and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG), 'UNSAFE_ENTRY')
        ck(archive.testzip() is None, 'CRC')
        marker = ID + '/MANIFEST_SHA256.txt'
        ck(marker in names, 'MANIFEST_MISSING')
        expected = {}
        for line in archive.read(marker).decode('ascii').splitlines():
            digest, sep, name = line.partition('  ')
            ck(sep == '  ' and len(digest) == 64 and all(c in '0123456789abcdef' for c in digest)
               and name not in expected and name == PurePosixPath(name).name
               and name not in ('', '.', '..', 'MANIFEST_SHA256.txt'), 'MANIFEST_FORMAT')
            data = archive.read(ID + '/' + name)
            ck(hashlib.sha256(data).hexdigest() == digest, 'MEMBER_SHA_' + name)
            expected[name] = data
        ck(set(names) == {marker} | {ID + '/' + n for n in expected}, 'MANIFEST_EXACT_SCOPE')
        ck({'INSTALL_C77.py', 'PACKAGE_C77.py', 'SOURCE_FREEZE_C77.json'} <= set(expected), 'ENTRYPOINTS')
        release = root / ID
        release.mkdir()
        for name, data in expected.items():
            path = release / name
            safe(path)
            with path.open('xb') as stream:
                stream.write(data)
    print('C77_BOOTSTRAP=PASS_RELEASE_SHA_CRC_MANIFEST_' + str(len(expected)) + '_OF_' + str(len(expected)), flush=True)
    if args.bootstrap_only:
        print('C77_BOOTSTRAP_ONLY=PASS_NOT_AN_INSTALLATION', flush=True)
        raise SystemExit(0)
    result = subprocess.run([sys.executable, '-I', '-B', '-S', str(release / 'INSTALL_C77.py'),
                             '--package', str(package), '--pin', PIN, '--base', str(base)])
    suffix = '_WYNIKI.zip' if result.returncode == 0 else '_STOP_PELNE.zip'
    deliverable = base / 'do_odeslania' / (ID + suffix)
    if result.returncode != 0:
        print('C77_FINAL=NOT_ACCEPTED_SEE_STOP_REASON', flush=True)
    if sys.platform == 'darwin' and deliverable.is_file() and not deliverable.is_symlink():
        subprocess.run(['/usr/bin/open', '-R', str(deliverable)], check=False)
        print('C77_FINDER_REVEAL=REQUESTED_' + ('RESULT' if result.returncode == 0 else 'COMPLETE_DIAGNOSTIC'), flush=True)
    raise SystemExit(result.returncode)
'''


def build(release, output):
    release = Path(release)
    output = Path(output)
    data = release.read_bytes()
    pin = hashlib.sha256(data).hexdigest()
    encoded = '\n'.join(textwrap.wrap(base64.b64encode(data).decode('ascii'), 76))
    script = SHELL + BOOTSTRAP.replace('@ID@', repr(ID)).replace('@PIN@', repr(pin)).replace('@PAYLOAD@', encoded) + '\nP1_C77_PYTHON\n'
    with output.open('x') as stream:
        stream.write(script)
    output.chmod(0o700)
    print('C77_STARTER_FILE=' + str(output.resolve()))
    print('C77_STARTER_SHA256=' + hashlib.sha256(output.read_bytes()).hexdigest())
    print('C77_RELEASE_SHA256=' + pin)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--release', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    build(args.release, args.output)
