"""Transport-only C77 packaging: exact manifest and complete failure evidence."""
import hashlib
import json
import os
import traceback
import zipfile
from pathlib import Path

ID = 'P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116'


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def safe(path):
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError('STOP_C77_TRANSPORT_SYMLINK_' + path.name)


def pack(code, work, docs, output):
    roots = [('KOD', Path(code)), ('WORK/C77', Path(work)), ('DOKUMENTACJA', Path(docs))]
    files = {}
    total = 0
    for prefix, root in roots:
        safe(root)
        for path in sorted(root.rglob('*')):
            safe(path)
            if path.is_file():
                size = path.stat().st_size
                if size > 512 * 1024 * 1024:
                    raise RuntimeError('STOP_C77_TRANSPORT_MEMBER_LIMIT')
                total += size
                files[prefix + '/' + path.relative_to(root).as_posix()] = path
    if not 1 <= len(files) <= 15000 or total > 3 * 1024 ** 3:
        raise RuntimeError('STOP_C77_TRANSPORT_SCOPE_LIMIT')
    output = Path(output)
    partial = output.with_name(output.name + '.partial')
    safe(output)
    safe(partial)
    if output.exists() or partial.exists():
        raise RuntimeError('STOP_C77_TRANSPORT_DESTINATION_EXISTS')
    manifest = {name: {'bytes': path.stat().st_size, 'sha256': digest(path)}
                for name, path in sorted(files.items())}
    with zipfile.ZipFile(partial, 'x', zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
        for name, path in sorted(files.items()):
            archive.write(path, ID + '/' + name)
        archive.writestr(ID + '/MANIFEST_RESULT_SHA256.json',
                         json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n')
    with zipfile.ZipFile(partial) as archive:
        expected = {ID + '/' + n for n in manifest} | {ID + '/MANIFEST_RESULT_SHA256.json'}
        if len(archive.infolist()) != len(expected) or set(archive.namelist()) != expected or archive.testzip() is not None:
            raise RuntimeError('STOP_C77_TRANSPORT_CRC_OR_SCOPE')
        for name, item in manifest.items():
            h = hashlib.sha256()
            size = 0
            with archive.open(ID + '/' + name) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    size += len(chunk)
                    h.update(chunk)
            if size != item['bytes'] or h.hexdigest() != item['sha256']:
                raise RuntimeError('STOP_C77_TRANSPORT_SHA')
    # Never replace an existing result, even if it appeared during packing.
    os.link(partial, output)
    partial.unlink()
    return len(manifest), digest(output)


def stop_pack(stop, docs, work, error, code):
    try:
        record = {'status': 'STOP_C77_NOT_ACCEPTED', 'reason': str(error),
                  'traceback': traceback.format_exc()}
        with (Path(docs) / 'STOP_C77.json').open('x') as stream:
            json.dump(record, stream, sort_keys=True, indent=2)
            stream.write('\n')
        n, h = pack(code, work, docs, stop)
        print('C77_STOP_MANIFEST=' + str(n) + '_OF_' + str(n) + '_PASS', flush=True)
        print('C77_STOP_SHA256=' + h, flush=True)
        print('C77_STOP_ZIP=' + str(stop), flush=True)
    except BaseException as failure:
        print('C77_STOP_PACKAGING_FAILED=' + str(failure), flush=True)
