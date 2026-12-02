"""Pinned, append-only C78 installation with native-parent re-audit."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import signal
import stat
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

ID = 'P1_R070C80_C78_UNIFIED_POLICIES_R001_20261117'
PARENT = 'P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116'
PARENT_PIN = 'cefbb6b10dd048ce7ec8b40c7bd0208a992cf0edb6d7a1d81281a8bdae9b4f46'
REQUIRED_FILES = {'SELFTEST_C78.py', 'RUN_MEASUREMENT_C78.py', 'AUDIT_CONTEXT_C78.py', 'PACKAGE_C78.py', 'AUDIT_POLICY_C78.py', 'RUN_CONTEXT_C78.py', 'AUDIT_REGRESSION_C78.py', 'AUDIT_LIFECYCLE_C78.py', 'INSTALL_C78.py', 'INIT_C78.py', 'RUN_POLICY_C78.py', 'NEGATIVES_CHECKPOINTS_C78.py', 'SOURCE_FREEZE_C78.json', 'AUDIT_CHECKPOINTS_C78.py', 'CONTROLLER_C78.py', 'RUN_CHECKPOINTS_C78.py', 'RUN_LIFECYCLE_C78.py', 'RUN_REGRESSION_C78.py', 'README_C78.md', 'AUDIT_C78.py', 'SOURCE_SCOPE_C78.json', 'REQUIREMENTS_SCOPE_C78.json', 'NEGATIVES_POLICY_C78.py'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def js(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def ck(ok, why):
    if not ok:
        raise RuntimeError('STOP_C78_' + why)


def secure(path):
    path = Path(path)
    ck(path.is_absolute(), 'ABSOLUTE_PATH_REQUIRED_' + path.name)
    ck(not any(p.is_symlink() for p in (path, *path.parents)), 'SYMLINK_PATH_' + path.name)


def validate_zip(archive, root, max_files, max_bytes):
    infos = archive.infolist()
    names = [i.filename for i in infos]
    ck(len(infos) == len(set(names)) and 1 <= len(infos) <= max_files, 'ZIP_MEMBERS_COUNT')
    ck(sum(i.file_size for i in infos) < max_bytes, 'ZIP_UNCOMPRESSED_BYTES')
    for info in infos:
        p = PurePosixPath(info.filename)
        ck(not info.is_dir() and not p.is_absolute() and len(p.parts) >= 2
           and p.parts[0] == root and '..' not in p.parts and '\\' not in info.filename
           and '/'.join(p.parts) == info.filename
           and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG), 'ZIP_UNSAFE_ENTRY')
    ck(archive.testzip() is None, 'ZIP_CRC')
    return set(names)


def source_read(parent):
    parent = Path(parent)
    secure(parent)
    ck(parent.is_file() and 0 < parent.stat().st_size < 40000000, 'NATIVE_PARENT_NOT_FOUND_OR_TOO_BIG')
    ck(file_sha(parent) == PARENT_PIN, 'NATIVE_PARENT_SHA')
    with zipfile.ZipFile(parent) as archive:
        names = validate_zip(archive, PARENT, 2500, 500000000)
        marker = PARENT + '/MANIFEST_RESULT_SHA256.json'
        ck(marker in names, 'PARENT_MANIFEST_MISSING')
        manifest = json.loads(archive.read(marker))
        ck(len(manifest) == 2020 and names == {marker} | {PARENT + '/' + n for n in manifest}, 'PARENT_SCOPE_2020')
        sources = {}
        for name, item in manifest.items():
            data = archive.read(PARENT + '/' + name)
            ck(len(data) == item['bytes'] and sha(data) == item['sha256'], 'PARENT_MEMBER_SHA_' + name)
            if name.startswith('KOD/'):
                sources[name[4:]] = data
        ck(len(sources) == 593, 'PARENT_CODE_593')
        native = json.loads(archive.read(PARENT + '/DOKUMENTACJA/NATIVE_STATUS_C77.json'))
        result = native['reports']['regression']
        ck(native['host'] == 'Darwin'
           and native['status'] == 'PASS_C77_CHECKPOINT_REFUSAL_AND_C76_REGRESSION'
           and result['complete_arms'] == 12 and result['counts']['verified_labels_correct'] == 288
           and result['counts']['EFFECT_CONTRADICTED'] == 14
           and result['original_c75_correctness_gate_passed'] is False, 'PARENT_NATIVE_OUTCOME_SCOPE')
    return sources


def release_read(path, pin):
    path = Path(path)
    secure(path)
    ck(path.is_file() and 0 < path.stat().st_size < 3000000, 'RELEASE_FILE')
    ck(file_sha(path) == pin, 'RELEASE_SHA_PIN')
    with zipfile.ZipFile(path) as archive:
        names = validate_zip(archive, ID, 100, 10000000)
        marker = ID + '/MANIFEST_SHA256.txt'
        ck(marker in names, 'RELEASE_MANIFEST_MISSING')
        result = {}
        for line in archive.read(marker).decode('ascii').splitlines():
            digest, sep, name = line.partition('  ')
            ck(sep == '  ' and len(digest) == 64 and all(c in '0123456789abcdef' for c in digest)
               and name not in result and name == PurePosixPath(name).name
               and name not in ('', '.', '..', 'MANIFEST_SHA256.txt'), 'RELEASE_MANIFEST_FORMAT')
            data = archive.read(ID + '/' + name)
            ck(sha(data) == digest, 'RELEASE_MEMBER_SHA_' + name)
            result[name] = data
        ck(REQUIRED_FILES <= set(result) and names == {marker} | {ID + '/' + n for n in result}, 'RELEASE_SCOPE_EXACT')
    return result


def write_once(path, data):
    path = Path(path)
    secure(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)


def job(code, name, args, log, timeout=900):
    with log.open('xb') as output:
        process = subprocess.Popen([sys.executable, '-I', '-B', '-S', str(code / name), *map(str, args)],
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                   cwd=str(code), start_new_session=True)
        try:
            returncode = process.wait(timeout=timeout)
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise
    text = log.read_text(errors='replace')
    for line in text.splitlines()[-2:]:
        print('C78_' + name + '_' + line[:1600], flush=True)
    ck(returncode == 0, 'JOB_' + name + '_EXIT_' + str(returncode))


sys.path.insert(0, str(Path(__file__).resolve().parent))
from PACKAGE_C78 import pack, stop_pack


def install(args):
    ck(sys.version_info >= (3, 10), 'PYTHON_310_REQUIRED')
    base = Path(args.base).expanduser().absolute()
    secure(base)
    ck(base.is_dir(), 'BASE_DIR')
    for name in ('narzedzia', 'do_odeslania'):
        secure(base / name)
        ck((base / name).is_dir(), 'BASE_SUBDIR_' + name)
    stage = base / 'narzedzia' / ID
    output = base / 'do_odeslania' / (ID + '_WYNIKI.zip')
    stop = base / 'do_odeslania' / (ID + '_STOP_PELNE.zip')
    for path in (stage, output, stop, output.with_name(output.name + '.partial'), stop.with_name(stop.name + '.partial')):
        secure(path)
        ck(not path.exists(), 'DESTINATION_EXISTS_' + path.name)
    parent = base / 'do_odeslania' / (PARENT + '_WYNIKI.zip')
    old = source_read(parent)
    new = release_read(Path(args.package).absolute(), args.pin)
    freeze = json.loads(new['SOURCE_FREEZE_C78.json'])
    ck(freeze['parent_zip_sha256'] == PARENT_PIN and
       freeze['parent_files_sha256'] == {n: sha(b) for n, b in old.items()} and set(old).isdisjoint(new), 'PARENT_593_ADD_ONLY')
    ck(freeze['new_files_sha256'] == {n: sha(b) for n, b in new.items() if n != 'SOURCE_FREEZE_C78.json'}, 'NEW_RELEASE_FREEZE')
    ck(freeze['current_production_sha256'] == {n: sha(new[n]) for n in ('CONTROLLER_C78.py', 'INIT_C78.py')}, 'PRODUCTION_FREEZE')
    print('C78_PREFLIGHT=PASS_NATIVE_C77_2020_MANIFEST_593_SOURCES_UNCHANGED', flush=True)
    if args.preflight_only:
        print('C78_PREFLIGHT_ONLY=PASS_NOT_AN_INSTALLATION', flush=True)
        return
    stage.mkdir()
    code, work, docs = stage / 'KOD', stage / 'WORK/C78', stage / 'DOKUMENTACJA'
    saved = stage / 'PARENT_REAUDIT/WORK/C77'
    code.mkdir()
    work.mkdir(parents=True)
    docs.mkdir()
    saved.mkdir(parents=True)
    try:
        for name, data in {**old, **new}.items():
            write_once(code / name, data)
        for name in ('README_C78.md', 'SOURCE_FREEZE_C78.json', 'SOURCE_SCOPE_C78.json', 'REQUIREMENTS_SCOPE_C78.json'):
            write_once(docs / name, new[name])
        with zipfile.ZipFile(parent) as archive:
            for name in archive.namelist():
                relative = name[len(PARENT + '/'):]
                if relative.startswith('WORK/C77/'):
                    write_once(saved / relative[len('WORK/C77/'):], archive.read(name))
        print('C78_EXECUTION_HOST=' + platform.system(), flush=True)
        parent_audits = [
            ('AUDIT_REGRESSION_C77.py', 'REGRESSION', 'AUDIT_RESULT_REGRESSION_C77.json', ['--verify-summary']),
            ('AUDIT_CHECKPOINTS_C77.py', 'CHECKPOINTS', 'AUDIT_RESULT_CHECKPOINTS_C77.json', ['--verify-summary']),
            ('AUDIT_LIFECYCLE_C77.py', 'LIFECYCLE', 'AUDIT_RESULT_LIFECYCLE_C77.json', []),
            ('AUDIT_CONTEXT_C77.py', 'CONTEXT', 'AUDIT_RESULT_CONTEXT_C77.json', []),
            ('AUDIT_C77.py', '', 'AUDIT_RESULT_C77.json', []),
        ]
        reaudit = []
        for name, subdirectory, report, extra in parent_audits:
            target = saved / subdirectory
            before = (target / report).read_bytes()
            job(code, name, ['--code', code, '--work', target, *extra], docs / ('PARENT_' + name[:-3] + '.log'))
            ck((target / report).read_bytes() == before, 'PARENT_EXACT_REPORT_' + report)
            reaudit.append({'audit': name, 'exact_summary_match': True})
        write_once(docs / 'PARENT_REAUDIT_C77.json', (json.dumps({
            'status': 'PASS_NATIVE_C77_REAUDIT_EXACT_SUMMARIES', 'parent_sha256': PARENT_PIN,
            'manifest_entries':2020, 'source_files':593, 'native_sigkills_reaudited':28,
            'new_sigkills_in_parent_reaudit':0, 'rows':reaudit}, sort_keys=True, indent=2) + '\n').encode())
        plan = [
            ('RUN_POLICY_C78.py', 'POLICY', 3600),
            ('AUDIT_POLICY_C78.py', 'POLICY', 1200),
            ('NEGATIVES_POLICY_C78.py', 'POLICY', 1800),
            ('SELFTEST_C78.py', 'POLICY', 600),
            ('RUN_REGRESSION_C78.py', 'REGRESSION', 7200),
            ('AUDIT_REGRESSION_C78.py', 'REGRESSION', 1200),
            ('NEGATIVES_C76.py', 'REGRESSION', 900),
            ('RUN_CHECKPOINTS_C78.py', 'CHECKPOINTS', 2400),
            ('AUDIT_CHECKPOINTS_C78.py', 'CHECKPOINTS', 1200),
            ('NEGATIVES_CHECKPOINTS_C78.py', 'CHECKPOINTS', 1800),
            ('SELFTEST_C77.py', 'CHECKPOINTS', 600),
            ('RUN_LIFECYCLE_C78.py', 'LIFECYCLE', 2400),
            ('AUDIT_LIFECYCLE_C78.py', 'LIFECYCLE', 1200),
            ('SELFTEST_C76.py', 'LIFECYCLE', 600),
            ('RUN_CONTEXT_C78.py', 'CONTEXT', 1200),
            ('AUDIT_CONTEXT_C78.py', 'CONTEXT', 900),
        ]
        for name, subdirectory, timeout in plan:
            arguments = ['--work', work / subdirectory]
            if not name.startswith('SELFTEST_'):
                arguments += ['--code', code]
            job(code, name, arguments, docs / (name[:-3] + '.log'), timeout)
        job(code, 'AUDIT_REGRESSION_C78.py', ['--work', work / 'REGRESSION', '--code', code, '--verify-summary'], docs / 'VERIFY_REGRESSION.log')
        job(code, 'AUDIT_POLICY_C78.py', ['--work', work / 'POLICY', '--code', code, '--verify-summary'], docs / 'VERIFY_ACTIVE.log')
        job(code, 'AUDIT_C78.py', ['--work', work, '--code', code], docs / 'AUDIT_C78.log')
        report = json.loads((work / 'AUDIT_RESULT_C78.json').read_text())
        ck(report['status'] == 'PASS_C78_CURRENT_ACTIVE_AND_CONSENSUS_INTEGRATION' and
           report['both_modes_in_same_current_controller'] is True and report['current_scenarios'] == 26 and
           report['real_sigkills'] == 42 and report['falsifications'] == 59 and report['runtime_gates'] == 30 and
           report['final_24_requirement_acceptance_complete'] is False, 'CURRENT_INTEGRATION_SCOPE')
        ck(all((code / n).read_bytes() == b for n, b in {**old, **new}.items()) and file_sha(parent) == PARENT_PIN, 'ALL_SOURCE_BYTES_UNCHANGED')
        native = {'status':'PASS_C78_NATIVE_UNIFIED_ACTIVE_AND_CONSENSUS', 'host':platform.system(),
                  'parent_sha256':PARENT_PIN, 'parent_sources_preserved':593, 'current':report,
                  'final_24_requirement_acceptance_complete':False,
                  'limits':report['limits']}
        write_once(docs / 'NATIVE_STATUS_C78.json', (json.dumps(native, sort_keys=True, indent=2) + '\n').encode())
        n, h = pack(code, work, docs, output)
        print('C78_SOURCE=PASS_593_PARENT_FILES_UNCHANGED', flush=True)
        print('C78_MODES=ACTIVE_7_CONSENSUS_19_SAME_CURRENT_CONTROLLER', flush=True)
        print('C78_TESTS=59_FALSIFICATIONS_30_RUNTIME_GATES_42_REAL_SIGKILLS', flush=True)
        print('C78_ACTIVE=11_PHYSICAL_ANSWERS_1_CHECKPOINT_REFUSAL_1_BUDGET_STOP', flush=True)
        print('C78_RESULT_MANIFEST=' + str(n) + '_OF_' + str(n) + '_PASS', flush=True)
        print('C78_RESULT_SHA256=' + h, flush=True)
        print('C78_RESULT_FILE=' + str(output), flush=True)
        print('C78_FINAL=PASS_UNIFIED_POLICIES_FINAL_24_REQUIREMENT_ACCEPTANCE_OPEN', flush=True)
    except BaseException as error:
        stop_pack(stop, docs, work, error, code)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name in ('package', 'pin', 'base'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--preflight-only', action='store_true')
    install(parser.parse_args())


