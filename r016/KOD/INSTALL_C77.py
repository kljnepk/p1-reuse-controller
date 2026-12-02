"""Pinned, append-only C77 installation with native-parent re-audit."""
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

ID = 'P1_R070C79_C77_CHECKPOINT_COMPLETION_R001_20261116'
PARENT = 'P1_R070C78_C76_VERIFIED_OUTCOME_R001_20261116'
PARENT_PIN = '890c3be6ab8b91c9f2c0d2eda505e80abfbb015629411d98b072ada4252667ec'
REQUIRED_FILES = {
    'INSTALL_C77.py', 'PACKAGE_C77.py', 'CONTROLLER_C77.py',
    'REPRO_NO_CP_C76.py', 'RUN_CHECKPOINTS_C77.py', 'AUDIT_CHECKPOINTS_C77.py',
    'NEGATIVES_CHECKPOINTS_C77.py', 'SELFTEST_C77.py',
    'RUN_REGRESSION_C77.py', 'RUN_MEASUREMENT_C77.py', 'AUDIT_REGRESSION_C77.py',
    'RUN_LIFECYCLE_C77.py', 'AUDIT_LIFECYCLE_C77.py',
    'RUN_CONTEXT_C77.py', 'AUDIT_CONTEXT_C77.py', 'AUDIT_C77.py',
    'README_C77.md', 'SOURCE_FREEZE_C77.json', 'SOURCE_SCOPE_C77.json', 'REQUIREMENTS_SCOPE_C77.json',
}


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
        raise RuntimeError('STOP_C77_' + why)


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
        ck(len(manifest) == 1837 and names == {marker} | {PARENT + '/' + n for n in manifest}, 'PARENT_SCOPE_1837')
        sources = {}
        for name, item in manifest.items():
            data = archive.read(PARENT + '/' + name)
            ck(len(data) == item['bytes'] and sha(data) == item['sha256'], 'PARENT_MEMBER_SHA_' + name)
            if name.startswith('KOD/'):
                sources[name[4:]] = data
        ck(len(sources) == 572, 'PARENT_CODE_572')
        native = json.loads(archive.read(PARENT + '/DOKUMENTACJA/NATIVE_STATUS_C76.json'))
        result = native['measurement']
        ck(native['host'] == 'Darwin'
           and native['status'] == 'PASS_C76_EXPLICIT_OUTCOMES_HISTORICAL_FAILURES_RETAINED'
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
        print('C77_' + name + '_' + line[:1600], flush=True)
    ck(returncode == 0, 'JOB_' + name + '_EXIT_' + str(returncode))


sys.path.insert(0, str(Path(__file__).resolve().parent))
from PACKAGE_C77 import pack, stop_pack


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
    freeze = json.loads(new['SOURCE_FREEZE_C77.json'])
    ck(freeze['parent_zip_sha256'] == PARENT_PIN
       and freeze['parent_files_sha256'] == {n: sha(b) for n, b in old.items()}
       and set(old).isdisjoint(new), 'PARENT_572_ADD_ONLY')
    ck(freeze['new_files_sha256'] == {n: sha(b) for n, b in new.items() if n != 'SOURCE_FREEZE_C77.json'}, 'NEW_RELEASE_FREEZE')
    ck(freeze['current_production_sha256'] == {'CONTROLLER_C77.py': sha(new['CONTROLLER_C77.py'])}, 'PRODUCTION_FREEZE')
    print('C77_PREFLIGHT=PASS_NATIVE_C76_1837_MANIFEST_572_SOURCES_UNCHANGED', flush=True)
    if getattr(args, 'preflight_only', False):
        print('C77_PREFLIGHT_ONLY=PASS_NOT_AN_INSTALLATION', flush=True)
        return
    stage.mkdir()
    code = stage / 'KOD'
    work = stage / 'WORK/C77'
    docs = stage / 'DOKUMENTACJA'
    saved = stage / 'PARENT_REAUDIT/WORK/C76'
    code.mkdir()
    work.mkdir(parents=True)
    docs.mkdir()
    saved.mkdir(parents=True)
    try:
        for name, data in {**old, **new}.items():
            write_once(code / name, data)
        for name in ('README_C77.md', 'SOURCE_FREEZE_C77.json', 'SOURCE_SCOPE_C77.json', 'REQUIREMENTS_SCOPE_C77.json'):
            write_once(docs / name, new[name])
        for name, data in new.items():
            if name.startswith('CLAIM_MATRIX'):
                write_once(docs / name, data)
        with zipfile.ZipFile(parent) as archive:
            for name in archive.namelist():
                relative = name[len(PARENT + '/'):]
                if relative.startswith('WORK/C76/'):
                    write_once(saved / relative[len('WORK/C76/'):], archive.read(name))
        print('C77_EXECUTION_HOST=' + platform.system(), flush=True)
        parent_reports = {
            'measurement': saved / 'MEASUREMENT/AUDIT_RESULT_C76.json',
            'lifecycle': saved / 'LIFECYCLE/AUDIT_RESULT_LIFECYCLE_C76.json',
            'context': saved / 'CONTEXT/AUDIT_RESULT_CONTEXT_C76.json',
        }
        before = {n: json.loads(p.read_text()) for n, p in parent_reports.items()}
        job(code, 'AUDIT_C76.py', ['--work', saved / 'MEASUREMENT', '--code', code, '--verify-summary'], docs / 'PARENT_MEASUREMENT.log')
        job(code, 'AUDIT_LIFECYCLE_C76.py', ['--work', saved / 'LIFECYCLE', '--code', code], docs / 'PARENT_LIFECYCLE.log')
        job(code, 'AUDIT_CONTEXT_C76.py', ['--work', saved / 'CONTEXT', '--code', code], docs / 'PARENT_CONTEXT.log')
        ck(before == {n: json.loads(p.read_text()) for n, p in parent_reports.items()}, 'PARENT_SUMMARIES_EXACT')
        write_once(docs / 'PARENT_REAUDIT_C76.json', (js({'status': 'PASS_C77_NATIVE_C76_REAUDIT', 'parent_zip_sha256': PARENT_PIN,
                   'manifest_entries': 1837, 'source_files': 572, 'native_sigkills_reaudited': 26,
                   'new_sigkills_in_parent_reaudit': 0, 'exact_summary_matches': sorted(before)}) + '\n').encode())

        checkpoints = work / 'CHECKPOINTS'
        regression = work / 'REGRESSION'
        life = work / 'LIFECYCLE'
        context = work / 'CONTEXT'
        plan = [
            ('REPRO_NO_CP_C76.py', work / 'REPRO_C76', 600),
            ('RUN_CHECKPOINTS_C77.py', checkpoints, 1800),
            ('AUDIT_CHECKPOINTS_C77.py', checkpoints, 900),
            ('NEGATIVES_CHECKPOINTS_C77.py', checkpoints, 900),
            ('SELFTEST_C77.py', checkpoints, 600),
            ('RUN_REGRESSION_C77.py', regression, 7200),
            ('AUDIT_REGRESSION_C77.py', regression, 900),
            ('NEGATIVES_C76.py', regression, 900),
            ('RUN_LIFECYCLE_C77.py', life, 2400),
            ('AUDIT_LIFECYCLE_C77.py', life, 900),
            ('SELFTEST_C76.py', life, 600),
            ('RUN_CONTEXT_C77.py', context, 1200),
            ('AUDIT_CONTEXT_C77.py', context, 900),
        ]
        for name, target, timeout in plan:
            arguments = ['--work', target]
            if name not in ('SELFTEST_C76.py', 'SELFTEST_C77.py'):
                arguments += ['--code', code]
            job(code, name, arguments, docs / (name[:-3] + '.log'), timeout)
        job(code, 'AUDIT_REGRESSION_C77.py', ['--work', regression, '--code', code, '--verify-summary'], docs / 'VERIFY_FINAL.log')
        job(code, 'AUDIT_C77.py', ['--work', work, '--code', code], docs / 'AUDIT_C77.log')
        read = lambda path: json.loads(path.read_text())
        reports = {
            'reproduction': read(work / 'REPRO_C76/REPRO_RESULT.json'),
            'checkpoints': read(checkpoints / 'AUDIT_RESULT_CHECKPOINTS_C77.json'),
            'checkpoint_negatives': read(checkpoints / 'NEGATIVE_RESULT_CHECKPOINTS_C77.json'),
            'checkpoint_runtime': read(checkpoints / 'SELFTEST_RESULT_C77.json'),
            'regression': read(regression / 'AUDIT_RESULT_REGRESSION_C77.json'),
            'regression_negatives': read(regression / 'NEGATIVE_RESULT_C76.json'),
            'lifecycle': read(life / 'AUDIT_RESULT_LIFECYCLE_C77.json'),
            'outcome_runtime': read(life / 'SELFTEST_RESULT_C76.json'),
            'context': read(context / 'AUDIT_RESULT_CONTEXT_C77.json'),
            'current_completion': read(work / 'AUDIT_RESULT_C77.json'),
        }
        ck(reports['reproduction']['status'] == 'REPRODUCED_C76_UNHANDLED_NO_CHECKPOINT', 'PARENT_BUG_REPRODUCED')
        ck(reports['current_completion']['status'] == 'PASS_C77_CURRENT_CHECKPOINT_COMPLETION_AND_REGRESSION', 'FINAL_CURRENT_COMPLETION')
        for key in ('checkpoints', 'checkpoint_negatives', 'checkpoint_runtime'):
            ck(reports[key]['status'].startswith('PASS_C77'), 'NEW_CHECK_' + key)
        checkpoint_result = reports['checkpoints']
        ck(checkpoint_result['scenarios'] == 4 and checkpoint_result['delta_subsets'] == 30
           and checkpoint_result['checkpoint_refusals'] == 2 and checkpoint_result['real_sigkills'] == 2
           and checkpoint_result['child_effects'] == 2, 'FOUR_CURRENT_CHECKPOINT_SCENARIOS')
        result = reports['regression']
        ck(result['status'] == 'PASS_C77_REGRESSION_HISTORY_RETAINED'
           and result['complete_arms'] == result['same_physical_and_causal_history_pairs'] == 12
           and result['counts']['verified_labels_correct'] == 288
           and result['counts']['EFFECT_CONTRADICTED'] == 14
           and result['original_c75_correctness_gate_passed'] is False
           and reports['regression_negatives']['count'] == 16
           and reports['outcome_runtime']['count'] == 8
           and reports['lifecycle']['real_sigkills'] == 22
           and reports['context']['real_sigkills'] == 4
           and reports['context']['stale_certificates_issued'] == 0, 'OUTCOME_SCOPE_AND_REGRESSION')
        ck(all((code / n).read_bytes() == b for n, b in {**old, **new}.items())
           and file_sha(parent) == PARENT_PIN, 'ALL_SOURCE_BYTES_UNCHANGED')
        status = {'status': 'PASS_C77_CHECKPOINT_REFUSAL_AND_C76_REGRESSION',
                  'host': platform.system(), 'parent_sha256': PARENT_PIN, 'parent_sources_preserved': 572,
                  'reports': reports, 'full_current_p1_acceptance': False,
                  'scope': 'AS_FILED_CLAIM_3_CHECKPOINT_REFUSAL_REPAIR_WITH_UNCHANGED_C76_REGRESSION',
                  'limits': ['NOT_A_NEW_FULL_P1_ACCEPTANCE', 'SYNTHETIC_DECLARED_SCHEMAS',
                             'NO_COST_ADVANTAGE_CLAIM', 'NO_COMPENSATION_OR_PREVENTION_CLAIM',
                             'TRUSTED_SERVICES_PYTHON_GUARD_SINGLE_HOST']}
        write_once(docs / 'NATIVE_STATUS_C77.json', (json.dumps(status, indent=2, sort_keys=True) + '\n').encode())
        n, h = pack(code, work, docs, output)
        print('C77_SOURCE=PASS_572_PARENT_FILES_UNCHANGED', flush=True)
        print('C77_REGRESSION=' + js({'counts': result['counts'], 'physical_cost_and_historical_errors': result['physical_cost_and_historical_errors']}), flush=True)
        print('C77_CHECKPOINTS=' + js({k: v for k, v in reports['checkpoints'].items() if k != 'cases'}), flush=True)
        print('C77_RESULT_MANIFEST=' + str(n) + '_OF_' + str(n) + '_PASS', flush=True)
        print('C77_RESULT_SHA256=' + h, flush=True)
        print('C77_RESULT_FILE=' + str(output), flush=True)
        print('C77_FINAL=PASS_CHECKPOINT_REFUSAL_REPAIR_FULL_CURRENT_ACCEPTANCE_OPEN', flush=True)
    except BaseException as error:
        stop_pack(stop, docs, work, error, code)
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name in ('package', 'pin', 'base'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--preflight-only', action='store_true')
    install(parser.parse_args())
