"""Owned, isolated loopback fixture for the three C80 recovery defects.

The supervisor queues public inputs and faults only its own child processes.
No production database state is edited. Snapshots are made after process exit.
"""
import argparse
import hashlib
import json
import os
import platform
import secrets
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from KERNEL_C6D import js, dg, require
from RUN_SCHEMA_C70 import world, queue
from SCHEMA_C70 import Schema
from RUNTIME_C71 import call


def run(code, work, mode):
    code, work = Path(code).resolve(), Path(work).resolve()
    require(not work.exists(), '81_NEW_RECOVERY_DIRECTORY')
    work.mkdir(parents=True)
    (work / 'PRIVATE').mkdir()
    schema, e1, e2, negative, policy, auxiliary = world(0)
    sc = Schema(schema)
    contract = {'profile': 'SCHEMA_LIFECYCLE_C71', 'hypothesis_mode': mode, 'schema': schema,
                'source_id': 'C81/' + mode + '/original', 'e1': e1, 'seed_negative': negative,
                'max_subset_budget': 15, 'max_linear_terms': 4,
                'linear_coefficients': [-4, -3, -2, -1, 1, 2, 3, 4],
                'linear_search_budget': 20000000, 'candidate_budget': 2048, 'max_adaptive_queries': 64}
    (work / 'PUBLIC_CONTRACT.json').write_text(js(contract) + '\n')
    keys = {r: secrets.token_hex(32) for r in ('A', 'B', 'TARGET')}
    tokens = {r: secrets.token_hex(24) for r in keys}
    services, handles, runs, faults = [], [], [], []

    def db(path=None):
        c = sqlite3.connect(str(path or work / 'MACHINE.sqlite'))
        c.row_factory = sqlite3.Row
        return c

    def snapshot(tag):
        source, saved = db(), db(work / ('SNAPSHOT_' + tag + '.sqlite'))
        try:
            source.backup(saved)
        finally:
            source.close()
            saved.close()

    def controller(tag, fault=None, timeout_expected=False):
        log = work / (tag + '.log')
        with log.open('xb') as output:
            args = [sys.executable, '-I', '-B', '-S', str(code / 'CONTROLLER_C81.py'), '--code', str(code), '--work', str(work)]
            if fault:
                args += ['--fault', fault]
            child = subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                if fault:
                    marker = work / ('FAULT_' + fault + '.json')
                    deadline = time.monotonic() + 300
                    while not marker.exists():
                        require(child.poll() is None and time.monotonic() < deadline,
                                '81_FAULT_NOT_REACHED_' + tag + '_' + log.read_text()[-4000:])
                        time.sleep(0.03)
                    evidence = json.loads(marker.read_text())
                    require(evidence['pid'] == child.pid, '81_OWNED_FAULT_PID')
                    child.kill()
                    rc = child.wait(timeout=15)
                    require(rc == -9, '81_REAL_SIGKILL')
                    marker.rename(work / (tag + '_FAULT.json'))
                    faults.append({**evidence, 'tag': tag, 'returncode': rc})
                    snapshot(tag)
                else:
                    rc = child.wait(timeout=360)
                    if timeout_expected:
                        require(rc != 0 and 'TimeoutError' in log.read_text(), '81_REAL_MONITOR_TIMEOUT')
                        snapshot(tag)
                    else:
                        require(rc == 0, '81_RUN_' + tag + '_' + log.read_text()[-5000:])
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=15)
        runs.append({'tag': tag, 'pid': child.pid, 'returncode': rc, 'timeout_expected': timeout_expected})

    def candidate():
        c = db()
        try:
            seen = {r[0] for r in c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}
            seen |= {r[0] for r in c.execute('SELECT coord FROM l_inbox')}
            for cert in c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND status='ACTIVE' ORDER BY label"):
                for q in sc.box_points(json.loads(cert['box'])):
                    if js(q) not in seen:
                        return q
            raise AssertionError('C81_NO_NOVEL_FULL_STATE_CANDIDATE')
        finally:
            c.close()

    def durable_view():
        c = db()
        try:
            tables = ('events', 'paid', 'l_subsets', 'l_repairs', 'family', 'certificates', 'l_inbox',
                      'l_outbox', 'receiver', 'c76_results', 'blind_monitor', 'c81_monitors', 'c81_refusals')
            return {t: [list(r) for r in c.execute('SELECT * FROM ' + t + ' ORDER BY rowid')] for t in tables}
        finally:
            c.close()

    stopped = False
    try:
        for role in ('A', 'B', 'TARGET'):
            directory = work / ('LIVE_' + role)
            directory.mkdir()
            config = {'role': role, 'schema': schema, 'key': keys[role], 'admin_token': tokens[role]}
            if role == 'TARGET':
                config.update(policy=policy, upstream_keys={r: keys[r] for r in ('A', 'B')},
                              peer_ready={r: str(work / ('LIVE_' + r) / 'READY.json') for r in ('A', 'B')})
            path = work / 'PRIVATE' / (role + '.json')
            path.write_text(js(config) + '\n')
            log = (directory / 'SERVICE.log').open('xb')
            handles.append(log)
            child = subprocess.Popen([sys.executable, '-I', '-B', '-S', str(code / 'SERVICE_C71.py'),
                                      '--work', str(directory), '--config', str(path)], stdout=log, stderr=subprocess.STDOUT)
            services.append(child)
            deadline = time.monotonic() + 20
            while not (directory / 'READY.json').exists():
                require(child.poll() is None and time.monotonic() < deadline, '81_SERVICE_START_' + role)
                time.sleep(0.03)
        controller('INITIALIZE')
        queue(work, 'mismatch', e2)
        for tag, point in [('SUBSET_BEFORE', 'C81_SUBSET_BEFORE_ATOMIC'),
                           ('SUBSET_INSIDE', 'C81_SUBSET_INSERT_UNCOMMITTED'), ('SUBSET_AFTER', 'SUBSET_DURABLE')]:
            controller(tag, point)
        controller('REPAIR_RECOVERED')
        queue(work, 'monitor/probe', candidate())
        for tag, point in [('MONITOR_BEFORE', 'C81_MONITOR_BEFORE_ARM'),
                           ('MONITOR_ARM_INSIDE', 'C81_MONITOR_ARM_UNCOMMITTED'), ('MONITOR_ARMED', 'C81_MONITOR_ARMED')]:
            controller(tag, point)
        # SIGSTOP affects only this fixture's TARGET process. It is always resumed.
        services[2].send_signal(signal.SIGSTOP)
        stopped = True
        try:
            controller('MONITOR_TIMEOUT', timeout_expected=True)
        finally:
            services[2].send_signal(signal.SIGCONT)
            stopped = False
        target = json.loads((work / 'LIVE_TARGET/READY.json').read_text())
        call(target, '/status', {})  # Wait for the same service to finish the queued origin.
        for tag, point in [('MONITOR_PAID', 'C81_MONITOR_PAID'),
                           ('MONITOR_OBSERVED_INSIDE', 'C81_MONITOR_OBSERVED_UNCOMMITTED'),
                           ('MONITOR_FINISHED', 'C81_MONITOR_FINISHED')]:
            controller(tag, point)
        controller('MONITOR_RECOVERED')
        queue(work, 'stale/unsent', candidate())
        controller('OUTBOX_PREPARED', 'BATCH_READY')
        transition = call(target, '/advance', {'token': tokens['TARGET']})
        require(transition == {'old': 1, 'new': 2}, '81_ONE_TARGET_TRANSITION')
        for tag, point in [('REFUSAL_BEFORE', 'C81_REFUSAL_BEFORE_DURABLE'),
                           ('REFUSAL_INSIDE', 'C81_REFUSAL_UNCOMMITTED'), ('REFUSAL_AFTER', 'C81_REFUSAL_DURABLE'),
                           ('RESULT_BEFORE', 'RESULT_BEFORE_DURABLE'), ('RESULT_AFTER', 'RESULT_DURABLE')]:
            controller(tag, point)
        controller('REFUSAL_RECOVERED')
        before = durable_view()
        controller('IDEMPOTENT_RESTART_1')
        controller('IDEMPOTENT_RESTART_2')
        require(before == durable_view(), '81_RESTART_NO_DUPLICATES')
        report = {'status': 'C81_RECOVERY_EXECUTION_COMPLETE_PENDING_INDEPENDENT_AUDIT', 'host': platform.system(),
                  'mode': mode, 'controller_entrypoint': 'CONTROLLER_C81.py',
                  'current_controller_sha256': hashlib.sha256((code / 'CONTROLLER_C81.py').read_bytes()).hexdigest(),
                  'controller_runs': runs, 'real_sigkills': len(faults), 'real_monitor_timeouts': 1,
                  'service_pids': [p.pid for p in services], 'services_started_once': True,
                  'target_transition': transition, 'idempotent_view_sha256': dg(before)}
        (work / 'FAULT_EVIDENCE.json').write_text(json.dumps(faults, sort_keys=True, indent=2) + '\n')
        (work / 'RUN_RECOVERY_C81.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print(js({k: v for k, v in report.items() if k != 'controller_runs'}), flush=True)
    finally:
        if stopped:
            services[2].send_signal(signal.SIGCONT)
        for child in services:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=15)
        for handle in handles:
            handle.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--code', required=True)
    parser.add_argument('--work', required=True)
    parser.add_argument('--mode', choices=('ACTIVE', 'CONSENSUS'), required=True)
    args = parser.parse_args()
    run(args.code, args.work, args.mode)
