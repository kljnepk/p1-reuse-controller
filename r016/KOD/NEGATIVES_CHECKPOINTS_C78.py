"""Real checkpoint-evidence mutations, including fully rehashed local records.

Each mutation is applied to a temporary copy. The accepted source evidence is
never changed. Only the independent checkpoint auditor is invoked.
"""
import argparse
import hashlib
import hmac
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from AUDIT_CHECKPOINTS_C78 import audit_case, ck, dg, js, read


def database(root, name='MACHINE.sqlite'):
    connection = sqlite3.connect(Path(root) / name)
    connection.row_factory = sqlite3.Row
    return connection


def rechain(connection):
    previous = '0' * 64
    for row in connection.execute('SELECT * FROM events ORDER BY seq').fetchall():
        digest = dg({'domain': row['domain'], 'op': row['op'], 'payload': json.loads(row['payload']), 'prev': previous})
        connection.execute('UPDATE events SET prev=?,digest=? WHERE seq=?', (previous, digest, row['seq']))
        previous = digest


def drop_trigger(connection, name):
    sql = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()[0]
    connection.execute('DROP TRIGGER ' + name)
    return sql


def forge_refusal(root, change, sync_data=None):
    connection = database(root)
    try:
        trigger = drop_trigger(connection, 'c77_no_refusal_update')
        row = connection.execute('SELECT * FROM c77_checkpoint_refusals').fetchone()
        body = json.loads(row['body'])
        change(body)
        connection.execute('UPDATE c77_checkpoint_refusals SET body=?,digest=? WHERE job=?', (js(body), dg(body), row['job']))
        connection.execute('UPDATE events SET payload=? WHERE seq=?',
                           (js({'job': body['job'], 'refusal_sha': dg(body), 'reason': body['reason']}), row['event_seq']))
        if sync_data:
            saved = connection.execute('SELECT data FROM l_repairs WHERE id=?', (row['job'],)).fetchone()
            data = json.loads(saved[0])
            sync_data(data, body)
            connection.execute('UPDATE l_repairs SET data=? WHERE id=?', (js(data), row['job']))
        rechain(connection)
        connection.execute(trigger)
        connection.commit()
    finally:
        connection.close()


def forge_replay(root, change):
    connection = database(root)
    try:
        row = connection.execute('SELECT * FROM c70_replays ORDER BY rowid LIMIT 1').fetchone()
        body = json.loads(row['body'])
        change(body)
        connection.execute('UPDATE c70_replays SET body=?,digest=? WHERE id=?', (js(body), dg(body), row['id']))
        connection.execute('UPDATE l_subsets SET record=? WHERE paid_id=?', (js(body), row['id']))
        for event in connection.execute("SELECT seq,payload FROM events WHERE op='70_REPLAY_PLANNED'").fetchall():
            payload = json.loads(event['payload'])
            if payload['id'] == row['id']:
                payload['record_sha'] = dg(body)
                payload['stage'] = body['stage']
                connection.execute('UPDATE events SET payload=? WHERE seq=?', (js(payload), event['seq']))
        rechain(connection)
        connection.commit()
    finally:
        connection.close()


def execute(root, sql, args=(), name='MACHINE.sqlite'):
    connection = database(root, name)
    try:
        connection.execute(sql, args)
        connection.commit()
    finally:
        connection.close()


def missing_refusal(root):
    connection = database(root)
    try:
        trigger = drop_trigger(connection, 'c77_no_refusal_delete')
        connection.execute('DELETE FROM c77_checkpoint_refusals')
        connection.execute(trigger)
        connection.commit()
    finally:
        connection.close()


def duplicate_refusal_event(root):
    connection = database(root)
    try:
        row = connection.execute("SELECT * FROM events WHERE op='77_CHECKPOINT_REFUSED'").fetchone()
        connection.execute('INSERT INTO events(domain,op,payload,prev,digest) VALUES(?,?,?,?,?)',
                           (row['domain'], row['op'], row['payload'], '', ''))
        rechain(connection)
        connection.commit()
    finally:
        connection.close()


def forge_target_label(root):
    connection = database(root, 'LIVE_TARGET/PHYSICAL.sqlite')
    try:
        row = connection.execute('SELECT * FROM origins ORDER BY seq DESC LIMIT 1').fetchone()
        receipt = json.loads(row['receipt'])
        receipt['label'] = 'DENY' if receipt['label'] == 'ALLOW' else 'ALLOW'
        key = read(Path(root) / 'PRIVATE/TARGET.json')['key']
        unsigned = {name: value for name, value in receipt.items() if name != 'signature'}
        receipt['signature'] = hmac.new(key.encode(), js(unsigned).encode(), hashlib.sha256).hexdigest()
        connection.execute('UPDATE origins SET receipt=? WHERE id=?', (js(receipt), row['id']))
        for entry in connection.execute("SELECT seq,body FROM wire WHERE path='/origin'").fetchall():
            if json.loads(entry['body'])['id'] == row['id']:
                connection.execute('UPDATE wire SET reply=? WHERE seq=?', (js(receipt), entry['seq']))
        connection.commit()
    finally:
        connection.close()


def forge_success(root):
    connection = database(root)
    try:
        trigger = drop_trigger(connection, 'c76_no_result_update')
        row = connection.execute("SELECT * FROM c76_results WHERE request_id='order/mismatching/94'").fetchone()
        body = json.loads(row['body'])
        body['ok'] = True
        body['status'] = 'EFFECT_CONFIRMED'
        connection.execute('UPDATE c76_results SET body=?,digest=? WHERE request_id=?', (js(body), dg(body), row['request_id']))
        connection.execute('UPDATE events SET payload=? WHERE seq=?',
                           (js({'request_id': row['request_id'], 'result_sha': dg(body), 'status': body['status']}), row['event_seq']))
        rechain(connection)
        connection.execute(trigger)
        connection.commit()
    finally:
        connection.close()


def snapshot_missing_refusal(root):
    faults = read(Path(root) / 'FAULT_EVIDENCE.json')
    fault = next(item for item in faults if item['where'] == 'CHECKPOINT_REFUSAL_DURABLE')
    connection = database(root, 'SNAPSHOT_' + fault['tag'] + '.sqlite')
    try:
        trigger = drop_trigger(connection, 'c77_no_refusal_delete')
        connection.execute('DELETE FROM c77_checkpoint_refusals')
        connection.execute(trigger)
        connection.commit()
    finally:
        connection.close()


def bad_restart_digest(root):
    path = Path(root) / 'RESTART_STABILITY.json'
    body = read(path)
    body['before_sha256'] = '0' * 64
    path.write_text(js(body) + '\n')


def missing_current_status(root):
    connection = database(root, 'LIVE_A/PHYSICAL.sqlite')
    try:
        for row in connection.execute("SELECT seq,reply FROM wire WHERE path='/status'").fetchall():
            if json.loads(row['reply'])['version'] == 2:
                connection.execute('DELETE FROM wire WHERE seq=?', (row['seq'],))
        connection.commit()
    finally:
        connection.close()


def run(work, code):
    work, code = Path(work), Path(code)
    for variant in ('DEFAULT_CP2', 'EARLIER_CP1', 'NO_LEGAL_CP', 'RESTART_NO_CP'):
        audit_case(work / variant, code)
    cases = [
        ('REFUSAL_REHASHED_FALSE_EMPTY_H', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(hypotheses_exhausted=True),
                                   lambda data, body: data.update(hypotheses_exhausted=True)), 'NO_FALSE_EMPTY_H'),
        ('REFUSAL_REHASHED_WRONG_REASON', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(reason='EMPTY_DECLARED_H'),
                                   lambda data, body: data.update(off_reason=body['reason'])), 'TYPED_CHECKPOINT_REFUSAL'),
        ('REFUSAL_REHASHED_LEGAL_VERSIONS', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: [body['statuses'][role].update(version=1) for role in ('A', 'B')]), 'ACTUALLY_NO_LEGAL_CHECKPOINT'),
        ('REFUSAL_REHASHED_FOREIGN_E1', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(source_binding_sha='0' * 64)), 'REFUSAL_ORIGINAL_SOURCE'),
        ('REFUSAL_REHASHED_FALSE_CONTEXT', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body['statuses']['A'].update(context='FORGED_CONTEXT')), 'ACTUAL_SERVICE_STATUS_A'),
        ('REFUSAL_REHASHED_HIDDEN_CHECKPOINT', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(checkpoints=body['checkpoints'][:1])), 'REFUSAL_ORIGINAL_SOURCE'),
        ('REFUSAL_REHASHED_WRONG_MODE', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(mode='ACTIVE_CHECKPOINT')), 'REFUSAL_PLANNED_SUBSET'),
        ('REFUSAL_REHASHED_FOREIGN_PLANNED_ID', 'NO_LEGAL_CP', True,
         lambda root: forge_refusal(root, lambda body: body.update(planned_id='FORGED:UNEXECUTED')), 'REFUSAL_EXACT_PLANNED_ID'),
        ('REFUSAL_RECORD_DELETED', 'NO_LEGAL_CP', False, missing_refusal, 'ONE_DURABLE_CHECKPOINT_REFUSAL'),
        ('REFUSAL_DUPLICATE_EVENT_RECHAINED', 'NO_LEGAL_CP', True, duplicate_refusal_event, 'REFUSAL_ONE_EVENT_BIND'),
        ('REPLAY_REHASHED_NOT_LATEST_LEGAL', 'EARLIER_CP1', True,
         lambda root: forge_replay(root, lambda body: body['versions_checked']['B'].update(version=1)), 'LATEST_LEGAL_CHECKPOINT'),
        ('REPLAY_REHASHED_WRONG_PREPARED', 'EARLIER_CP1', True,
         lambda root: forge_replay(root, lambda body: body['trial_state']['prepared'].update({next(iter(body['trial_state']['prepared'])): -999})), 'DUAL_REPRESENTATION_SUBSTITUTION'),
        ('REPLAY_REHASHED_FOREIGN_SOURCE', 'EARLIER_CP1', True,
         lambda root: forge_replay(root, lambda body: body.update(source_binding_sha='0' * 64)), 'REPLAY_ORIGINAL_BIND'),
        ('REPLAY_REHASHED_INVENTED_STATUS', 'EARLIER_CP1', True,
         lambda root: forge_replay(root, lambda body: body['versions_checked']['A'].update(version=99)), 'ACTUAL_SERVICE_STATUS_A'),
        ('PHYSICAL_FALSE_LABEL_RESIGNED', 'DEFAULT_CP2', True, forge_target_label, 'PHYSICAL_TARGET_TRUTH'),
        ('ACTUAL_CHILD_EFFECT_DELETED', 'DEFAULT_CP2', False,
         lambda root: execute(root, 'DELETE FROM effects WHERE id=(SELECT id FROM effects LIMIT 1)', name='LIVE_TARGET/PHYSICAL.sqlite'), 'CHILD_EFFECT_EXACT_SET_NO_DUPLICATE'),
        ('HISTORICAL_FAILURE_CHANGED_TO_SUCCESS_REHASHED', 'NO_LEGAL_CP', True, forge_success, '76_NO_FALSE_SUCCESS_OR_COMPENSATION'),
        ('DURABLE_CRASH_SNAPSHOT_REFUSAL_MISSING', 'RESTART_NO_CP', False, snapshot_missing_refusal, 'ATOMIC_REFUSAL_AT_CRASH'),
        ('RESTART_BEFORE_DIGEST_FALSE', 'RESTART_NO_CP', False, bad_restart_digest, 'IDEMPOTENT_RESTART_RECORDED_STATE'),
        ('CURRENT_BOOT_ERASED', 'NO_LEGAL_CP', False,
         lambda root: execute(root, 'DELETE FROM c77_boots WHERE pid=(SELECT min(pid) FROM c77_boots)'), 'CURRENT_ALL_ACTUAL_BOOTS'),
        ('ACTUAL_INCOMPATIBLE_STATUS_ERASED', 'NO_LEGAL_CP', False, missing_current_status, 'STATUS_BEFORE_AFTER_REAL_TRANSITION'),
    ]
    rejected = []
    for name, variant, resealed, mutate, expected in cases:
        with tempfile.TemporaryDirectory(prefix='C77_NEG_', dir=work.parent) as temp:
            target = Path(temp) / 'CASE'
            shutil.copytree(work / variant, target)
            mutate(target)
            try:
                audit_case(target, code)
            except AssertionError as error:
                reason = str(error)
                ck(reason.startswith(('AUDIT_C77_', 'AUDIT_C71_', 'AUDIT_C72_')) and expected in reason, 'EXPECTED_NEGATIVE_REASON_' + name + '_' + reason)
                rejected.append({'name': name, 'variant': variant, 'resealed': resealed, 'reason': reason})
            else:
                raise AssertionError('AUDIT_C77_UNEXPECTED_MUTATION_ACCEPT_' + name)
    result = {'status': 'PASS_C77_CHECKPOINT_FALSIFICATIONS', 'count': len(rejected),
              'resealed': sum(item['resealed'] for item in rejected), 'cases': rejected}
    (work / 'NEGATIVE_RESULT_CHECKPOINTS_C78.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(js({key: value for key, value in result.items() if key != 'cases'}))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--work', required=True)
    parser.add_argument('--code', required=True)
    args = parser.parse_args()
    run(args.work, args.code)
