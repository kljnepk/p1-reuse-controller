"""Independent C77 checkpoint evidence audit.

Only JSON/SQLite, cryptographic hashes, and the independent C76 outcome auditor
are used. No production controller, adapter, schema, or worker is imported.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import hmac
import itertools
import json
import sqlite3
import sys
from contextlib import ExitStack
from pathlib import Path


CASES = ('DEFAULT_CP2', 'EARLIER_CP1', 'NO_LEGAL_CP', 'RESTART_NO_CP')


def js(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def dg(value):
    return hashlib.sha256(js(value).encode()).hexdigest()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ck(condition, reason):
    if not condition:
        raise AssertionError('AUDIT_C77_' + reason)


def read(path):
    return json.loads(Path(path).read_text())


def db(path):
    path = Path(path)
    ck(path.is_file(), 'DATABASE_MISSING_' + path.name)
    connection = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    connection.row_factory = sqlite3.Row
    ck(connection.execute('PRAGMA integrity_check').fetchall()[0][0] == 'ok', 'SQLITE_INTEGRITY')
    ck(not connection.execute('PRAGMA foreign_key_check').fetchall(), 'SQLITE_FOREIGN_KEYS')
    return connection


def get(value, path):
    for part in path.split('.'):
        value = value[part]
    return value


def setv(value, path, replacement):
    parts = path.split('.')
    for part in parts[:-1]:
        value = value.setdefault(part, {})
    value[parts[-1]] = replacement


def clone(value):
    return json.loads(js(value))


def encoded(coord, fields, roles=('A', 'B')):
    return {field['path']: get(coord, field['path']) * field['multiplier'] + field['offset']
            for field in fields if field['role'] in roles}


def truth(coord, policy):
    g1 = policy['g1']
    allowed = sum(get(coord, term['field']) * term['coefficient'] for term in g1['terms']) == g1['value']
    allowed = allowed and all(get(coord, term['field']) != term['value'] for term in policy.get('exclude', []))
    allowed = allowed and sum(get(coord, term['field']) * term['coefficient'] for term in policy['terms']) >= policy['threshold']
    return 'ALLOW' if allowed else 'DENY'


def audit_events(connection):
    events = [dict(row) for row in connection.execute('SELECT * FROM events ORDER BY seq')]
    previous = '0' * 64
    byop = collections.defaultdict(list)
    for event in events:
        content = {'domain': event['domain'], 'op': event['op'],
                   'payload': json.loads(event['payload']), 'prev': previous}
        ck(event['prev'] == previous and event['digest'] == dg(content), 'EVENT_CHAIN')
        previous = event['digest']
        byop[event['op']].append(event)
    return events, byop


def audit_physical(work, contract, services):
    schema = contract['schema']
    fields = schema['fields']
    configs = {role: read(work / 'PRIVATE' / (role + '.json')) for role in services}
    ready = {role: read(work / ('LIVE_' + role) / 'READY.json') for role in services}
    origins, wire, transitions = {}, {}, {}
    for role, connection in services.items():
        ck(configs[role]['schema'] == schema and configs[role]['role'] == role, 'PHYSICAL_SCHEMA_BIND')
        ck(ready[role]['schema_sha'] == dg(schema), 'READY_SCHEMA_BIND')
        origins[role] = {row['id']: dict(row) for row in connection.execute('SELECT * FROM origins ORDER BY seq')}
        wire[role] = [dict(row) for row in connection.execute('SELECT * FROM wire ORDER BY seq')]
        transitions[role] = [dict(row) for row in connection.execute('SELECT * FROM transitions ORDER BY seq')]
        for ident, row in origins[role].items():
            request, receipt = json.loads(row['request']), json.loads(row['receipt'])
            unsigned = {key: value for key, value in receipt.items() if key != 'signature'}
            signed = hmac.new(configs[role]['key'].encode(), js(unsigned).encode(), hashlib.sha256).hexdigest()
            ck(row['request_sha'] == dg(request) and receipt['signature'] == signed, 'PHYSICAL_REQUEST_SIGNATURE')
            ck(receipt['id'] == ident == request['id'] and receipt['coord'] == request['coord'], 'PHYSICAL_COORD_ID')
            ck(receipt['epoch'] == ready[role]['epoch'] and receipt['schema_sha'] == dg(schema), 'PHYSICAL_EPOCH_SCHEMA')
            ck(all(type(get(request['coord'], field['path'])) is int and
                   get(request['coord'], field['path']) in field['values'] for field in fields), 'PHYSICAL_DOMAIN')
            matches = [entry for entry in wire[role] if entry['path'] == '/origin' and entry['status'] == 200
                       and json.loads(entry['body']) == request and json.loads(entry['reply']) == receipt]
            ck(matches, 'PHYSICAL_HTTP_ORIGIN_REQUIRED')
            if role == 'TARGET':
                ck(request['prepared'] == encoded(request['coord'], fields), 'TARGET_PREPARED_COHERENCE')
                ck(receipt['prepared_sha'] == dg(request['prepared']) and
                   receipt['label'] == truth(request['coord'], configs[role]['policy']), 'PHYSICAL_TARGET_TRUTH')
                ck(receipt['phase'] == receipt['version'], 'TARGET_GENERATION')
            else:
                ck(receipt['label'] == 'ALLOW' and receipt['prepared'] == encoded(request['coord'], fields, (role,)), 'UPSTREAM_PREPARATION')
                if role == 'B':
                    ck(request['prior_prepared'] == encoded(request['coord'], fields, ('A',)), 'UPSTREAM_B_INPUT')
        # Every successful physical call is bound to an origin; repeated transport
        # calls must reproduce the exact request and receipt, never a new effect.
        for entry in wire[role]:
            ck(entry['status'] == 200, 'NO_HIDDEN_SERVICE_FAILURE')
            if entry['path'] == '/origin':
                request, receipt = json.loads(entry['body']), json.loads(entry['reply'])
                actual = origins[role].get(request['id'])
                ck(actual and json.loads(actual['request']) == request and json.loads(actual['receipt']) == receipt, 'WIRE_ORIGIN_EXACT')
    return configs, ready, origins, wire, transitions


def audit_paid(connection, origins, byop):
    paid = {row['id']: dict(row) for row in connection.execute("SELECT * FROM paid WHERE domain='JOINT'")}
    calls = {row['id']: dict(row) for row in connection.execute('SELECT * FROM c70_calls')}
    ck(set(paid) == set(calls) == set(origins['TARGET']), 'EXACT_PHYSICAL_PAID_SET')
    observations = [event for event in byop.get('PAID', []) if event['domain'] == 'JOINT']
    ck(len(observations) == len(paid), 'EXACT_PAID_EVENT_COUNT')
    paid_events = {json.loads(event['payload'])['id']: event for event in observations}
    ck(set(paid_events) == set(paid), 'EXACT_PAID_EVENT_SET')
    for ident, row in paid.items():
        raw, request = json.loads(row['receipt']), json.loads(calls[ident]['body'])
        receipt = json.loads(origins['TARGET'][ident]['receipt'])
        ck(calls[ident]['digest'] == dg(request) and request == json.loads(origins['TARGET'][ident]['request']), 'PAID_CALL_BIND')
        ck(row['receipt_sha'] == dg(raw) and raw['join_receipt'] == receipt and raw['request_sha'] == dg(request), 'PAID_RECEIPT_BIND')
        ck(raw['coord'] == json.loads(row['coord']) == request['coord'] and raw['label'] == row['label'] == receipt['label'] and
           row['mode'] == request['mode'], 'PAID_COORD_LABEL_MODE')
        expected = {'id': ident, 'coord': raw['coord'], 'label': row['label'], 'mode': row['mode'], 'receipt_sha': row['receipt_sha']}
        ck(json.loads(paid_events[ident]['payload']) == expected, 'PAID_EVENT_BIND')
    return paid, calls, paid_events


def audit_original(connection, target, contract, origins, paid):
    rows = list(connection.execute('SELECT * FROM c70_original'))
    ck(len(rows) == 1, 'ONE_ORIGINAL_E1')
    original = json.loads(rows[0]['body'])
    ck(rows[0]['digest'] == dg(original), 'ORIGINAL_DIGEST')
    ck(original['id'] == contract['source_id'] and original['coord'] == contract['e1'], 'ORIGINAL_SOURCE_CONTRACT')
    source = paid.get(original['id'])
    ck(source and source['mode'] == 'ORIGINAL_E1' and original['label'] == source['label'] and
       original['receipt_sha'] == source['receipt_sha'], 'ORIGINAL_PHYSICAL_SOURCE')
    ck(sum(row['mode'] == 'ORIGINAL_E1' for row in paid.values()) == 1, 'NO_REBUILT_ORIGINAL')
    ck(original['checkpoints'] == json.loads(source['receipt'])['join_receipt']['checkpoints'], 'ORIGINAL_CHECKPOINT_RECEIPT')
    checkpoints = {checkpoint['body']['id']: checkpoint for checkpoint in original['checkpoints']}
    ck(len(checkpoints) == 2 and {item['body']['stage'] for item in checkpoints.values()} == {1, 2}, 'TWO_ORIGINAL_CHECKPOINTS')
    fields = contract['schema']['fields']
    for ident, checkpoint in checkpoints.items():
        body = checkpoint['body']
        local = connection.execute('SELECT * FROM checkpoints WHERE id=?', (ident,)).fetchone()
        remote = target.execute('SELECT * FROM checkpoints WHERE id=?', (ident,)).fetchone()
        ck(checkpoint['digest'] == dg(body) and local and remote, 'CHECKPOINT_HASH_AND_PRESENCE')
        ck(local['details'] == js(checkpoint) and local['source'] == original['id'] and local['stage'] == body['stage'], 'CHECKPOINT_LOCAL_SOURCE')
        ck(remote['body'] == js(body) and remote['digest'] == checkpoint['digest'], 'CHECKPOINT_ACTUAL_REMOTE_BYTES')
        roles = ('A',) if body['stage'] == 1 else ('A', 'B')
        ck(body['request'] == original['coord'] and body['prepared'] == encoded(original['coord'], fields, roles), 'CHECKPOINT_STATE_COHERENCE')
        ck(set(body['mutable']) == {field['path'] for field in fields} and body['schema_sha'] == dg(contract['schema']), 'CHECKPOINT_SCHEMA')
        ck(set(body['versions']) == set(body['epochs']) == set(roles), 'CHECKPOINT_UPSTREAM_SCOPE')
        for role in roles:
            upstream = json.loads(origins[role][original['id'] + '/' + role]['receipt'])
            ck(body['upstream_receipts'][role] == upstream and body['versions'][role] == upstream['version'] and
               body['epochs'][role] == upstream['epoch'], 'CHECKPOINT_UPSTREAM_PROVENANCE')
    return original, checkpoints


def eligible_checkpoints(checkpoints, schema, statuses, updates):
    eligible = []
    for checkpoint in checkpoints.values():
        body = checkpoint['body']
        if body['context'] != schema['context'] or not set(updates) <= set(body['mutable']):
            continue
        if all(statuses[role]['version'] == version and statuses[role]['epoch'] == body['epochs'][role]
               and statuses[role]['context'] == body['context'] for role, version in body['versions'].items()):
            eligible.append(checkpoint)
    return eligible


def actual_statuses(statuses, wire, schema):
    ck(set(statuses) == {'A', 'B'}, 'STATUS_ROLE_SET')
    for role, status in statuses.items():
        ck(status['role'] == role and status['schema_sha'] == dg(schema), 'STATUS_ROLE_SCHEMA')
        ck(any(entry['path'] == '/status' and entry['status'] == 200 and json.loads(entry['reply']) == status
               for entry in wire[role]), 'ACTUAL_SERVICE_STATUS_' + role)


def audit_replays(connection, contract, original, checkpoints, paid, calls, origins, wire):
    rows = {row['id']: dict(row) for row in connection.execute('SELECT * FROM c70_replays')}
    expected = {ident for ident, row in paid.items() if row['mode'] in ('DELTA_SUBSET', 'ACTIVE_CHECKPOINT')}
    ck(set(rows) == expected, 'REPLAY_EXACT_PHYSICAL_SET')
    fields = contract['schema']['fields']
    stages = []
    for ident, row in rows.items():
        record = json.loads(row['body'])
        request = json.loads(calls[ident]['body'])
        checkpoint = checkpoints.get(record['checkpoint']['id'])
        ck(checkpoint and row['digest'] == dg(record) and record['source'] == original['id'] and
           record['source_binding_sha'] == dg(original), 'REPLAY_ORIGINAL_BIND')
        ck(record['checkpoint']['digest'] == checkpoint['digest'] and request['checkpoint'] == record['checkpoint'], 'REPLAY_CHECKPOINT_BIND')
        body = checkpoint['body']
        coord = json.loads(paid[ident]['coord'])
        patch = {field['path']: get(coord, field['path']) for field in fields
                 if get(coord, field['path']) != get(original['coord'], field['path'])}
        ck(record['patch'] == request['patch'] == patch and set(patch) <= set(body['mutable']), 'REPLAY_PATCH_ALLOWED_ONLY')
        actual_statuses(record['versions_checked'], wire, contract['schema'])
        eligible = eligible_checkpoints(checkpoints, contract['schema'], record['versions_checked'], patch)
        ck(eligible and body['stage'] == max(item['body']['stage'] for item in eligible), 'LATEST_LEGAL_CHECKPOINT')
        ck(record['stage'] == body['stage'] and record['coord'] == coord, 'REPLAY_STAGE_COORD')
        trial = clone(body)
        trial['request'] = coord
        trial['prepared'] = encoded(coord, fields, ('A',) if body['stage'] == 1 else ('A', 'B'))
        ck(record['trial_state'] == trial and request['prepared'] == encoded(coord, fields), 'DUAL_REPRESENTATION_SUBSTITUTION')
        ck(ident + '/A' not in origins['A'], 'UPSTREAM_A_SKIPPED')
        if body['stage'] == 2:
            ck(ident + '/B' not in origins['B'] and 'fresh_b' not in request, 'UPSTREAM_B_SKIPPED')
        else:
            fresh = origins['B'].get(ident + '/B')
            ck(fresh and request['fresh_b'] == json.loads(fresh['receipt']) and
               request['fresh_b']['version'] == record['versions_checked']['B']['version'], 'UPSTREAM_B_ACTUALLY_REEXECUTED')
        stages.append(body['stage'])
    return rows, stages


def audit_subsets(connection, contract, original, paid, replays):
    jobs = [dict(row) for row in connection.execute('SELECT * FROM l_repairs ORDER BY rowid')]
    ck(len(jobs) == 1, 'ONE_REPAIR_FOR_CHECKPOINT_TEST')
    job = jobs[0]
    data = json.loads(job['data'])
    paths = [field['path'] for field in contract['schema']['fields']]
    delta = sorted(path for path in paths if get(data['e2'], path) != get(original['coord'], path))
    ck(data['source'] == original and data['delta_fields'] == delta and len(delta) == 4, 'DELTA_ORIGINAL_SOURCE')
    rows = [dict(row) for row in connection.execute('SELECT * FROM l_subsets ORDER BY rowid')]
    expected_masks = {js(list(mask)) for size in range(1, len(delta) + 1) for mask in itertools.combinations(delta, size)}
    for row in rows:
        ck(row['mask'] in expected_masks, 'SUBSET_MASK')
        coord = clone(original['coord'])
        for path in json.loads(row['mask']):
            setv(coord, path, get(data['e2'], path))
        ck(row['coord'] == js(coord) == paid[row['paid_id']]['coord'] and
           row['record'] == replays[row['paid_id']]['body'], 'SUBSET_PHYSICAL_UNCHANGED_REST')
    ck(len({row['mask'] for row in rows}) == len(rows), 'UNIQUE_SUBSETS')
    return job, data, rows, expected_masks


def audit_effects(connection, target, initial, original, paid, paid_events, byop):
    initial_rows = [dict(row) for row in connection.execute('SELECT * FROM c70_initial')]
    remote_initial = {row['op_id']: dict(row) for row in initial.execute('SELECT * FROM effects')}
    ck({row['id'] for row in initial_rows} == set(remote_initial), 'INITIAL_EFFECT_EXACT_SET')
    for row in initial_rows:
        receipt = json.loads(row['receipt'])
        effect = receipt['effect']
        remote = remote_initial[row['id']]
        ck(receipt['sha256'] == dg(effect) == remote['committed_sha'] and
           effect['request'] == json.loads(row['coord']) == json.loads(remote['request']), 'INITIAL_EFFECT_PHYSICAL_BIND')
        ck(effect['source'] == original['id'] and effect['source_receipt'] == original['receipt_sha'] and
           effect['reused_y1'] == original['label'], 'INITIAL_EFFECT_SOURCE')
        uses = [event for event in byop.get('70_ORIGINAL_Y1_CONSUMED', []) if json.loads(event['payload'])['id'] == row['id']]
        ck(len(uses) == 1 and uses[0]['seq'] < paid_events[row['physical_id']]['seq'], 'INITIAL_EFFECT_BEFORE_REFERENCE')
    remote = {row['id']: dict(row) for row in target.execute('SELECT * FROM effects')}
    received = {row['id']: dict(row) for row in connection.execute('SELECT * FROM receiver')}
    acknowledged = {row['id']: dict(row) for row in connection.execute("SELECT * FROM l_outbox WHERE state='ACKED'")}
    ck(set(remote) == set(received) == set(acknowledged), 'CHILD_EFFECT_EXACT_SET_NO_DUPLICATE')
    for ident, effect in remote.items():
        payload = json.loads(effect['payload'])
        receipt = json.loads(effect['receipt'])
        local = acknowledged[ident]
        reply = json.loads(local['response'])
        ck(payload == json.loads(local['payload']) and payload['label'] == received[ident]['label'], 'CHILD_EFFECT_LOCAL_REMOTE')
        ck(all(reply[key] == receipt[key] for key in receipt if key != 'reconciled'), 'CHILD_ACK_RECONCILIATION')
        ck(receipt['status'] == 'COMMITTED' and receipt['lease_sha'] == dg(payload['lease']), 'CHILD_COMMIT_RECEIPT')
    return {'initial_effects': len(initial_rows), 'child_effects': len(remote)}


def audit_refusal(connection, contract, original, checkpoints, paid, calls, wire, byop, job, data):
    rows = [dict(row) for row in connection.execute('SELECT * FROM c77_checkpoint_refusals')]
    ck(len(rows) == 1, 'ONE_DURABLE_CHECKPOINT_REFUSAL')
    row = rows[0]
    body = json.loads(row['body'])
    expected_keys = {'job', 'reason', 'from_stage', 'request_id', 'old_revision', 'models_before',
                     'models_sha', 'hypotheses_exhausted', 'planned_id', 'mode', 'coord', 'updates',
                     'statuses', 'source_binding_sha', 'checkpoints'}
    ck(set(body) == expected_keys and row['digest'] == dg(body), 'REFUSAL_SHAPE_AND_DIGEST')
    ck(row['job'] == body['job'] == job['id'] and body['request_id'] == data['request'] and
       body['old_revision'] == data['old_revision'], 'REFUSAL_REPAIR_BIND')
    ck(body['from_stage'] in ('SUBSETS', 'REFINE') and body['mode'] in ('DELTA_SUBSET', 'ACTIVE_CHECKPOINT'), 'REFUSAL_TRIAL_KIND')
    ck(body['reason'] == data['off_reason'] == 'NO_LEGAL_ORIGINAL_CHECKPOINT' and job['stage'] == 'OFF_CHECKPOINT', 'TYPED_CHECKPOINT_REFUSAL')
    ck(body['hypotheses_exhausted'] is False and data['hypotheses_exhausted'] is False and
       body['models_before'] == data['models'] and body['models_sha'] == dg(data['models']), 'NO_FALSE_EMPTY_H')
    ck(body['source_binding_sha'] == dg(original) and body['checkpoints'] == original['checkpoints'], 'REFUSAL_ORIGINAL_SOURCE')
    actual_statuses(body['statuses'], wire, contract['schema'])
    fields = contract['schema']['fields']
    updates = {field['path']: get(body['coord'], field['path']) for field in fields
               if get(body['coord'], field['path']) != get(original['coord'], field['path'])}
    ck(body['updates'] == updates and not eligible_checkpoints(checkpoints, contract['schema'], body['statuses'], updates), 'ACTUALLY_NO_LEGAL_CHECKPOINT')
    if body['from_stage'] == 'SUBSETS':
        ck(body['mode'] == 'DELTA_SUBSET' and data['remaining'], 'REFUSAL_PLANNED_SUBSET')
        coord = clone(original['coord'])
        for path in data['remaining'][0]:
            setv(coord, path, get(data['e2'], path))
        ck(body['coord'] == coord, 'REFUSAL_EXACT_PENDING_SUBSET')
        count = connection.execute('SELECT count(*) FROM l_subsets WHERE job=?', (job['id'],)).fetchone()[0]
        ck(body['planned_id'] == job['id'] + '/SUBSET/' + str(count), 'REFUSAL_EXACT_PLANNED_ID')
    ident = body['planned_id']
    ck(ident not in paid and ident not in calls, 'REFUSED_TRIAL_NOT_EXECUTED')
    ck(not connection.execute('SELECT 1 FROM c70_replays WHERE id=?', (ident,)).fetchone(), 'REFUSED_REPLAY_NOT_STORED')
    for role in ('A', 'B', 'TARGET'):
        suffix = '' if role == 'TARGET' else '/' + role
        ck(not any(entry['path'] == '/origin' and json.loads(entry['body']).get('id') == ident + suffix
                   for entry in wire[role]), 'REFUSED_TRIAL_NO_PHYSICAL_IO_' + role)
    events = byop.get('77_CHECKPOINT_REFUSED', [])
    ck(len(events) == 1 and events[0]['seq'] == row['event_seq'] and
       json.loads(events[0]['payload']) == {'job': body['job'], 'refusal_sha': dg(body), 'reason': body['reason']}, 'REFUSAL_ONE_EVENT_BIND')
    ck(not byop.get('71_TERMINAL_EMPTY') and connection.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0, 'NO_FALSE_TERMINAL_EMPTY_EVENT')
    ck(not connection.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(), 'NO_CERTIFICATE_AFTER_CHECKPOINT_REFUSAL')
    ck(not connection.execute("SELECT 1 FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone(), 'FAMILY_OFF_AFTER_CHECKPOINT_REFUSAL')
    ck(not connection.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(), 'NO_UNRESOLVED_EFFECT_AFTER_REFUSAL')
    request = connection.execute('SELECT * FROM l_inbox WHERE id=?', (data['request'],)).fetchone()
    ck(request and request['state'] == 'DONE', 'REFUSED_REQUEST_COMPLETED')
    result = json.loads(request['result'])
    ck(result['mode'] == 'PHYSICAL_FALLBACK' and result['physical_id'] in paid and
       paid[result['physical_id']]['mode'] == 'PAID_FALLBACK' and paid[result['physical_id']]['coord'] == request['coord'], 'PHYSICAL_FALLBACK_AFTER_CHECKPOINT_REFUSAL')
    return row, body


def audit_current_binding(connection, code, report, byop):
    names = ('CONTROLLER_C77.py', 'CONTROLLER_C76.py', 'RUNTIME_C71.py', 'RUNTIME_C74.py', 'CONTROLLER_SCHEMA_C70.py')
    binding = {name: sha((code / name).read_bytes()) for name in names}
    rows = list(connection.execute('SELECT * FROM c77_binding'))
    ck(len(rows) == 1 and rows[0]['body'] == js(binding) and rows[0]['digest'] == dg(binding), 'CURRENT_CODE_BINDING')
    events = byop.get('77_CHECKPOINT_REFUSAL_BOUND', [])
    ck(len(events) == 1 and json.loads(events[0]['payload']) == binding, 'CURRENT_BINDING_EVENT')
    boots = {row['pid']: dict(row) for row in connection.execute('SELECT * FROM c77_boots')}
    runs = report['controller_runs']
    ck(len(runs) == len({run['pid'] for run in runs}) and set(boots) == {run['pid'] for run in runs}, 'CURRENT_ALL_ACTUAL_BOOTS')
    for run in runs:
        ck(run['returncode'] in (0, -9), 'CURRENT_RUN_SUCCEEDED_OR_INTENTIONALLY_KILLED')
        boot = boots[run['pid']]
        ck(boot['source_sha'] == binding['CONTROLLER_C77.py'] and
           boot['state'] == ('CLOSED' if run['returncode'] == 0 else 'OPEN'), 'CURRENT_BOOT_SOURCE_AND_STATE')
    sys.path.insert(0, str(code))
    from AUDIT_POLICY_C78 import audit_binding
    audit_binding(connection, code, report, byop)
    triggers = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    ck({'c77_no_refusal_update', 'c77_no_refusal_delete'} <= triggers, 'REFUSAL_IMMUTABILITY_GATES_PRESENT')
    return runs


def audit_transitions(work, variant, schema, configs, wire, physical_transitions):
    saved = read(work / 'CONTROL_TRANSITIONS.json')
    expected_roles = set() if variant == 'DEFAULT_CP2' else ({'B'} if variant == 'EARLIER_CP1' else {'A', 'B'})
    ck(set(saved) == expected_roles, 'TRANSITION_ROLE_SET')
    for role in ('A', 'B', 'TARGET'):
        expected = [(1, 2)] if role in expected_roles else []
        actual = [(row['old_version'], row['new_version']) for row in physical_transitions[role]]
        ck(actual == expected, 'ACTUAL_SERVICE_TRANSITIONS_' + role)
        advances = [entry for entry in wire[role] if entry['path'] == '/advance']
        ck(len(advances) == len(expected), 'ADVANCE_HTTP_COUNT_' + role)
        if role in saved:
            item = saved[role]
            ck(set(item) == {'before', 'transition', 'after'} and item['transition'] == {'old': 1, 'new': 2}, 'TRANSITION_SAVED_SHAPE')
            before, after = item['before'], item['after']
            ck(before['version'] == 1 and after['version'] == 2 and
               {key: value for key, value in before.items() if key != 'version'} ==
               {key: value for key, value in after.items() if key != 'version'}, 'ONLY_DECLARED_VERSION_CHANGED')
            ck(before['role'] == role and before['schema_sha'] == dg(schema), 'TRANSITION_SCHEMA')
            advance = advances[0]
            ck(json.loads(advance['body']) == {'token': configs[role]['admin_token']} and
               json.loads(advance['reply']) == item['transition'], 'AUTHENTICATED_PHYSICAL_ADVANCE')
            ck(any(entry['path'] == '/status' and entry['seq'] < advance['seq'] and json.loads(entry['reply']) == before
                   for entry in wire[role]) and
               any(entry['path'] == '/status' and entry['seq'] > advance['seq'] and json.loads(entry['reply']) == after
                   for entry in wire[role]), 'STATUS_BEFORE_AFTER_REAL_TRANSITION')
    return len(expected_roles)


def audit_faults(work, variant, connection, report, events, refusal):
    faults = read(work / 'FAULT_EVIDENCE.json')
    expected_count = 2 if variant == 'RESTART_NO_CP' else 0
    ck(len(faults) == report['real_sigkills'] == expected_count, 'REAL_SIGKILL_COUNT')
    killed = {run['pid'] for run in report['controller_runs'] if run['returncode'] == -9}
    ck(killed == {fault['pid'] for fault in faults}, 'EXACT_KILLED_PROCESS_SET')
    if not faults:
        return 0
    ck({fault['where'] for fault in faults} == {'CHECKPOINT_BEFORE_REFUSAL', 'CHECKPOINT_REFUSAL_DURABLE'}, 'BOTH_REFUSAL_CRASH_BOUNDARIES')
    final_row, final_body = refusal
    for fault in faults:
        ck(fault['returncode'] == -9 and fault['job'] == final_row['job'] and fault['refusal_sha'] == dg(final_body), 'FAULT_ACTUAL_REFUSAL_BIND')
        ck(fault['events_count'] <= len(events) and
           dg([list(event.values()) for event in events[:fault['events_count']]]) == fault['events_digest'], 'FAULT_FINAL_EVENT_PREFIX')
        snapshot = db(work / ('SNAPSHOT_' + fault['tag'] + '.sqlite'))
        try:
            saved_events, _ = audit_events(snapshot)
            ck(len(saved_events) == fault['events_count'] and saved_events == events[:len(saved_events)] and
               dg([list(event.values()) for event in saved_events]) == fault['events_digest'], 'REAL_SNAPSHOT_EVENT_PREFIX')
            rows = [dict(row) for row in snapshot.execute('SELECT * FROM c77_checkpoint_refusals')]
            state = {row['key']: json.loads(row['value']) for row in snapshot.execute('SELECT * FROM l_state')}
            repair = snapshot.execute('SELECT * FROM l_repairs WHERE id=?', (final_row['job'],)).fetchone()
            data = json.loads(repair['data'])
            before = fault['where'] == 'CHECKPOINT_BEFORE_REFUSAL'
            ck(len(rows) == (0 if before else 1) and state['mode'] == ('REPAIR' if before else 'SAFE_FALLBACK'), 'ATOMIC_REFUSAL_AT_CRASH')
            ck(repair['stage'] == (final_body['from_stage'] if before else 'OFF_CHECKPOINT'), 'REPAIR_STAGE_AT_CRASH')
            ck(data['models'] == final_body['models_before'], 'H_PRESERVED_ACROSS_REFUSAL')
            ck(not snapshot.execute('SELECT 1 FROM paid WHERE id=?', (final_body['planned_id'],)).fetchone(), 'NO_TRIAL_AT_CRASH')
            if rows:
                ck(rows[0] == final_row, 'DURABLE_REFUSAL_UNCHANGED_AFTER_RESTART')
            request = snapshot.execute('SELECT * FROM l_inbox WHERE id=?', (final_body['request_id'],)).fetchone()
            ck(not snapshot.execute('SELECT 1 FROM c76_results WHERE request_id=?', (request['id'],)).fetchone(), 'NO_PREMATURE_RESULT_AT_REFUSAL')
        finally:
            snapshot.close()
    stable = read(work / 'RESTART_STABILITY.json')
    final = {
        'events': [list(row) for row in connection.execute('SELECT * FROM events ORDER BY seq')],
        'results': [list(row) for row in connection.execute('SELECT * FROM c76_results ORDER BY request_id')],
        'refusals': [list(row) for row in connection.execute('SELECT * FROM c77_checkpoint_refusals ORDER BY job')],
    }
    ck(stable['same_events_results_refusals'] is True and stable['before_sha256'] == stable['after_sha256'] == dg(final) and
       stable['counts'] == {key: len(value) for key, value in final.items()}, 'IDEMPOTENT_RESTART_RECORDED_STATE')
    tags = {run['tag']: run for run in report['controller_runs']}
    ck(all(tag in tags and tags[tag]['returncode'] == 0 for tag in ('IDEMPOTENT_RESTART_1', 'IDEMPOTENT_RESTART_2')), 'BOTH_IDLE_RESTARTS_EXECUTED')
    return len(faults)


def audit_case(work, code):
    work, code = Path(work), Path(code)
    report = read(work / 'RUN_REPORT_CHECKPOINTS_C78.json')
    scenario = read(work / 'SCENARIO.json')
    variant = scenario['variant']
    ck(variant in CASES and report['variant'] == variant and report['status'] == 'PASS_C77_CHECKPOINT_SCENARIO', 'CASE_IDENTITY')
    contract = read(work / 'PUBLIC_CONTRACT.json')
    ck(contract['profile'] == 'SCHEMA_LIFECYCLE_C71' and contract['hypothesis_mode'] == 'CONSENSUS', 'CURRENT_PROFILE')
    ck(scenario['private_policy_passed_to_controller'] is False and scenario['stationary_target_rule'] is True, 'TEST_SCOPE')
    expected_sources = {'CONTROLLER_C78.py', 'CONTROLLER_C76.py', 'CONTROLLER_C74.py', 'CONTROLLER_C73.py',
                        'CONTROLLER_C71.py', 'CONTROLLER_SCHEMA_C70.py', 'RUNTIME_C70.py', 'RUNTIME_C71.py',
                        'RUNTIME_C74.py', 'SERVICE_C71.py'}
    ck(set(report['source_sha256']) == expected_sources, 'REPORT_SOURCE_SCOPE')
    ck(all(sha((code / name).read_bytes()) == digest for name, digest in report['source_sha256'].items()), 'REPORT_ALL_SOURCE_BYTES')
    with ExitStack() as stack:
        connection = db(work / 'MACHINE.sqlite')
        stack.callback(connection.close)
        services = {}
        for role in ('A', 'B', 'TARGET'):
            services[role] = db(work / ('LIVE_' + role) / 'PHYSICAL.sqlite')
            stack.callback(services[role].close)
        initial = db(work / 'INITIAL_DOWNSTREAM.sqlite')
        stack.callback(initial.close)
        events, byop = audit_events(connection)
        runs = audit_current_binding(connection, code, report, byop)
        bound = list(connection.execute('SELECT * FROM c70_binding'))
        ck(len(bound) == 1, 'ONE_SCHEMA_BINDING')
        bound_body = json.loads(bound[0]['body'])
        ck(bound[0]['digest'] == dg(bound_body) and bound_body['contract'] == contract and
           all(sha((code / name).read_bytes()) == digest for name, digest in bound_body['source_sha256'].items()), 'SCHEMA_CONTRACT_AND_CODE_BOUND')
        inherited = list(connection.execute('SELECT * FROM c71_binding'))
        ck(len(inherited) == 1, 'ONE_LIFECYCLE_BINDING')
        inherited_body = json.loads(inherited[0]['body'])
        ck(inherited[0]['digest'] == dg(inherited_body) and
           all(sha((code / name).read_bytes()) == digest for name, digest in inherited_body.items()), 'LIFECYCLE_CODE_BOUND')
        configs, ready, origins, wire, transitions = audit_physical(work, contract, services)
        paid, calls, paid_events = audit_paid(connection, origins, byop)
        original, checkpoints = audit_original(connection, services['TARGET'], contract, origins, paid)
        ck(original == read(work / 'ORIGINAL_BEFORE.json'), 'ORIGINAL_E1_UNCHANGED')
        parents = [list(row) for row in connection.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")]
        ck(parents == read(work / 'PARENTS_BEFORE.json'), 'OTHER_FAMILIES_UNCHANGED')
        ck(dg(configs['TARGET']['policy']) == report['private_rule_sha256'], 'STATIONARY_PRIVATE_RULE_BIND')
        changes = audit_transitions(work, variant, contract['schema'], configs, wire, transitions)
        replays, stages = audit_replays(connection, contract, original, checkpoints, paid, calls, origins, wire)
        job, data, subsets, masks = audit_subsets(connection, contract, original, paid, replays)
        ck(data['e2'] == scenario['e2'], 'SCENARIO_E2_BIND')
        effect_counts = audit_effects(connection, services['TARGET'], initial, original, paid, paid_events, byop)
        state = {row['key']: json.loads(row['value']) for row in connection.execute('SELECT * FROM l_state')}
        refusals = list(connection.execute('SELECT * FROM c77_checkpoint_refusals'))
        refusal = None
        if variant in ('NO_LEGAL_CP', 'RESTART_NO_CP'):
            ck(not subsets and not replays and not any(row['mode'] in ('DELTA_SUBSET', 'ACTIVE_CHECKPOINT') for row in paid.values()), 'NO_ILLEGAL_CHECKPOINT_TRIALS')
            ck(not byop.get('70_LANGUAGE_FROM_PHYSICAL_CONTRASTS'), 'CHECKPOINT_REFUSAL_BEFORE_SYNTHESIS')
            refusal = audit_refusal(connection, contract, original, checkpoints, paid, calls, wire, byop, job, data)
            fallback = json.loads(connection.execute('SELECT result FROM l_inbox WHERE id=?', (data['request'],)).fetchone()[0])
            ck(paid_events[fallback['physical_id']]['seq'] > refusal[0]['event_seq'], 'REFUSAL_BEFORE_PHYSICAL_FALLBACK')
        else:
            ck(len(subsets) == 15 and {row['mask'] for row in subsets} == masks, 'ALL_FIFTEEN_SUBSETS')
            expected_stage = 2 if variant == 'DEFAULT_CP2' else 1
            ck(len(replays) == 15 and set(stages) == {expected_stage}, 'EXPECTED_REAL_CHECKPOINT_STAGE')
            ck(not refusals and not byop.get('77_CHECKPOINT_REFUSED'), 'NO_FALSE_CHECKPOINT_REFUSAL')
            # Mathematical reconstruction is imported solely from the existing
            # independent auditor. It never executes production synthesis.
            sys.path.insert(0, str(code))
            from AUDIT_C71 import family_from_observations, pred
            discovery = [ident for ident in data['evidence'] if paid[ident]['mode'] in ('REFERENCE_E2_AFTER_Y1', 'ORIGINAL_E1', 'DELTA_SUBSET')]
            observations = [(json.loads(paid[ident]['coord']), paid[ident]['label']) for ident in discovery]
            rebuilt = family_from_observations(observations, data['delta_fields'], contract['schema']['g1'], contract['max_linear_terms'], contract['linear_coefficients'])
            initial_h = sorted(rebuilt.values(), key=lambda h: 'L:' + ','.join(str(term['coefficient']) + '*' + term['field'] for term in h['terms']) + ':' + h['op'] + ':' + str(h['threshold']))
            generated = byop.get('70_LANGUAGE_FROM_PHYSICAL_CONTRASTS', [])
            ck(len(generated) == 1 and json.loads(generated[0]['payload'])['models_sha'] == dg(initial_h), 'INDEPENDENT_INITIAL_H')
            remaining = [hypothesis for hypothesis in initial_h if all(pred(hypothesis, json.loads(paid[ident]['coord'])) == paid[ident]['label'] for ident in data['evidence'])]
            ck(remaining and {js(h) for h in remaining} == {js(h) for h in data['models']}, 'INDEPENDENT_RETAINED_H')
        if variant == 'DEFAULT_CP2':
            ck(job['stage'] == 'DONE' and state['mode'] == 'READY' and state['revision'] == 2 and effect_counts['child_effects'] == 2, 'DEFAULT_REPAIR_AND_NONEXACT_EFFECTS')
        else:
            ck(state['mode'] == 'SAFE_FALLBACK' and state['revision'] == 1 and effect_counts['child_effects'] == 0, 'SAFE_FALLBACK_WITHOUT_NEW_CHILD_EFFECT')
            ck(not connection.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(), 'NO_STALE_ACTIVE_CERTIFICATE')
            if variant == 'EARLIER_CP1':
                ck(job['stage'] == 'OFF_CONTEXT' and data['off_reason'] == 'VALIDATION_CONTEXT_CHANGED' and data['models'], 'EARLIER_CP_CONTEXT_REFUSAL_NOT_EMPTY_H')
                ck(len(byop.get('74_CONTEXT_REUSE_REFUSED', [])) == 1 and not byop.get('71_TERMINAL_EMPTY'), 'EARLIER_CP_TYPED_CONTEXT_REFUSAL')
        ck(not connection.execute("SELECT 1 FROM l_inbox WHERE state NOT IN ('DONE','REJECTED')").fetchone(), 'ALL_REQUESTS_TERMINAL')
        count = audit_faults(work, variant, connection, report, events, refusal)
        sys.path.insert(0, str(code))
        from AUDIT_OUTCOMES_C76 import audit_results
        from AUDIT_EVIDENCE_C74 import audit_grid
        outcomes = audit_results(work, code, runs)
        grid = audit_grid(work, code, runs)
        result_statuses = {key: outcomes['counts'][key] for key in ('EFFECT_CONFIRMED', 'EFFECT_CONTRADICTED', 'PHYSICAL_RESULT') if key in outcomes['counts']}
        ck(report['subsets'] == len(subsets) and report['checkpoint_stages'] == stages and report['checkpoint_refusals'] == len(refusals), 'REPORT_CHECKPOINT_COUNTS')
        ck(report['mode'] == state['mode'] and report['revision'] == state['revision'] and report['effects'] == effect_counts['child_effects'] and
           report['off_reason'] == data.get('off_reason') and report['models_retained'] == len(data['models']) and report['result_statuses'] == result_statuses, 'REPORT_FINAL_STATE')
        ck(all(report[key] is True for key in ('same_services_entire_case', 'source_e1_unchanged', 'other_families_unchanged', 'same_target_rule_throughout')), 'REPORT_SCOPE_FLAGS')
        started = read(work / 'SERVICES_STARTED.json')
        ck(started['starts'] == 1 and started['roles'] == ['A', 'B', 'TARGET'] and len(set(started['pids'])) == 3, 'SERVICES_STARTED_ONCE')
        return {'status': 'PASS_C77_INDEPENDENT_CHECKPOINT_CASE', 'variant': variant,
                'delta_subsets': len(subsets), 'actual_checkpoint_stages': sorted(set(stages)),
                'checkpoint_refusals': len(refusals), 'real_sigkills': count,
                'service_version_transitions': changes, 'retained_hypotheses': len(data['models']),
                'off_reason': data.get('off_reason'), 'source_e1_unchanged': True,
                'other_families_unchanged': True, 'false_empty_h_claims': 0,
                **effect_counts, 'outcome_counts': outcomes['counts'], 'grid_audit': grid,
                'physical_origins': {role: len(rows) for role, rows in origins.items()},
                'target_origin_modes': dict(collections.Counter(row['mode'] for row in paid.values()))}


def audit(work, code):
    work, code = Path(work), Path(code)
    reports = {variant: audit_case(work / variant, code) for variant in CASES}
    return {'status': 'PASS_C77_INDEPENDENT_CURRENT_CHECKPOINTS', 'scenarios': len(reports),
            'delta_subsets': sum(row['delta_subsets'] for row in reports.values()),
            'checkpoint_refusals': sum(row['checkpoint_refusals'] for row in reports.values()),
            'real_sigkills': sum(row['real_sigkills'] for row in reports.values()),
            'child_effects': sum(row['child_effects'] for row in reports.values()),
            'cases': reports,
            'limits': ['DECLARED_SYNTHETIC_SCHEMA_SINGLE_HOST', 'LIVE_VERSION_CHANGE_NOT_CODE_MIGRATION',
                       'NO_AUTOMATIC_CONTEXT_REBIND', 'NO_LEGAL_CP_DOES_NOT_MEAN_EMPTY_H',
                       'EMPIRICAL_EFFECT_ERRORS_RETAINED_NO_COMPENSATION', 'NO_COST_OR_UNIVERSAL_COMPLETENESS_CLAIM']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--work', required=True)
    parser.add_argument('--code', required=True)
    parser.add_argument('--case', action='store_true')
    parser.add_argument('--verify-summary', action='store_true')
    args = parser.parse_args()
    result = audit_case(args.work, args.code) if args.case else audit(args.work, args.code)
    target = Path(args.work) / 'AUDIT_RESULT_CHECKPOINTS_C78.json'
    if args.verify_summary:
        ck(read(target) == result, 'SAVED_SUMMARY')
    else:
        target.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(js({key: value for key, value in result.items() if key != 'cases'}))
