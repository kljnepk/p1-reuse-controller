"""Independent ACTIVE qualification: SQL, signed physical records, finite math.

No production controller, initializer, adapter, schema or synthesizer is imported.
"""
import argparse
import collections
import itertools
import json
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from AUDIT_CHECKPOINTS_C77 import (js, dg, sha, ck, read, db, get, setv, clone,
    audit_events, audit_physical, audit_paid, audit_original, audit_replays,
    audit_effects, audit_refusal)
from AUDIT_C71 import family_from_observations, pred, points, g1
from AUDIT_OUTCOMES_C76 import audit_results
from AUDIT_EVIDENCE_C74 import audit_grid

CASES = ('ACTIVE_BASIC', 'ACTIVE_RENAMED', 'ACTIVE_RESTART', 'ACTIVE_NO_CP',
         'ACTIVE_BUDGET', 'ACTIVE_LATE', 'ACTIVE_CONTEXT')
FAULTS = {
    'ACTIVE_BASIC': (), 'ACTIVE_RENAMED': (),
    'ACTIVE_RESTART': ('ACTIVE_PLAN_DURABLE', 'ACTIVE_OBSERVATION_DURABLE', 'ACTIVE_FILTER_DURABLE', 'REMOTE_COMMIT'),
    'ACTIVE_NO_CP': ('ACTIVE_PLAN_DURABLE', 'CHECKPOINT_BEFORE_REFUSAL', 'CHECKPOINT_REFUSAL_DURABLE'),
    'ACTIVE_BUDGET': ('ACTIVE_BUDGET_DURABLE',),
    'ACTIVE_LATE': ('ACK_BEFORE_POST', 'QUARANTINE_DURABLE', 'EMPTY_DURABLE'),
    'ACTIVE_CONTEXT': ('BATCH_READY', 'CONTEXT_BEFORE_FENCE', 'CONTEXT_FENCE_DURABLE'),
}


def audit_binding(c, code, report, byop):
    code = Path(code)
    contract_row = c.execute('SELECT * FROM c70_binding WHERE id=1').fetchone()
    contract_body = json.loads(contract_row['body'])
    mode = contract_body['contract']['hypothesis_mode']
    ck(mode in ('ACTIVE', 'CONSENSUS'), '78_DECLARED_MODE')
    ck(contract_row['digest'] == dg(contract_body) and
       all(sha((code / n).read_bytes()) == h for n, h in contract_body['source_sha256'].items()), '78_CONTRACT_BINDING')
    ck(c.execute('SELECT mode FROM v_policy WHERE id=1').fetchone()[0] == mode, '78_PERSISTENT_POLICY')
    expected = {'mode': mode, 'source_sha256': {n: sha((code / n).read_bytes()) for n in
                ('CONTROLLER_C78.py', 'INIT_C78.py', 'CONTROLLER_C77.py')}}
    rows = list(c.execute('SELECT * FROM c78_binding'))
    ck(len(rows) == 1 and rows[0]['body'] == js(expected) and rows[0]['digest'] == dg(expected), '78_CURRENT_CODE_BINDING')
    evs = byop.get('78_UNIFIED_LIFECYCLE_BOUND', [])
    ck(len(evs) == 1 and json.loads(evs[0]['payload']) == expected, '78_CURRENT_BINDING_EVENT')
    runs = report.get('controller_runs', report.get('runs'))
    ck(runs and len(runs) == len({r['pid'] for r in runs}), '78_UNIQUE_RECORDED_PROCESSES')
    boots = {row['pid']: dict(row) for row in c.execute('SELECT * FROM c78_boots')}
    ck(set(boots) == {r['pid'] for r in runs}, '78_ACTUAL_CURRENT_PROCESS_SET')
    for run in runs:
        ck(run['returncode'] in (0, -9), '78_PROCESS_RESULT')
        b = boots[run['pid']]
        ck(b['source_sha'] == expected['source_sha256']['CONTROLLER_C78.py'] and b['mode'] == mode and
           b['state'] == ('CLOSED' if run['returncode'] == 0 else 'OPEN'), '78_PROCESS_SOURCE_POLICY_STATE')
    for version in ('70', '71', '73', '74', '76', '77'):
        old = {r['pid']: r['state'] for r in c.execute('SELECT * FROM c' + version + '_boots')}
        ck(old == {pid: b['state'] for pid, b in boots.items()}, '78_INHERITED_BOOTS_' + version)
    if 'current_controller_sha256' in report:
        ck(report['current_controller_sha256'] == expected['source_sha256']['CONTROLLER_C78.py'], '78_REPORT_CURRENT_CODE')
    for table in ('c78_active_plans', 'c78_active_answers', 'c78_budget_stops'):
        triggers = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name=?", (table,))}
        ck({table + '_no_UPDATE', table + '_no_DELETE'} <= triggers, '78_IMMUTABLE_' + table)
    if mode == 'CONSENSUS':
        ck(all(c.execute('SELECT count(*) FROM ' + t).fetchone()[0] == 0 for t in
               ('c78_active_plans', 'c78_active_answers', 'c78_budget_stops')), '78_CONSENSUS_NO_ACTIVE_RECORDS')
        ck(not c.execute("SELECT 1 FROM paid WHERE mode='ACTIVE_CHECKPOINT'").fetchone(), '78_CONSENSUS_NO_ACTIVE_PHYSICAL_CALL')
    return runs


def options(schema, original, models, evidence, paid):
    seen = {paid[i]['coord'] for i in evidence}
    result = []
    for q in points(schema, original['coord']):
        if not g1(q, schema['g1']) or js(q) in seen:
            continue
        yes = sum(pred(h, q) == 'ALLOW' for h in models)
        no = len(models) - yes
        if yes and no:
            result.append((-min(yes, no), js(q), q, yes, no))
    return result


def audit_active(c, contract, original, paid, paid_events, byop, events, first):
    job = first['id']
    data = json.loads(first['data'])
    generated = byop.get('70_LANGUAGE_FROM_PHYSICAL_CONTRASTS', [])
    ck(len(generated) == 1, '78_ONE_PHYSICAL_SYNTHESIS')
    g = json.loads(generated[0]['payload'])
    evidence = list(g['evidence'])
    ck(len(evidence) == len(set(evidence)) and all(paid[i]['mode'] in ('REFERENCE_E2_AFTER_Y1', 'ORIGINAL_E1', 'DELTA_SUBSET') for i in evidence), '78_INITIAL_EVIDENCE_KIND')
    paths = sorted(field['path'] for field in contract['schema']['fields']
                   if get(data['e2'], field['path']) != get(original['coord'], field['path']))
    rebuilt = family_from_observations([(json.loads(paid[i]['coord']), paid[i]['label']) for i in evidence],
                                      paths, contract['schema']['g1'], contract['max_linear_terms'], contract['linear_coefficients'])
    models = sorted(rebuilt.values(), key=lambda h: 'L:' + ','.join(str(t['coefficient']) + '*' + t['field'] for t in h['terms']) + ':' + h['op'] + ':' + str(h['threshold']))
    ck(len(models) > 1 and dg(models) == g['models_sha'] and g['count'] == len(models), '78_INDEPENDENT_INITIAL_H')
    initial_count = len(models)
    plans = list(c.execute('SELECT * FROM c78_active_plans ORDER BY event_seq'))
    answers = {r['id']: r for r in c.execute('SELECT * FROM c78_active_answers')}
    ck(set(answers) == {i for i, p in paid.items() if p['mode'] == 'ACTIVE_CHECKPOINT'}, '78_EXACT_ACTIVE_PHYSICAL_ANSWERS')
    ck(len(byop.get('78_ACTIVE_PLANNED', [])) == len(plans) and len(byop.get('78_ACTIVE_FILTERED', [])) == len(answers), '78_EXACT_ACTIVE_EVENTS')
    seqs = {e['seq']: e for e in events}
    completed = 0
    for index, row in enumerate(plans):
        body = json.loads(row['body'])
        candidates = options(contract['schema'], original, models, evidence, paid)
        ck(candidates and index < contract['max_adaptive_queries'], '78_ACTIVE_REAL_DISAGREEMENT_WITHIN_BUDGET')
        score, _, q, yes, no = min(candidates)
        ident = job + '/ACTIVE/' + str(index)
        expected = {'id': ident, 'job': job, 'probe': index, 'mode': 'ACTIVE', 'coord': q,
                    'before_h': models, 'before_h_sha': dg(models), 'evidence_before': evidence,
                    'source_sha': dg(original), 'allow_votes': yes, 'deny_votes': no, 'score': score,
                    'selection': 'MAXIMIN_THEN_CANONICAL_JSON_UNOBSERVED_REPRESENTATIVES'}
        ck(body == expected and row['id'] == ident and row['job'] == job and row['digest'] == dg(body), '78_INDEPENDENT_QUERY_CHOICE')
        event = seqs[row['event_seq']]
        ck(event['op'] == '78_ACTIVE_PLANNED' and json.loads(event['payload']) == {'id': ident, 'plan_sha': dg(body)}, '78_PLAN_EVENT_BIND')
        ck(all(paid_events[i]['seq'] < row['event_seq'] for i in evidence), '78_QUERY_CHOSEN_ONLY_FROM_PRIOR_PHYSICAL_EVIDENCE')
        if ident not in answers:
            ck(index == len(plans) - 1 and first['stage'] == 'OFF_CHECKPOINT' and ident not in paid, '78_UNANSWERED_ONLY_EXPLICIT_CHECKPOINT_REFUSAL')
            break
        answer_row = answers[ident]
        answer = json.loads(answer_row['body'])
        actual = paid[ident]
        ck(actual['coord'] == js(q) and actual['mode'] == 'ACTIVE_CHECKPOINT', '78_ACTIVE_ACTUAL_COORD')
        after = [h for h in models if pred(h, q) == actual['label']]
        expected_answer = {'id': ident, 'job': job, 'plan_sha': dg(body), 'label': actual['label'],
                           'receipt_sha': actual['receipt_sha'], 'before_h_sha': dg(models),
                           'after_h': after, 'after_h_sha': dg(after)}
        ck(answer == expected_answer and answer_row['digest'] == dg(answer) and 0 < len(after) < len(models), '78_INDEPENDENT_PHYSICAL_FILTER')
        event = seqs[answer_row['event_seq']]
        ck(event['op'] == '78_ACTIVE_FILTERED' and json.loads(event['payload']) == {'id': ident, 'answer_sha': dg(answer)}, '78_FILTER_EVENT_BIND')
        ck(row['event_seq'] < paid_events[ident]['seq'] < answer_row['event_seq'], '78_PLAN_PHYSICAL_FILTER_ORDER')
        evidence.append(ident)
        models = after
        completed += 1
    ck(data['probes'] == completed and data['models'] == models and data['evidence'][:len(evidence)] == evidence, '78_REPAIR_MATCHES_DURABLE_ACTIVE_FILTERS')
    if first['stage'] == 'DONE':
        ck(not options(contract['schema'], original, models, evidence, paid) and completed > 0, '78_ACTIVE_FINISHED_NO_REPRESENTATIVE_DISAGREEMENT')
        finished = byop.get('78_ACTIVE_RESOLVED', [])
        ck(len(finished) == 1 and json.loads(finished[0]['payload']) == {'job': job, 'h_sha': dg(models), 'probes': completed}, '78_ACTIVE_FINISH_EVENT')
    return initial_count, models, plans, answers


def audit_case(work, code):
    work, code = Path(work), Path(code)
    report = read(work / 'RUN_REPORT_POLICY_C78.json')
    contract = read(work / 'PUBLIC_CONTRACT.json')
    scenario = read(work / 'SCENARIO.json')
    variant = report['variant']
    ck(variant in CASES and scenario['variant'] == variant and contract['hypothesis_mode'] == 'ACTIVE', '78_ACTIVE_SCENARIO')
    ck(set(contract) == {'profile', 'hypothesis_mode', 'schema', 'source_id', 'e1', 'seed_negative',
                        'max_subset_budget', 'max_linear_terms', 'linear_coefficients', 'linear_search_budget',
                        'candidate_budget', 'max_adaptive_queries'}, '78_PUBLIC_CONTRACT_NO_PRIVATE_POLICY')
    ck(report['status'] == 'PASS_C78_ACTIVE_SCENARIO' and scenario['private_policy_passed_to_controller'] is False, '78_RUN_SCOPE')
    ck(all(sha((code / n).read_bytes()) == h for n, h in report['source_sha256'].items()), '78_RUN_SOURCE_HASHES')
    with ExitStack() as stack:
        def open_db(path):
            connection = db(path)
            stack.callback(connection.close)
            return connection
        c = open_db(work / 'MACHINE.sqlite')
        services = {role: open_db(work / ('LIVE_' + role) / 'PHYSICAL.sqlite') for role in ('A', 'B', 'TARGET')}
        initial = open_db(work / 'INITIAL_DOWNSTREAM.sqlite')
        events, byop = audit_events(c)
        runs = audit_binding(c, code, report, byop)
        bound_contract = json.loads(c.execute('SELECT body FROM c70_binding').fetchone()[0])['contract']
        ck(bound_contract == contract, '78_PUBLIC_CONTRACT_UNCHANGED')
        configs, ready, origins, wire, transitions = audit_physical(work, contract, services)
        ck(dg(configs['TARGET']['policy']) == report['private_rule_sha256'], '78_PRIVATE_RULE_SCOPE')
        paid, calls, paid_events = audit_paid(c, origins, byop)
        original, checkpoints = audit_original(c, services['TARGET'], contract, origins, paid)
        ck(original == read(work / 'ORIGINAL_BEFORE.json'), '78_ORIGINAL_BYTES_RETAINED')
        ck([list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")] == read(work / 'PARENTS_BEFORE.json'), '78_PARENT_FAMILIES_RETAINED')
        replays, stages = audit_replays(c, contract, original, checkpoints, paid, calls, origins, wire)
        ck(set(stages) == {2}, '78_ORIGINAL_LATEST_LEGAL_CP2')
        jobs = list(c.execute('SELECT * FROM l_repairs ORDER BY rowid'))
        first = jobs[0]
        data = json.loads(first['data'])
        ck(len(jobs) == (2 if variant == 'ACTIVE_LATE' else 1), '78_REPAIR_COUNT')
        ck(data['source'] == original and data['e2'] == scenario['e2'], '78_ORIGINAL_CONTRAST')
        subsets = list(c.execute('SELECT * FROM l_subsets ORDER BY rowid'))
        masks = {js(list(v)) for n in range(1, 5) for v in itertools.combinations(data['delta_fields'], n)}
        ck(len(subsets) == 15 and {r['mask'] for r in subsets} == masks, '78_EXACT_SUBSET_SET')
        for row in subsets:
            q = clone(original['coord'])
            for path in json.loads(row['mask']):
                setv(q, path, get(data['e2'], path))
            ck(row['coord'] == js(q) == paid[row['paid_id']]['coord'] and row['record'] == replays[row['paid_id']]['body'], '78_SUBSET_PHYSICAL_DUAL_PATCH')
        initial_h, models, plans, answers = audit_active(c, contract, original, paid, paid_events, byop, events, first)
        effects = audit_effects(c, services['TARGET'], initial, original, paid, paid_events, byop)
        state = {r['key']: json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')}
        ck(not c.execute("SELECT 1 FROM l_inbox WHERE state NOT IN ('DONE','REJECTED')").fetchone(), '78_ALL_REQUESTS_FINISHED')
        expected_changed = {'A', 'B'} if variant == 'ACTIVE_NO_CP' else ({'TARGET'} if variant == 'ACTIVE_CONTEXT' else set())
        saved = read(work / 'CONTROL_TRANSITIONS.json')
        ck(set(saved) == expected_changed, '78_DECLARED_TRANSITION_SCOPE')
        for role in services:
            ck([(r['old_version'], r['new_version']) for r in transitions[role]] == ([(1, 2)] if role in expected_changed else []), '78_ACTUAL_TRANSITIONS')
            advances = [w for w in wire[role] if w['path'] == '/advance']
            ck(len(advances) == int(role in expected_changed), '78_TRANSITION_HTTP_COUNT')
            if role in expected_changed:
                ck(json.loads(advances[0]['body']) == {'token': configs[role]['admin_token']} and json.loads(advances[0]['reply']) == saved[role]['transition'] == {'old': 1, 'new': 2}, '78_AUTHENTICATED_VERSION_CHANGE')
                for side, before in (('before', True), ('after', False)):
                    ck(any(w['path'] == '/status' and json.loads(w['reply']) == saved[role][side] and (w['seq'] < advances[0]['seq'] if before else w['seq'] > advances[0]['seq']) for w in wire[role]), '78_ACTUAL_TRANSITION_STATUS')
        refusals = list(c.execute('SELECT * FROM c77_checkpoint_refusals'))
        stops = list(c.execute('SELECT * FROM c78_budget_stops'))
        if variant == 'ACTIVE_NO_CP':
            ck(len(plans) == 1 and not answers and not stops, '78_ACTIVE_REFUSAL_SCOPE')
            audit_refusal(c, contract, original, checkpoints, paid, calls, wire, byop, first, data)
        elif variant == 'ACTIVE_BUDGET':
            ck(not plans and not answers and not refusals and len(stops) == 1, '78_BUDGET_BEFORE_QUERY')
            body = json.loads(stops[0]['body'])
            ck(body == {'job': first['id'], 'reason': 'ACTIVE_QUERY_BUDGET_EXHAUSTED', 'budget': 0, 'probes': 0,
                        'models': models, 'models_sha': dg(models), 'hypotheses_exhausted': False} and stops[0]['digest'] == dg(body), '78_BUDGET_PRESERVES_H')
            stop_event = next(e for e in events if e['seq'] == stops[0]['event_seq'])
            ck(stop_event['op'] == '78_ACTIVE_BUDGET_STOP' and json.loads(stop_event['payload']) == {'job': first['id'], 'record_sha': dg(body)}, '78_BUDGET_EVENT')
            ck(first['stage'] == 'OFF_ACTIVE_BUDGET' and data['hypotheses_exhausted'] is False and data['models'], '78_NO_FALSE_EMPTY_BUDGET')
            ck(c.execute('SELECT count(*) FROM u_terminal').fetchone()[0] == 0, '78_BUDGET_NOT_EMPTY_H')
        else:
            ck(not refusals and not stops and len(plans) == len(answers) == data['probes'] > 0, '78_SUCCESSFUL_ACTIVE_SCOPE')
        if variant == 'ACTIVE_LATE':
            late = json.loads(jobs[1]['data'])
            ck(jobs[1]['stage'] == 'OFF_FINAL' and not late['models'] and late['old_revision'] == 2, '78_ACTIVE_LATE_EMPTY_H')
            row = paid[late['e2_id']]
            ck(not [h for h in models if pred(h, json.loads(row['coord'])) == row['label']], '78_LATE_PHYSICAL_ELIMINATES_H')
        safe = variant in ('ACTIVE_BUDGET', 'ACTIVE_NO_CP', 'ACTIVE_LATE', 'ACTIVE_CONTEXT')
        ck(state['mode'] == ('SAFE_FALLBACK' if safe else 'READY') and state['revision'] == (1 if variant in ('ACTIVE_BUDGET', 'ACTIVE_NO_CP') else 2), '78_FINAL_MACHINE_STATE')
        ck(effects['child_effects'] == (0 if variant in ('ACTIVE_BUDGET', 'ACTIVE_NO_CP') else (3 if variant == 'ACTIVE_LATE' else 2)), '78_EFFECT_COUNT')
        cancelled = list(c.execute('SELECT * FROM u_cancelled'))
        ck(len(cancelled) == (2 if variant in ('ACTIVE_LATE', 'ACTIVE_CONTEXT') else 0), '78_PENDING_CANCELLATION_COUNT')
        for row in cancelled:
            ck(not c.execute('SELECT 1 FROM receiver WHERE id=?', (row['id'],)).fetchone() and c.execute('SELECT state FROM l_outbox WHERE id=?', (row['id'],)).fetchone()[0] == 'CANCELLED', '78_CANCELLED_NEVER_COMMITTED')
        if safe:
            ck(not c.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(), '78_NO_AUTHORITY_AFTER_STOP')
        faults = read(work / 'FAULT_EVIDENCE.json')
        ck(tuple(f['where'] for f in faults) == FAULTS[variant] and report['real_sigkills'] == len(faults), '78_EXACT_FAILURE_BOUNDARIES')
        ck({r['pid'] for r in runs if r['returncode'] == -9} == {f['pid'] for f in faults}, '78_ACTUAL_KILLED_PROCESSES')
        for f in faults:
            snap = open_db(work / ('SNAPSHOT_' + f['tag'] + '.sqlite'))
            snap_events, _ = audit_events(snap)
            ck(snap_events == events[:len(snap_events)] and len(snap_events) == f['events_count'] and dg([list(e.values()) for e in snap_events]) == f['events_digest'], '78_REAL_CRASH_SNAPSHOT')
            if f['where'].startswith('ACTIVE_') and f['where'] != 'ACTIVE_BUDGET_DURABLE':
                ident = f['id']
                plan = snap.execute('SELECT * FROM c78_active_plans WHERE id=?', (ident,)).fetchone()
                answer = snap.execute('SELECT * FROM c78_active_answers WHERE id=?', (ident,)).fetchone()
                observation = snap.execute('SELECT * FROM paid WHERE id=?', (ident,)).fetchone()
                ck(plan and dict(plan) == dict(next(r for r in plans if r['id'] == ident)), '78_PLAN_DURABLE_ACROSS_RESTART')
                ck(bool(observation) == (f['where'] != 'ACTIVE_PLAN_DURABLE') and bool(answer) == (f['where'] == 'ACTIVE_FILTER_DURABLE'), '78_PLAN_PHYSICAL_FILTER_CRASH_BOUNDARY')
                snapshot_data = json.loads(snap.execute('SELECT data FROM l_repairs WHERE id=?', (plan['job'],)).fetchone()[0])
                expected_h = json.loads(answer['body'])['after_h'] if answer else json.loads(plan['body'])['before_h']
                ck(snapshot_data['models'] == expected_h, '78_ATOMIC_FILTER_REPAIR_STATE')
            if f['where'] in ('CHECKPOINT_BEFORE_REFUSAL', 'CHECKPOINT_REFUSAL_DURABLE'):
                ck(snap.execute('SELECT count(*) FROM c77_checkpoint_refusals').fetchone()[0] == int(f['where'] == 'CHECKPOINT_REFUSAL_DURABLE'), '78_ATOMIC_ACTIVE_REFUSAL')
        stable = read(work / 'RESTART_STABILITY.json')
        tables = ('events', 'c76_results', 'c77_checkpoint_refusals', 'c78_active_plans', 'c78_active_answers', 'c78_budget_stops', 'l_repairs', 'family', 'certificates', 'receiver', 'l_inbox', 'l_outbox', 'paid')
        view = {t: [list(r) for r in c.execute('SELECT * FROM ' + t + ' ORDER BY rowid')] for t in tables}
        ck(stable['before_sha256'] == stable['after_sha256'] == dg(view) and stable['same_durable_state'] is True, '78_IDLE_RESTART_NO_DUPLICATE')
        ck(all(any(r['tag'] == tag and r['returncode'] == 0 for r in runs) for tag in ('IDEMPOTENT_RESTART_1', 'IDEMPOTENT_RESTART_2')), '78_TWO_IDLE_RESTARTS')
        outcomes = audit_results(work, code, runs)
        grid = audit_grid(work, code, runs)
        ck(outcomes['counts']['initial_contradictions'] == 1 and outcomes['counts'].get('late_contradictions', 0) == int(variant == 'ACTIVE_LATE'), '78_HISTORICAL_ERRORS_RETAINED')
        ck(report['first_active_queries'] == len(answers) and report['first_surviving_h'] == len(models) and report['mode'] == state['mode'] and report['revision'] == state['revision'], '78_REPORT_EXACT_STATE')
        ck(report['counts'] == {t: c.execute('SELECT count(*) FROM ' + t).fetchone()[0] for t in report['counts']}, '78_REPORT_COUNTS')
        return {'status': 'PASS_C78_INDEPENDENT_ACTIVE_CASE', 'variant': variant, 'initial_h': initial_h,
                'surviving_h': len(models), 'active_plans': len(plans), 'active_answers': len(answers),
                'checkpoint_refusals': len(refusals), 'budget_stops': len(stops), 'real_sigkills': len(faults),
                'pending_cancelled': len(cancelled), 'outcomes': outcomes['counts'], 'grid': grid, **effects}


def audit(work, code):
    cases = {name: audit_case(Path(work) / name, code) for name in CASES}
    totals = {key: sum(row[key] for row in cases.values()) for key in
              ('active_plans', 'active_answers', 'checkpoint_refusals', 'budget_stops', 'real_sigkills', 'pending_cancelled', 'child_effects')}
    return {'status': 'PASS_C78_INDEPENDENT_ACTIVE_LIFECYCLE', 'scenarios': len(cases), **totals, 'cases': cases,
            'limits': ['FINITE_DECLARED_SYNTHETIC_SCHEMAS', 'SAME_KNOWN_DEVELOPMENT_INPUTS',
                       'ACTIVE_RESOLUTION_ON_DECLARED_REPRESENTATIVES', 'SINGLE_HOST_TRUSTED_SERVICES',
                       'HISTORICAL_WRONG_EFFECTS_RETAINED', 'NO_COST_OR_CAPABILITY_ADVANTAGE_CLAIM']}


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    p.add_argument('--code', required=True)
    p.add_argument('--case', action='store_true')
    p.add_argument('--verify-summary', action='store_true')
    a = p.parse_args()
    result = audit_case(a.work, a.code) if a.case else audit(a.work, a.code)
    output = Path(a.work) / 'AUDIT_RESULT_POLICY_C78.json'
    if a.verify_summary:
        ck(read(output) == result, '78_SAVED_SUMMARY')
    else:
        output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(js({k: v for k, v in result.items() if k != 'cases'}))
