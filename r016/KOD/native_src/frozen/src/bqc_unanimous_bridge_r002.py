#!/usr/bin/env python3
"""Local-only BQC extension; deterministic finite version space, no external APIs.

All network endpoints are bound to 127.0.0.1 by preserved R059 infrastructure.
This is an implementation/effect signal, not a novelty or production guarantee.
"""
from __future__ import annotations
import argparse
import copy
import dataclasses
import hashlib
import json
import platform
import sys
import time
from collections import Counter
from pathlib import Path

import r059_base_preserved as b

ROOT = Path(__file__).resolve().parent
METHODS = ('BQC_COMPILED_UNANIMOUS', 'STANDARD_VERSION_SPACE',
           'FIRST_SURVIVOR', 'ALWAYS_ORIGIN')
WITNESS = (20, 10, 25, True)


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def key(req):
    return tuple(req[k] for k in b.RAW_FIELDS)


def make_request(name, balance, credit, amount, vip, **kwargs):
    return b.base_request(request_id=name, balance=balance, credit=credit,
                          amount=amount, vip=vip, **kwargs)


def frozen_requests():
    rows = []
    for balance in (0, 20, 40, 60):
        for credit in (0, 10, 25, 40):
            for vip in (False, True):
                for margin in range(-4, 5):
                    rows.append(make_request(f'grid-{len(rows):04}', balance, credit,
                                             max(1, balance + credit + margin), vip))
    for balance in (20, 40, 60, 80):
        for credit in (0, 25):
            for vip in (False, True):
                rows.append(make_request(f'unaffected-{len(rows):04}', balance, credit,
                                         balance - 1, vip))
    for field, value in (('node_version', 'policy-v2'), ('tenant_id', 'tenant-B'),
                         ('execution_context', 'different-context'), ('amount', 250)):
        for n in range(3):
            req = make_request(f'ood-{field}-{n}', 40, 25, 60, True)
            req[field] = value
            rows.append(req)
    return rows


def prediction(hypothesis, request):
    # These hypotheses describe the affected broad-DENY region only.
    return 'ALLOW' if hypothesis.predict_allow_recovery(request) else 'DENY'


class DirectVersionSpace:
    """Independent matched baseline with the same evidence and cache sources.

    It does not call the compiled child predicates; it enumerates predictions.
    No active truth function is read by route().
    """
    def __init__(self, envelope, hypotheses, unaffected, source_results, method):
        self.envelope = envelope
        self.hypotheses = tuple(hypotheses)
        self.unaffected = unaffected
        self.source_results = dict(source_results)
        self.method = method

    def route(self, prepared):
        req = prepared['request']
        supported, reasons = self.envelope.contains(prepared)
        if not supported or self.method == 'ALWAYS_ORIGIN':
            return {'route': 'ORIGIN', 'result': None, 'class_id': None,
                    'reason': 'outside_support' if not supported else 'always_origin',
                    'details': reasons}
        if self.unaffected.matches(req):
            return {'route': 'LOCAL_BYPASS', 'result': self.unaffected.stored_result,
                    'class_id': self.unaffected.class_id, 'reason': 'unaffected_class'}
        if not self.hypotheses:
            return {'route': 'ORIGIN', 'result': None, 'class_id': None,
                    'reason': 'empty_family'}
        if self.method == 'FIRST_SURVIVOR':
            outputs = {prediction(self.hypotheses[0], req)}
        else:
            outputs = {prediction(h, req) for h in self.hypotheses}
        if len(outputs) == 1:
            predicted = next(iter(outputs))
            if predicted in self.source_results:
                return {'route': 'LOCAL_BYPASS', 'result': self.source_results[predicted],
                        'class_id': f'C_UNANIMOUS_{predicted}', 'reason': 'common_result'}
        return {'route': 'ORIGIN', 'result': None, 'class_id': None,
                'reason': 'hypotheses_disagree'}


def install_unanimous_children(registry, store, parent_id, hypotheses, source_results):
    before = registry.snapshot()
    parent = registry.classes[parent_id]
    parent.status = 'RETIRED_REFINED'
    parent.revision += 1
    registry.install(parent)
    # Any update invalidates previous children before considering the new H.
    # Without this step reinstalling empty H could leave stale predicates ACTIVE.
    for child in list(registry.classes.values()):
        if child.parent_id == parent_id:
            child.status = 'RETIRED_REPLACED'
            child.revision += 1
            registry.install(child)
    if hypotheses:
        for result in ('ALLOW', 'DENY'):
            parts = [h.relation_spec() for h in hypotheses]
            if result == 'DENY':
                parts = [b.not_spec(p) for p in parts]
            child = b.LocalClass(
                class_id=f'C_UNANIMOUS_{result}', parent_id=parent_id,
                predicate=b.and_spec(parent.predicate, *parts),
                stored_result=source_results[result],
                support=registry.envelope.to_json())
            registry.install(child)
    after = registry.snapshot()
    changed = [name for name in before if before[name]['hash'] != after[name]['hash']]
    assert parent_id in changed
    assert all(name == parent_id or registry.classes[name].parent_id == parent_id
               for name in changed)
    if not hypotheses:
        assert not any(c.status == 'ACTIVE' and c.parent_id == parent_id
                       for c in registry.classes.values())
    assert before['C_ALLOW_BALANCE']['hash'] == after['C_ALLOW_BALANCE']['hash']
    evidence = {'hypotheses': [dataclasses.asdict(h) for h in hypotheses],
                'remaining_count': len(hypotheses), 'changed_existing': changed,
                'unaffected_hash_before': before['C_ALLOW_BALANCE']['hash'],
                'unaffected_hash_after': after['C_ALLOW_BALANCE']['hash'],
                'before': before, 'after': after,
                'source_results': source_results,
                'empty_family_creates_no_children': not hypotheses}
    store.log_event('R003_VARIANT', 'unanimous_descendants_installed', evidence)
    return evidence


def decision_row(workflow, router, request, method, *, expected=None):
    before = len(workflow.client.metrics.rows)
    prepared, _, _ = workflow.execute_to_pre_origin(request, mode=method,
                                                   store_checkpoints=False)
    route = router.route(prepared)
    bypassed = route['route'] == 'LOCAL_BYPASS'
    result = route['result'] if bypassed else workflow.execute_origin_from_prepared(
        prepared, mode=method)
    rows = workflow.client.metrics.rows[before:]
    origin_calls = sum(row.service == 'opaque_origin' for row in rows)
    assert origin_calls == int(not bypassed)
    assert len(rows) == 3 + origin_calls
    return {'request_id': request['request_id'], 'method': method,
            'request': dict(request), 'result': result, 'bypassed': bypassed,
            'origin_calls': origin_calls, 'all_http_calls': len(rows),
            'class_id': route.get('class_id'), 'route': route['route'],
            'expected': expected, 'error': expected is not None and result != expected,
            'request_bytes': sum(row.request_bytes for row in rows),
            'response_bytes': sum(row.response_bytes for row in rows)}


def canonical_decisions(rows):
    return [{k: row[k] for k in ('request_id', 'result', 'bypassed', 'origin_calls',
                                 'all_http_calls', 'error')} for row in rows]


def run_case(output, outside_family=False):
    output.mkdir(parents=True, exist_ok=False)
    metrics = b.MetricsLedger()
    store = b.StateStore(output / 'evidence.sqlite')
    client = b.JsonHttpClient(metrics)

    # Separate fixed runtime function for this entire run; never mutated mid-run.
    def origin(payload):
        req = payload['request']
        result = b.opaque_policy_reference(req)
        if outside_family and key(req) == WITNESS:
            result = 'DENY'
        return {'result': result, 'node_version': b.NODE_VERSION,
                'side_effect_signature': b.SIDE_EFFECT_SIGNATURE}

    services = [b.start_service('normalize', b.service_normalize),
                b.start_service('context', b.service_context),
                b.start_service('prepare', b.service_prepare),
                b.start_service('opaque_origin', origin)]
    workflow = b.Workflow(endpoints=b.WorkflowEndpoints(*(s.url for s in services)),
                          client=client, store=store)
    envelope = b.SupportEnvelope(
        node_version=b.NODE_VERSION, tenant_id=b.TENANT,
        execution_context=b.EXECUTION_CONTEXT, side_effect_signature=b.SIDE_EFFECT_SIGNATURE,
        numeric_ranges={'balance': (0, 200), 'credit': (0, 100), 'amount': (0, 200)})
    registry = b.ClassRegistry(store, envelope)
    try:
        e1 = workflow.execute_full(make_request('E1', 25, 0, 70, False), mode='SOURCE_E1')
        e_allow = workflow.execute_full(make_request('ALLOW_SOURCE', 70, 0, 60, False),
                                        mode='SOURCE_UNAFFECTED')
        unaffected, affected = b.install_initial_classes(
            store=store, registry=registry, initial_allow_relation=b.relation_spec(1, 0, 0),
            allow_source_execution=e_allow, deny_source_execution=e1)
        request_e2 = make_request('E2', 40, 25, 60, True)
        e2 = b.execute_with_gateway(workflow=workflow, registry=registry, store=store,
                                   request=request_e2, mode='FALSE_REUSE_E2')
        verify = b.trusted_verify(workflow=workflow, store=store,
                                 prepared=e2['prepared'], reused_result=e2['result'])
        pair = b.derive_execution_pair_delta(first=e1, second=e2, cache_class=affected,
                                             verification=verify, store=store)
        affected.status = 'QUARANTINED_REFINEMENT'
        affected.revision += 1
        registry.install(affected)
        selected = b.select_latest_safe_checkpoint(
            store=store, request_id='E1', substituted_fields=set(pair['differences']))
        cp = selected['checkpoint']
        assert cp['request_id'] == 'E1' and cp['state']['request'] == pair['first_request']
        assert cp['stage_name'] == 'pre_origin'
        hypotheses = [h for h in b.hypothesis_space()
                      if prediction(h, e1['request']) == e1['result']
                      and prediction(h, request_e2) == verify['origin_result']]
        probes = []
        for i, (kind, request, sources, fields) in enumerate(b.paired_seed_requests(pair), 1):
            obs, hypotheses = b.execute_probe(
                workflow=workflow, store=store, checkpoint_id=cp['checkpoint_id'],
                base_request=request_e2, request=request, kind=kind,
                source_map=sources, probe_id=f'P{i:02}', candidates_before=len(hypotheses),
                remaining=hypotheses, paired_delta=pair, selected_delta_fields=fields)
            probes.append(dataclasses.asdict(obs))
        assert len(probes) == 4 and len(hypotheses) > 1
        assert all(h in b.hypothesis_space() for h in hypotheses)
        assert b.Hypothesis('vip', 1, 1, 0) in hypotheses
        source_results = {'DENY': e1['result'], 'ALLOW': verify['origin_result']}
        refinement = install_unanimous_children(registry, store, affected.class_id,
                                                hypotheses, source_results)
        source_bindings = {
            'C_UNANIMOUS_DENY': {'execution': 'E1', 'result': e1['result'],
                                 'checkpoint': cp['checkpoint_id']},
            'C_UNANIMOUS_ALLOW': {'execution': 'E2_reference',
                                  'result': verify['origin_result'],
                                  'verification_event': verify['verification_event_sequence']}}
        store.log_event('R003_VARIANT', 'child_cache_value_provenance', source_bindings)
        routers = {'BQC_COMPILED_UNANIMOUS': registry}
        for method in METHODS[1:]:
            routers[method] = DirectVersionSpace(envelope, hypotheses, unaffected,
                                                  source_results, method)

        if outside_family:
            witness = make_request('outside-family-witness', *WITNESS)
            rows = [decision_row(workflow, routers[method], witness, method, expected='DENY')
                    for method in METHODS]
            assert all(prediction(h, witness) == 'ALLOW' for h in hypotheses)
            assert rows[0]['error'] and rows[1]['error'] and not rows[3]['error']
            prepared, _, _ = workflow.execute_to_pre_origin(witness, mode='OUTSIDE_AUDIT',
                                                           store_checkpoints=False)
            audit_result = workflow.execute_origin_from_prepared(prepared, mode='OUTSIDE_AUDIT')
            remaining = [h for h in hypotheses if prediction(h, witness) == audit_result]
            assert not remaining
            empty_update = install_unanimous_children(registry, store, affected.class_id,
                                                        remaining, source_results)
            after = decision_row(workflow, registry, dict(witness, request_id='after-audit'),
                                 'POST_AUDIT_EMPTY_FAMILY', expected='DENY')
            assert not after['bypassed'] and not after['error']
            outcome = {'status': 'EXPECTED_NO_GO_TRUTH_OUTSIDE_FAMILY',
                       'counterexample': rows, 'post_audit': after,
                       'remaining_after_audit': 0,
                       'empty_update': empty_update,
                       'stale_active_children_after_empty_update': sum(
                           c.status == 'ACTIVE' and c.parent_id == affected.class_id
                           for c in registry.classes.values()),
                       'unaffected_hash_after_audit': registry.snapshot()['C_ALLOW_BALANCE']['hash']}
            assert outcome['unaffected_hash_after_audit'] == refinement['unaffected_hash_before']
            save(output / 'outside_family.json', outcome)
        else:
            requests = frozen_requests()
            all_rows = {}
            for method in METHODS:
                # Offline reference is restricted to evaluation, after route and runtime return.
                rows = []
                for request in requests:
                    row = decision_row(workflow, routers[method], request, method)
                    row['expected'] = b.opaque_policy_reference(request)
                    row['error'] = row['result'] != row['expected']
                    rows.append(row)
                all_rows[method] = rows
            assert canonical_decisions(all_rows[METHODS[0]]) == canonical_decisions(all_rows[METHODS[1]])
            assert not any(r['error'] for r in all_rows[METHODS[0]])
            assert not any(r['error'] for r in all_rows['ALWAYS_ORIGIN'])
            assert any(r['error'] for r in all_rows['FIRST_SURVIVOR'])
            assert all(not r['bypassed'] for r in all_rows[METHODS[0]]
                       if r['request_id'].startswith('ood-'))
            summaries = {}
            for method, rows in all_rows.items():
                summaries[method] = {
                    'requests': len(rows), 'errors': sum(r['error'] for r in rows),
                    'bypasses': sum(r['bypassed'] for r in rows),
                    'origin_http': sum(r['origin_calls'] for r in rows),
                    'all_http': sum(r['all_http_calls'] for r in rows),
                    'request_bytes': sum(r['request_bytes'] for r in rows),
                    'response_bytes': sum(r['response_bytes'] for r in rows),
                    'ood_origin': sum(not r['bypassed'] for r in rows
                                      if r['request_id'].startswith('ood-'))}
            save(output / 'raw_decisions.json', all_rows)
            grid = {'states': 0, 'errors_compiled': 0, 'errors_standard': 0,
                    'route_disagreements': 0, 'hypothesis_disagreements': 0,
                    'permutation_failures': 0}
            permuted = DirectVersionSpace(envelope, tuple(reversed(hypotheses)), unaffected,
                                          source_results, 'STANDARD_VERSION_SPACE')
            for balance in range(0, 101, 10):
                for credit in range(0, 61, 10):
                    for amount in range(151):
                        for vip in (False, True):
                            req = make_request('grid-check', balance, credit, amount, vip)
                            prepared = b.service_prepare({'request': req})
                            actual = registry.route(prepared)
                            baseline = routers['STANDARD_VERSION_SPACE'].route(prepared)
                            perm = permuted.route(prepared)
                            grid['states'] += 1
                            if actual['route'] == 'LOCAL_BYPASS':
                                grid['errors_compiled'] += actual['result'] != b.opaque_policy_reference(req)
                            if baseline['route'] == 'LOCAL_BYPASS':
                                grid['errors_standard'] += baseline['result'] != b.opaque_policy_reference(req)
                            grid['route_disagreements'] += (actual['result'], actual['route'] == 'LOCAL_BYPASS') != (baseline['result'], baseline['route'] == 'LOCAL_BYPASS')
                            grid['permutation_failures'] += (baseline['result'], baseline['route']) != (perm['result'], perm['route'])
                            if balance < amount:
                                grid['hypothesis_disagreements'] += len({prediction(h, req) for h in hypotheses}) > 1
            assert all(grid[k] == 0 for k in ('errors_compiled', 'errors_standard',
                                             'route_disagreements', 'permutation_failures'))
            metadata_controls = []
            prepared = b.service_prepare({'request': request_e2})
            for field in ('node_version', 'tenant_id', 'execution_context', 'side_effect_signature'):
                changed = copy.deepcopy(prepared)
                changed[field] = 'different-value'
                result = registry.route(changed)
                metadata_controls.append({'changed_field': field, 'route': result})
                assert result['route'] != 'LOCAL_BYPASS'
            outcome = {'status': 'PASS_BOUNDED_IMPLEMENTATION', 'traffic': summaries,
                       'finite_grid': grid, 'metadata_controls': metadata_controls,
                       'matched_baseline_identical': True}

        outcome.update({'outside_family': outside_family,
                        'remaining_hypotheses': [dataclasses.asdict(h) for h in hypotheses],
                        'remaining_count': len(hypotheses),
                        'initial_family_size': len(b.hypothesis_space()),
                        'probe_pairs': len(probes),
                        'full_probe_http': metrics.snapshot_count(mode='counterfactual_full_replay_baseline'),
                        'suffix_probe_http': metrics.snapshot_count(mode='counterfactual_suffix_probe'),
                        'all_recorded_http': len(metrics.rows),
                        'all_recorded_origin_http': metrics.snapshot_count(service='opaque_origin'),
                        'all_recorded_request_bytes': sum(r.request_bytes for r in metrics.rows),
                        'all_recorded_response_bytes': sum(r.response_bytes for r in metrics.rows),
                        'source_bindings': source_bindings,
                        'scope': 'fixed deterministic localhost services; configured support; finite supplied model family',
                        'unaffected_class_unchanged': True})
        save(output / 'results.json', outcome)
        save(output / 'computed_pair_delta.json', pair)
        save(output / 'selected_checkpoint.json', selected)
        save(output / 'paired_probes.json', probes)
        save(output / 'local_refinement.json', refinement)
        save(output / 'http_aggregates.json', metrics.aggregate())
        b.write_csv(output / 'raw_http.csv', [dataclasses.asdict(r) for r in metrics.rows],
                    [f.name for f in dataclasses.fields(b.HttpMetric)])
        store.export_events(output / 'events.jsonl')
        return outcome
    finally:
        client.close()
        for service in services:
            service.close()
        store.close()


def run(output):
    # Hashes establish a reproducible content freeze, not patent priority or trusted time.
    lock = json.loads((ROOT / 'PROTOCOL_LOCK_R002.json').read_text())
    assert all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest
               for name, digest in lock['files'].items())
    output.mkdir(parents=True, exist_ok=False)
    save(output / 'pre_execution_receipt.json', {
        'protocol_lock': lock, 'python': sys.version, 'platform': platform.platform(),
        'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'created_ns': time.time_ns(), 'network_boundary': '127.0.0.1 only',
        'methods': METHODS, 'requests': frozen_requests()})
    first = run_case(output / 'in_family_run1')
    second = run_case(output / 'in_family_run2')
    assert first['traffic'] == second['traffic']
    assert first['finite_grid'] == second['finite_grid']
    raw1 = json.loads((output / 'in_family_run1/raw_decisions.json').read_text())
    raw2 = json.loads((output / 'in_family_run2/raw_decisions.json').read_text())
    assert all(canonical_decisions(raw1[m]) == canonical_decisions(raw2[m]) for m in METHODS)
    outside = run_case(output / 'outside_family', outside_family=True)
    summary = {'status': 'PASS_WITH_EXPLICIT_OUTSIDE_FAMILY_NO_GO',
               'two_runs_counts_and_decisions_identical': True,
               'remaining_hypotheses': first['remaining_count'],
               'traffic_each_run': first['traffic'],
               'grid_each_run': first['finite_grid'],
               'probe_http_each_run': {'suffix': first['suffix_probe_http'],
                                      'full': first['full_probe_http']},
               'outside_family_status': outside['status'],
               'all_experiment_http': sum(r['all_recorded_http'] for r in (first, second, outside)),
               'all_experiment_origin_http': sum(r['all_recorded_origin_http'] for r in (first, second, outside)),
               'forbidden_claims': ['novelty of unanimous version space',
                                    'guarantee when truth is outside the supplied family',
                                    'remote version authority or race-free deployment guarantee',
                                    'real-world latency, energy, throughput, or production safety guarantee']}
    save(output / 'SUMMARY.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output-dir', type=Path, required=True)
    run(parser.parse_args().output_dir.resolve())
