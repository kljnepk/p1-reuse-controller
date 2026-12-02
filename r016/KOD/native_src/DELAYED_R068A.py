"""R068A research extension: a genuine delayed reference for earlier EARLY reuse.

No fake PREPARE or checkpoint is attached to the earlier EARLY execution.
The independent later reference has its OWN real normalize/context/prepare/origin
and its own request ID/checkpoints. For the declared FlowAdapter only, request_id
is not an input to graph semantics. Existing inherited family update is used on
mismatch, and exhaustion of H fails closed. This is not a general distributed
concurrency/recovery implementation and cannot retract an already delivered Y1.
"""
from __future__ import annotations
import json
from typing import Any


def install(rt):
    c = rt.c
    need, clone, canon = c.need, c.clone, c.canon
    original = rt.Controller

    class DelayedController(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.store.conn.execute('''CREATE TABLE IF NOT EXISTS p1_late_reviews
                (id TEXT PRIMARY KEY, data_json TEXT NOT NULL)''')

        def _review(self, ident):
            row = self.store.conn.execute('SELECT data_json FROM p1_late_reviews WHERE id=?', (ident,)).fetchone()
            return json.loads(row[0]) if row else None

        def _write_review(self, ident, review, *, new=False):
            sql = 'INSERT INTO p1_late_reviews(id,data_json) VALUES(?,?)'
            if not new:
                sql += ' ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json'
            self.store.conn.execute(sql, (ident, canon(review)))

        def _check_target(self, ident):
            need(type(ident) is str and len(ident) <= 4000 and ident, 'INVALID_LATE_EXECUTION_ID')
            need(self._review(ident) is None, 'LATE_REFERENCE_ALREADY_REQUESTED')
            e = self.store.get('executions', ident)
            need(e.get('execution_kind') == 'EARLY_REUSE_AFTER_CONTEXT' and
                 e.get('source_kind') == 'REUSED' and e.get('bypassed') is True,
                 'ONLY_UNAUDITED_EARLY_REUSE_CAN_BE_REVIEWED')
            need('prepared' not in e and len(e['checkpoint_ids']) == 2 and
                 [s['stage_index'] for s in e['trace']] == [1, 2] and
                 e.get('origin_http_seq') is None, 'EARLY_WAS_FALSIFIED')
            route = e['route']
            need(route['route'] == 'REUSE' and route['generation'] > 0,
                 'NOT_LEARNED_EARLY_REUSE')
            cls = self.store.get('classes', route['class_id'])
            br = self.store.get('branches', route['branch'])
            need(cls['status'] == 'ACTIVE' and br['state'] == 'ACTIVE' and
                 cls['branch'] == br['id'] and cls['class_id'] == route['class_id'] and
                 cls['generation'] == route['generation'] and
                 cls['revision'] == route['class_revision'] and
                 cls['source_execution_id'] == route['source_execution_id'] and
                 cls['stored_result'] == e['result'], 'CLASS_REVISION_OR_STATE_CHANGED')
            need(cls['predicate'] == route['predicate'] and cls['support'] == route['support'],
                 'CLASS_PREDICATE_CHANGED')
            source = self.store.get('executions', route['source_execution_id'])
            need(source['source_kind'] == 'REAL_ORIGIN' and
                 source['result'] == cls['stored_result'] and
                 len(source['checkpoint_ids']) == 3 and
                 source.get('origin_http_seq') is not None, 'UNPROVEN_E1')
            checkpoint = self.store.get_checkpoint(source['checkpoint_ids'][1])
            need(checkpoint['request_id'] == source['request']['request_id'] and
                 checkpoint['stage_index'] == 2 and checkpoint['safe'] and
                 not self.adapter.check(checkpoint, br, source, set(rt.RAW)),
                 'NO_LEGAL_REAL_E1_CHECKPOINT')
            req = e['request']
            self.adapter.cfg.validate_request(req)
            need(canon(self.adapter.cfg.p) == self._cfg_pin,
                 'QUALIFIED_CONFIGURATION_CHANGED')
            pin = self._pin[req['tenant_id']]
            bind = e['context_binding']
            need(req['node_version'] == pin['version'] and
                 req['execution_context'] == pin['context'] and
                 bind['topology_sha256'] == pin['digest'] and
                 bind['version'] == pin['version'] and
                 bind['side_effect_signature'] == pin['signature'] and
                 e['routing_view']['request'] == req,
                 'DELAYED_CONTEXT_BINDING_CHANGED')
            # Only this FlowAdapter is certified to ignore request_id when computing the graph.
            need(self.adapter.__class__.__name__ in ('EarlyAdapter', 'EarlyR068Adapter'),
                 'REFERENCE_ID_NON_SEMANTIC_NOT_CERTIFIED')
            return e, cls, br, source

        def verify_delayed(self, execution_id):
            """Request a late, independent real reference; duplicate calls REFUSED.

            This is intentionally a synchronous single-controller research API.
            Marking the class PENDING precedes the physical HTTP reference, so
            even after a crash it is not eligible to route as ACTIVE.
            """
            ident = execution_id
            with self.store.tx():
                e, cls, br, source = self._check_target(ident)
                ref_id = ident + '::R068A_REAL_REFERENCE'
                need(not self.store.conn.execute('SELECT 1 FROM p1_executions WHERE id=?',
                                                 (ref_id,)).fetchone(), 'REFERENCE_ID_COLLISION')
                captured = clone(cls)
                cls['status'] = 'PENDING_LATE_REFERENCE'
                cls['revision'] += 1
                self.store.put('classes', cls['class_id'], cls)
                record = dict(id=ident, reference_id=ref_id, status='VERIFYING',
                              route_at_reuse=clone(e['route']), source_e1=source['id'],
                              original_checkpoint_ids=clone(e['checkpoint_ids']),
                              source_checkpoint_ids=clone(source['checkpoint_ids']),
                              pre_class=clone(captured), pending_class=clone(cls))
                self._write_review(ident, record, new=True)
                self.store.emit('R068A_LATE_START', record, '1c,3,7,R068A')
            try:
                # New, independently paid origin request. The original EARLY E2
                # retains only its two existing checkpoint IDs, forever.
                rr = clone(e['request']); rr['request_id'] = ref_id
                self.adapter.cfg.validate_request(rr)
                need(all(rr[k] == e['request'][k] for k in rr if k != 'request_id') and
                     set(rr) == set(e['request']), 'REFERENCE_COORDINATES_CHANGED')
                before = len(self.client.wire)
                prepared, trace, cps = self.adapter.execute_to_pre_origin(
                    rr, mode=ref_id + '/PREPARE', store_checkpoints=True)
                truth = self.adapter.execute_origin_from_prepared(
                    prepared, mode=ref_id + '/ORIGIN')
                wire = self.client.wire[before:]
                need([r['service'] for r in wire] ==
                     ['normalize', 'context', 'prepare', 'opaque_origin'] and
                     all(r.get('status') == 200 for r in wire) and len(cps) == 3 and
                     truth == wire[-1]['response']['result'], 'NOT_A_FULL_REAL_REFERENCE')
                need(all(prepared[k] == e['routing_view'][k] for k in
                         ('node_version', 'tenant_id', 'execution_context', 'side_effect_signature')) and
                     prepared['topology_sha256'] == e['context_binding']['topology_sha256'],
                     'NOT_A_COMPATIBLE_REFERENCE_CONTEXT')
                reference = dict(id=ref_id, request=rr, prepared=prepared,
                                 checkpoint_ids=cps,
                                 trace=trace + [dict(stage_index=4, stage_name='opaque_origin',
                                                     network_service_invocation=True)],
                                 result=truth, source_kind='REAL_ORIGIN',
                                 execution_kind='R068A_DELAYED_REAL_REFERENCE',
                                 origin_http_seq=wire[-1]['seq'],
                                 primary_origin_calls=1, bypassed=False,
                                 route=dict(route='ORIGIN', reason='LATE_REAL_REFERENCE'),
                                 verified_for_execution_id=ident)
                with self.store.tx():
                    pending = self.store.get('classes', captured['class_id'])
                    need(pending == cls and self._review(ident)['status'] == 'VERIFYING',
                         'STALE_LATE_FEEDBACK_COMMIT')
                    self.store.put('executions', ref_id, reference, new=True)
                    self.store.emit('R068A_LATE_REAL_REFERENCE', dict(
                        execution_id=ident, reference_id=ref_id,
                        primary_result=e['result'], actual_result=truth,
                        origin_http_seq=reference['origin_http_seq'],
                        early_cp=e['checkpoint_ids'], late_cp=cps,
                        reference_wire=[r['seq'] for r in wire],
                        same_context=True, request_id_is_nonsemantic_in_flow=True),
                        '1c,3,7,R068A')
                if truth == e['result']:
                    with self.store.tx():
                        live = self.store.get('classes', captured['class_id'])
                        need(live == cls, 'STALE_POSITIVE_VERDICT')
                        live['status'] = 'ACTIVE'; live['revision'] += 1
                        self.store.put('classes', live['class_id'], live)
                        record.update(status='VERIFIED_MATCH', reference_result=truth,
                                      reference_http_seq=reference['origin_http_seq'],
                                      final_class_revision=live['revision'])
                        self._write_review(ident, record)
                        self.store.emit('R068A_LATE_VERDICT', dict(id=ident, status='VERIFIED_MATCH',
                                      truth=truth, revision=live['revision']), '7,R068A')
                    return dict(status='VERIFIED_MATCH', execution_id=ident,
                                reference_id=ref_id, truth=truth, changed_family=False)
                # Divergent REAL HTTP observation: quarantine before attempting
                # any further inference. The already delivered response cannot be undone.
                self.disable(br['id'], 'QUARANTINED_LATE_MISMATCH', 'R068A_REAL_MISMATCH')
                with self.store.tx():
                    pending = self.store.get('classes', captured['class_id'])
                    need(pending == cls, 'STALE_NEGATIVE_VERDICT')
                    pending['status'] = 'QUARANTINED_LATE_MISMATCH'
                    pending['revision'] += 1
                    self.store.put('classes', pending['class_id'], pending)
                # Existing family already has a pair; new evidence can refine H.
                # Exhausted H -> OFF_EMPTY_H. It MUST NOT synthesize a new winner.
                try:
                    repair = (self.update_family(br['id'], reference, 'DELAYED_AUDIT_MISMATCH')
                              if br['pair'] is not None else
                              {'status': 'OFF_NO_ORIGINAL_PAIR', 'reason': 'REQUIRES_NEW_DIAGNOSIS'})
                except c.Refusal as exc:
                    repair = dict(status='OFF_INFERENCE_REFUSED', reason=str(exc))
                record.update(status='MISMATCH_QUARANTINED', reference_result=truth,
                              reference_http_seq=reference['origin_http_seq'], repair=repair,
                              previously_issued_error=True)
                with self.store.tx():
                    self._write_review(ident, record)
                    self.store.emit('R068A_LATE_VERDICT', dict(id=ident,
                                    status='MISMATCH_QUARANTINED', truth=truth,
                                    repair=repair, previously_issued_error=True), '7,R068A')
                return dict(status='MISMATCH_QUARANTINED', execution_id=ident,
                            reference_id=ref_id, truth=truth, changed_family=True, repair=repair,
                            previously_issued_error=True)
            except BaseException as exc:
                # The full reference was not proven. Never reactivate by guessing.
                try:
                    with self.store.tx():
                        row = self.store.get('classes', cls['class_id'])
                        if row.get('status') == 'PENDING_LATE_REFERENCE':
                            row['status'] = 'QUARANTINED_LATE_REFERENCE_FAILURE';row['revision'] += 1
                            self.store.put('classes', row['class_id'], row)
                        latest = self._review(ident)
                        if latest is not None and latest['status'] == 'VERIFYING':
                            latest.update(status='FAILED_CLOSED', error=type(exc).__name__ + ': ' + str(exc))
                            self._write_review(ident, latest)
                            self.store.emit('R068A_LATE_FAILURE', dict(id=ident,
                                            status='FAILED_CLOSED', error=latest['error']), '3,7,R068A')
                except BaseException:
                    pass  # Pending status remains in DB on process death/fault.
                raise

    rt.Controller = DelayedController
    return original, DelayedController
