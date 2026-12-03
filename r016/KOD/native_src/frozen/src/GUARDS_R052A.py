#!/usr/bin/env python3
"""R052A isolated, fail-closed guard prototype layered on pinned R059.

Not a production-safe replacement. No modifications/monkeypatching of R059.
The validation gate is single-process / non-concurrent and assumes a trusted
SQLite file and trusted in-memory registry. It does not authenticate checkpoints.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
import r059_base_preserved as b

class GuardRefusal(RuntimeError):
    pass


def assert_guard(ok: bool, reason: str) -> None:
    if not ok:
        raise GuardRefusal(reason)


def inspect_checkpoint(cp: Mapping[str, Any], *, source_id: str, changed: set[str],
                       version: str = b.NODE_VERSION,
                       tenant: str = b.TENANT, context: str = b.EXECUTION_CONTEXT) -> list[str]:
    """Return explicit refusal reasons, including nested metadata and dual payload."""
    reasons = []
    if cp['request_id'] != source_id: reasons.append('foreign_checkpoint_source')
    if not cp['safe']: reasons.append('unsafe_checkpoint')
    if cp['stage_index'] not in (1, 2, 3): reasons.append('unrecognized_stage')
    if cp['stage_name'] not in ('normalize', 'context', 'pre_origin'): reasons.append('unrecognized_stage_name')
    trace = cp['trace']
    if (not isinstance(trace, list) or not trace or
        trace[-1].get('stage_index') != cp['stage_index'] or
        trace[-1].get('stage_name') != ('prepare' if cp['stage_index'] == 3 else cp['stage_name']) or
        not all(t.get('side_effect_free') is True for t in trace)):
        reasons.append('trace_not_safe')
        mutable = set()
    else:
        mutable = set(trace[-1].get('mutable_fields', []))
    if not changed.issubset(mutable) or not changed.issubset(b.RAW_FIELDS):
        reasons.append('not_mutable')
    st = cp.get('state', {})
    if not isinstance(st, dict) or not isinstance(st.get('request'), dict):
        return reasons + ['missing_request']
    req = st['request']
    if req.get('request_id') != source_id: reasons.append('nested_request_source')
    for k, v in (('node_version', version), ('tenant_id', tenant), ('execution_context', context)):
        if req.get(k) != v: reasons.append('nested_'+k)
        if k in st and st[k] != req.get(k): reasons.append('top_level_'+k)
    if st.get('stage') != ('prepare' if cp['stage_index']==3 else cp['stage_name']):
        reasons.append('stage_state_mismatch')
    if cp['stage_index'] == 2 and st.get('context_token') != tenant + '::' + context:
        reasons.append('context_token_mismatch')
    if cp['stage_index'] == 3:
        if st.get('side_effect_signature') != b.SIDE_EFFECT_SIGNATURE:
            reasons.append('side_effect_signature')
        payload = st.get('opaque_payload')
        if not isinstance(payload, dict) or any(field not in payload or field not in req
                      or type(req[field]) is not type(payload[field]) or req[field] != payload[field]
                      for field in b.RAW_FIELDS):
            reasons.append('dual_payload_mismatch')
        if st.get('node_version') != version:
            reasons.append('missing_or_stale_prepared_version')
    return sorted(set(reasons))


def safe_select(*, store: b.StateStore, request_id: str, substituted_fields: set[str]) -> dict[str, Any]:
    evaluated = []
    chosen = None
    for cp in sorted(store.checkpoints_for_request(request_id), key=lambda x: x['stage_index'], reverse=True):
        reasons = inspect_checkpoint(cp, source_id=request_id, changed=substituted_fields)
        evaluated.append({'id':cp['checkpoint_id'], 'stage':cp['stage_index'], 'reasons':reasons})
        if not reasons and chosen is None:
            chosen = cp
    if chosen is None:
        store.log_event('R052A', 'checkpoint_refused', {'source':request_id,'evaluation':evaluated})
        raise GuardRefusal('NO_SAFE_CHECKPOINT')
    store.log_event('R052A', 'checkpoint_selected', {'source':request_id,
                    'checkpoint_id':chosen['checkpoint_id'],'evaluation':evaluated})
    return {'checkpoint':chosen, 'evaluation':evaluated}


def safe_restore(*, store: b.StateStore, checkpoint_id: str, replacements: Mapping[str, Any]) -> dict[str, Any]:
    cp = store.get_checkpoint(checkpoint_id)
    assert_guard(cp['stage_index']==3, 'PREPARED_CHECKPOINT_REQUIRED')
    assert_guard(set(replacements).issubset(set(b.RAW_FIELDS)), 'REPLACEMENT_FIELD_NOT_ALLOWED')
    before = inspect_checkpoint(cp, source_id=cp['request_id'],changed=set(replacements))
    assert_guard(not before, 'SOURCE_CHECKPOINT_REJECTED:'+','.join(before))
    for field,value in replacements.items():
        if field == 'vip':
            assert_guard(type(value) is bool, 'INVALID_VIP_TYPE')
        else:
            assert_guard(type(value) is int and 0 <= value <= 200, 'INVALID_NUMERIC_FIELD')
    state,_ = b.restore_and_substitute(store=store,checkpoint_id=checkpoint_id,replacements=replacements)
    # The clone returned by R059 must preserve both representations.
    for f in b.RAW_FIELDS:
        assert_guard(type(state['request'][f]) is type(state['opaque_payload'][f]) and
                     state['request'][f] == state['opaque_payload'][f], 'RESTORE_DUAL_PAYLOAD_MISMATCH')
    assert_guard(state.get('node_version') == b.NODE_VERSION and
                 state['request'].get('node_version') == b.NODE_VERSION,
                 'RESTORE_VERSION_CHANGED')
    return state


@dataclass
class PendingRefinement:
    source_id: str
    child_allow: str
    child_deny: str
    state: str = 'PENDING_VALIDATION'


def begin_refinement(*, store: b.StateStore, registry: b.ClassRegistry,
                     affected_id: str, winner: b.Hypothesis) -> PendingRefinement:
    """New class children start PENDING; base gateway cannot bypass them."""
    assert_guard(affected_id in registry.classes, 'NO_AFFECTED_CLASS')
    parent = registry.classes[affected_id]
    assert_guard(parent.status in ('ACTIVE','QUARANTINED','QUARANTINED_REFINEMENT'),
                 'PARENT_NOT_ELIGIBLE')
    assert_guard(parent.stored_result=='DENY','THIS_PROTOTYPE_ONLY_SUPPORTS_DENY_PARENT')
    a,d='C_ALLOW_VIP_RECOVERY','C_DENY_REFINED'
    assert_guard(a not in registry.classes and d not in registry.classes, 'CHILD_ID_COLLISION')
    pred = parent.predicate
    candidate = winner.relation_spec()
    # Retire parent before installing pending classes (fail-closed on interruption).
    parent.status='RETIRED_REFINED'; parent.revision += 1
    registry.install(parent)
    for ident,condition,output in (
        (a, b.and_spec(pred,candidate), 'ALLOW'),
        (d, b.and_spec(pred,b.not_spec(candidate)), 'DENY')):
        registry.install(b.LocalClass(class_id=ident,parent_id=affected_id,
              predicate=condition,stored_result=output,support=registry.envelope.to_json(),
              status='PENDING_VALIDATION', revision=1))
    store.log_event('R052A','refinement_staged',{'parent':affected_id,
                    'children':[a,d],'status':'PENDING_VALIDATION'})
    return PendingRefinement(affected_id,a,d)


def validate_refinement(*, pending: PendingRefinement, store: b.StateStore,
                        registry: b.ClassRegistry, workflow: b.Workflow,
                        requests: Sequence[dict[str, Any]],
                        mode: str) -> dict[str, Any]:
    """Real HTTP origin probes. Rejects on mismatch or missing coverage.

    Only predeclared, targeted smoke tests; NOT generalization or blind holdout.
    """
    assert_guard(pending.state=='PENDING_VALIDATION', 'PENDING_ALREADY_RESOLVED')
    assert_guard(len(requests)>=5 and len(requests)<=12, 'INVALID_VALIDATION_COUNT')
    assert_guard(len({r['request_id'] for r in requests})==len(requests), 'DUPLICATE_REQUEST_ID')
    kids=[registry.classes[pending.child_allow],registry.classes[pending.child_deny]]
    assert_guard(all(k.status=='PENDING_VALIDATION' for k in kids),'CHILD_ALREADY_ACTIVE')
    decisions=[]
    counts=Counter()
    for req in requests:
        prepared,_,_=workflow.execute_to_pre_origin(req,mode=mode,store_checkpoints=False)
        ok,why=registry.envelope.contains(prepared)
        matches=[k for k in kids if b.eval_relation(k.predicate,prepared['request'])] if ok else []
        predicted=matches[0].stored_result if len(matches)==1 else None
        who=matches[0].class_id if len(matches)==1 else None
        truth=workflow.execute_origin_from_prepared(prepared,mode=mode)
        if who is not None:counts[who]+=1
        decisions.append({'request_id':req['request_id'],'class_id':who,'predicted':predicted,
                         'truth_http':truth,'correct':predicted==truth,
                         'within_envelope':ok,'envelope_reasons':why})
    sufficient=all(counts[k.class_id]>=2 for k in kids)
    passed=sufficient and all(x['correct'] and x['class_id'] is not None for x in decisions)
    status='ACTIVE' if passed else 'QUARANTINED_VALIDATION'
    for kid in kids:
        kid.status=status
        kid.revision+=1
        registry.install(kid)
    pending.state='VALIDATED_ACTIVE' if passed else 'VALIDATION_REJECTED'
    store.log_event('R052A','refinement_validation_decision',{
        'status':pending.state, 'probe_rows':decisions,'coverage':dict(counts),
        'needs_two_per_child':True,'all_actual_origin_http':True})
    return {'status':pending.state,'children_status':status,'coverage':dict(counts),
            'rows':decisions, 'origin_calls':len(decisions)}
