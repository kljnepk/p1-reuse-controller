"""Independent after-the-fact auditor for synthetic R068B late mismatch.

Does NOT import the tested oracle or the controller. Derives flow and conditional
policy outcome from frozen input and verifies raw HTTP, SQLite, and certificates.
"""
from __future__ import annotations
import argparse, collections, hashlib, json, sqlite3, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frozen'))
from REFERENCE_R062A import graph,maxflow,verify,predict,predicate
from WORKLOAD_R062A import make, RAW,canon

def need(ok,message):
    if not ok:raise AssertionError(message)

def lines(path):return [json.loads(s) for s in path.read_text(encoding='utf-8').splitlines() if s]

def independent_hold(req,p):
    return (req['vip'] is p['vip_required'] and
            p['balance_inclusive'][0]<=req['balance']<=p['balance_inclusive'][1] and
            p['credit_inclusive'][0]<=req['credit']<=p['credit_inclusive'][1] and
            p['amount_inclusive'][0]<=req['amount']<=p['amount_inclusive'][1])

def audit(path:Path):
    root=Path(path)
    protocol=json.loads((root/'PROTOCOL.json').read_text())
    policy=json.loads((root/'ORACLE_POLICY.json').read_text())
    commit=json.loads((root/'ORACLE_COMMITMENT.json').read_text())
    must_keys={'policy_version','reason','vip_required','balance_inclusive','credit_inclusive',
               'amount_inclusive','effect'}
    need(set(policy)==must_keys and policy['effect']=='DENY_when_baseline_flow_would_ALLOW'
         and policy['policy_version']=='admission-hold-v1','UNQUALIFIED_POLICY_SCHEMA')
    need(type(policy['vip_required']) is bool and all(len(policy[k])==2 and
         all(type(t) is int for t in policy[k]) and policy[k][0]<=policy[k][1]
         for k in ('balance_inclusive','credit_inclusive','amount_inclusive')),
         'BROKEN_POLICY_BOUNDS')
    digest=hashlib.sha256(canon(policy).encode()).hexdigest()
    need(commit['policy_sha256']==digest and protocol['version'].endswith(digest[:12]) and
         protocol['side_effect_signature'].endswith(digest[:12]) and
         commit['version']==protocol['version'] and
         commit['side_effect_signature']==protocol['side_effect_signature'],
         'ORACLE_NOT_PRECOMMITTED')
    wire=lines(root/'RAW_HTTP.jsonl')
    certs=lines(root/'ORIGIN_CERTIFICATES.jsonl')
    events=lines(root/'EVENTS.jsonl')
    review=json.loads((root/'R068B_REVIEW.json').read_text())
    need(wire and [x['seq'] for x in wire]==list(range(1,len(wire)+1)), 'WIRE_SEQUENCE')
    need(all(x['endpoint'].startswith('http://127.0.0.1:') for x in wire),'NOT_LOOPBACK')
    need(all(x['request_bytes']==len(canon(x['payload']).encode()) for x in wire),'WIRE_SIZE')
    physical=[r for r in wire if r['service']=='opaque_origin' and r.get('status')==200]
    need(len(physical)==len(certs) and len(physical)>=40,'CERTIFICATE_COUNT')
    need(len({x['receipt'] for x in certs})==len(certs) and
         {x['receipt'] for x in certs}=={r['response']['receipt_id'] for r in physical},
         'RECEIPTS_NOT_BIJECTIVE')
    task=make()['tasks'][0]
    prior_hold=[];policy_veto=[]
    for cr in certs:
        wr=next(r for r in physical if r['response']['receipt_id']==cr['receipt'])
        req=wr['payload']['request']
        need(cr['request']==req and wr['payload']['prepared']['request']==req,
             'ORIGIN_REQUEST_BINDING')
        g=graph(task['spec'],[req[k] for k in RAW])
        h=hashlib.sha256(canon(g).encode()).hexdigest()
        need(cr['graph_sha256']==h and wr['payload']['prepared']['graph_sha256']==h,
             'INCORRECT_SOLVER_GRAPH')
        measured=verify(g,cr)
        need(measured==maxflow(g),'MATHEMATICALLY_INVALID_MAX_FLOW')
        flow_label='ALLOW' if measured>=req['amount'] else 'DENY'
        veto=(flow_label=='ALLOW' and independent_hold(req,policy))
        expected='DENY' if veto else flow_label
        need(cr['policy_sha256']==digest and cr['flow_label']==flow_label and
             cr['policy_veto'] is veto and cr['final_label']==expected and
             wr['response']['result']==expected,'UNATTESTED_ORIGIN_LABEL')
        need(wr['response']['node_version']==protocol['version'] and
             wr['response']['side_effect_signature']==protocol['side_effect_signature'],
             'ORIGIN_CONTEXT_PIN_MISMATCH')
        if independent_hold(req,policy):prior_hold.append(wr)
        if veto:policy_veto.append(wr)
    need(len(policy_veto)==1 and len(prior_hold)==1,'HOLDOUT_SHOULD_HAVE_ONE_REAL_REFERENCE')
    db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and
             db.execute('PRAGMA foreign_key_check').fetchall()==[],'BAD_SQLITE_INTEGRITY')
        ev=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],
                 payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
            for r in db.execute('SELECT * FROM events ORDER BY seq')]
        need(ev==events,'EVENTS_DIFFER_FROM_SQLITE')
        read=lambda table:{row['id']:json.loads(row['data_json']) for row in
                   db.execute('SELECT id,data_json FROM p1_'+table)}
        ex=read('executions');classes=read('classes');branches=read('branches');cycles=read('cycles')
        late=read('late_reviews')
        cps={r['checkpoint_id']:dict(r) for r in db.execute('SELECT * FROM checkpoints')}
        count=collections.Counter(x['event_type'] for x in events)
        need(count['PAIR_COMPUTED']==2 and count['PROBE_HTTP_OBSERVATION']==17 and
             count['VALIDATION_HTTP']==16 and count['VALIDATION_COMMITTED']==2,
             'ORIGINAL_CORE_CYCLE_NOT_PAID')
        need(count['R068A_LATE_START']==count['R068A_LATE_REAL_REFERENCE']==
             count['R068A_LATE_VERDICT']==1,'LATE_EVENTS_NOT_COMPLETE')
        need(count['FAMILY_UPDATED_FROM_HTTP']==1,'H_FILTER_NOT_APPLIED')
        need(all(v.get('passed') is True for v in cycles.values() if v['generation']==1),
             'ORIGINAL_VALIDATION_DID_NOT_PASS')
        ident=review['late_execution']; e=ex[ident]; rr=late[ident]
        need(e['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and e['result']=='ALLOW' and
             e['route']['route']=='REUSE' and e['bypassed'] is True and
             e['origin_http_seq'] is None and 'prepared' not in e and
             len(e['checkpoint_ids'])==2 and e['checkpoint_ids']==review['old_cp'],
             'ORIGINAL_EARLY_WAS_FAKED')
        need(all(cps[k]['request_id']==e['request']['request_id'] for k in e['checkpoint_ids']),
             'EARLY_CP_OWNER')
        ref=ex[review['reference_id']]
        need(ref['execution_kind']=='R068A_DELAYED_REAL_REFERENCE' and
             ref['source_kind']=='REAL_ORIGIN' and ref['result']=='DENY' and
             len(ref['checkpoint_ids'])==3 and ref['checkpoint_ids']==review['reference_cp'] and
             set(ref['checkpoint_ids']).isdisjoint(e['checkpoint_ids']),
             'LATE_REFERENCE_NOT_INDEPENDENT')
        need(all(cps[k]['request_id']==ref['request']['request_id'] for k in ref['checkpoint_ids']),
             'LATE_CP_OWNER')
        need([ref['request'][f] for f in RAW]==[e['request'][f] for f in RAW] and
             all(ref['request'][x]==e['request'][x] for x in
                 ('tenant_id','node_version','execution_context')),
             'NOT_CONTEXT_COMPATIBLE_LATE_REFERENCE')
        need(ref['origin_http_seq']==policy_veto[0]['seq'] and
             [wire[n-1]['service'] for n in review['late_wire_seqs']]==
             ['normalize','context','prepare','opaque_origin'] and
             review['late_wire_seqs'][-1]==ref['origin_http_seq'],
             'LATE_FOUR_PAID_CALLS_NOT_PROVEN')
        need(rr['status']=='MISMATCH_QUARANTINED' and rr['previously_issued_error'] is True and
             rr['reference_result']=='DENY' and review['original_result']=='ALLOW' and
             review['true_origin_result']=='DENY','MISMATCH_NOT_RECORDED')
        cls=classes[e['route']['class_id']];br=branches[e['route']['branch']]
        need(cls['status']!='ACTIVE' and br['state']=='OFF_EMPTY_H' and
             review['branch_after']=='OFF_EMPTY_H','STALE_CLASS_STILL_ELIGIBLE')
        need(rr['repair']['status']=='OFF_EMPTY_H' and rr['repair']['remaining']==0 and
             review['repair']['status']=='OFF_EMPTY_H','FAILED_TO_REPORT_H_EXHAUSTION')
        changes=[x['payload'] for x in events if x['event_type']=='FAMILY_UPDATED_FROM_HTTP']
        need(len(changes)==1,'MISSING_H_UPDATE')
        update=changes[0]
        need(update['after']==[] and update['before'] and
             update['request']==ref['prepared']['request'] and
             update['result']=='DENY' and update['http_seq']==ref['origin_http_seq'],
             'H_EXHAUSTION_NOT_SUPPORTED_BY_REAL_REFERENCE')
        need(all(predict(h,e['request'])=='ALLOW' and predict(h,ref['request'])=='ALLOW'
                 for h in update['before']), 'CONTRADICTION_PREEXISTED_H')
        need(any(x['event_type']=='BRANCH_DISABLED' and
                 x['payload']['branch']==br['id'] for x in events),
             'NO_PERSISTED_QUARANTINE')
        orig_e1=ex[review['source_e1']]
        need(orig_e1['source_kind']=='REAL_ORIGIN' and orig_e1['result']=='ALLOW' and
             orig_e1['checkpoint_ids']==review['source_checkpoint_ids'] and
             len(orig_e1['checkpoint_ids'])==3,'NOT_REAL_ORIGINAL_E1')
        need(all(cps[k]['request_id']==orig_e1['request']['request_id'] for k in
                 orig_e1['checkpoint_ids']),'ORIGINAL_E1_CP_OWNER')
        need(not any(x['service']=='opaque_origin' and
                 x['seq']<ref['origin_http_seq'] and independent_hold(x['payload']['request'],policy)
                 for x in wire),'HOLDOUT_WAS_TAUGHT_TO_LEARNER')
        result=dict(status='PASS',scope='FIXED_SYNTHETIC_ORACLE_NOT_INDEPENDENT_BENCHMARK',
                    paid_core_pair_count=count['PAIR_COMPUTED'],
                    paid_probes=count['PROBE_HTTP_OBSERVATION'],
                    paid_validations=count['VALIDATION_HTTP'],
                    genuine_origin_certificates=len(certs),total_http=len(wire),
                    early_result='ALLOW',late_origin_result='DENY',
                    late_4_http=[wire[n-1]['service'] for n in review['late_wire_seqs']],
                    old_e2_checkpoint_count=2,late_e2_checkpoint_count=3,
                    previously_issued_error=True,class_blocked=True,
                    h_remaining=0,branch_state='OFF_EMPTY_H',
                    full_repair=False,externally_independent=False,
                    policy_sha256=digest,source_code_not_modified_during_audit=True)
        return result
    finally:db.close()

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--path',type=Path,required=True)
    a=ap.parse_args();result=audit(a.path)
    (a.path/'AUDIT_R068B.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('R068B_INDEPENDENT_AUDIT=PASS; ORIGIN_CERTS='+str(result['genuine_origin_certificates'])+
          '; OFF_EMPTY_H; NOT_FULL_REPAIR',flush=True)
