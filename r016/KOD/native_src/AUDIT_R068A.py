"""Independent evidence auditor for R068A (no HTTP, no worker execution).

Checks actual HTTP, SQLite, original EARLY record, independent reference
and third-party max-flow witness. Audit does not import DELAYED_R068A or EARLY.
"""
from __future__ import annotations
import argparse,collections,hashlib,json,sqlite3,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE/'frozen'))
from REFERENCE_R062A import graph,maxflow,verify
from WORKLOAD_R062A import make,RAW,canon

def must(v, reason):
    if not v:raise AssertionError(reason)

def readlines(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x]

def audit(root,scenario):
    work=make();task=work['tasks'][0];spec=task['spec'];tenant=task['id']
    wire=readlines(root/'RAW_HTTP.jsonl');cert=readlines(root/'ORIGIN_CERTIFICATES.jsonl')
    events=readlines(root/'EVENTS.jsonl');review=json.loads((root/'R068A_REVIEW.json').read_text())
    by_seq={x['seq']:x for x in wire}
    must([x['seq'] for x in wire]==list(range(1,len(wire)+1)), 'WIRE_SEQUENCE')
    must(all(x['endpoint'].startswith('http://127.0.0.1:') for x in wire),'NONLOCAL')
    must(all(x['request_bytes']==len(canon(x['payload']).encode('utf8')) for x in wire), 'WIRE_SIZE')
    db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        must(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        db_events=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],
                        payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
                   for r in db.execute('SELECT * FROM events ORDER BY seq')]
        must(db_events==events,'DB_EVENTS_EXPORT')
        get=lambda table:{r['id']:json.loads(r['data_json']) for r in db.execute('SELECT id,data_json FROM p1_'+table)}
        ex=get('executions');classes=get('classes');branches=get('branches');cycles=get('cycles')
        pending={r['id']:json.loads(r['data_json']) for r in db.execute('SELECT * FROM p1_late_reviews')}
        cps={r['checkpoint_id']:dict(r) for r in db.execute('SELECT * FROM checkpoints')}
        counts=collections.Counter(x['event_type'] for x in events)
        must(counts['COMPLETED_EXECUTION']==2 and counts['PAIR_COMPUTED']==2 and
             counts['PROBE_HTTP_OBSERVATION']>=7 and counts['VALIDATION_COMMITTED']==2,
             'REAL_CORE_CYCLE_NOT_EXECUTED')
        must(all(x['state']=='ACTIVE' and x.get('passed') is True for x in cycles.values()),
             'TRAINING_VALIDATION_NOT_PASSED')
        for ev in events:
            if ev['event_type']=='PROBE_HTTP_OBSERVATION':
                d=ev['payload'];root_e=ex[d['source_execution_id']]
                must(root_e['source_kind']=='REAL_ORIGIN' and d['checkpoint_id'] in cps,
                     'PROBE_WITHOUT_REAL_E1')
                must(cps[d['checkpoint_id']]['request_id']==root_e['request']['request_id'],
                     'PROBE_NOT_FROM_E1_CHECKPOINT')
                last=by_seq[d['http_seq']]
                must(last['service']=='opaque_origin' and last['response']['result']==d['result'],
                     'PROBE_WITHOUT_REAL_ORIGIN')
            if ev['event_type']=='R068A_LATE_REAL_REFERENCE':
                record=ev['payload'];a=ex[record['execution_id']]
                must(len(record['early_cp'])==2 and len(record['late_cp'])==3 and
                     set(record['early_cp']).isdisjoint(record['late_cp']),
                     'FAKE_OR_SHARED_CHECKPOINT')
                must(a['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                     'prepared' not in a and a['checkpoint_ids']==record['early_cp'],
                     'EARLY_RETROFITTED_PREPARED')
                ref=ex[record['reference_id']]
                must(ref['execution_kind']=='R068A_DELAYED_REAL_REFERENCE' and
                     ref['source_kind']=='REAL_ORIGIN' and
                     ref['checkpoint_ids']==record['late_cp'], 'NON_REAL_LATE_REF')
                must([by_seq[n]['service'] for n in record['reference_wire']]==
                     ['normalize','context','prepare','opaque_origin'] and
                     record['origin_http_seq']==record['reference_wire'][-1],
                     'REFERENCE_NOT_FOUR_HTTP')
                must(all(cps[p]['request_id']==ref['request']['request_id'] for p in
                         record['late_cp']),'LATE_CP_WRONG_OWNER')
                must(all(cps[p]['request_id']==a['request']['request_id'] for p in
                         record['early_cp']),'EARLY_CP_WRONG_OWNER')
        # An opaque-origin response has a physically recorded, mathematically
        # independently verifiable certificate; no fabricated result is allowed.
        response_receipts={x['response']['receipt_id']:x for x in wire
                           if x['service']=='opaque_origin' and x.get('status')==200}
        must({v['receipt'] for v in cert}==set(response_receipts),'ORIGIN_RECEIPT_SET')
        for c in cert:
            wire_row=response_receipts[c['receipt']];req=wire_row['payload']['request']
            actual=graph(spec,[req[k] for k in RAW])
            must(c['graph_sha256']==hashlib.sha256(canon(actual).encode()).hexdigest(),
                 'ORIGIN_GRAPH_HASH')
            answer=verify(actual,c)
            must(answer==maxflow(actual),'SOLVER_INVALID_CERTIFICATE')
            must(wire_row['response']['result']==('ALLOW' if answer>=req['amount'] else 'DENY'),
                 'ORIGIN_LABEL_NOT_ATTESTED')
        if scenario=='positive':
            must(review['status']=='PASS_LIMITED_DELAYED_POSITIVE_AND_FAIL_CLOSED',
                 'REVIEW_WRONG_STATUS')
            must(counts['R068A_LATE_REAL_REFERENCE']==1 and
                 counts['R068A_LATE_VERDICT']==1,'VERDICT_NOT_RECORDED')
            first=review['first_verified'];rr=pending[first];e=ex[first]
            must(rr['status']=='VERIFIED_MATCH' and rr['reference_result']==e['result'],
                 'MATCH_NOT_VERIFIED')
            must(review['stale_rejected'] not in pending,'STALE_FALLBACK_NOT_REJECTED')
            must(classes[e['route']['class_id']]['status']=='PENDING_LATE_REFERENCE',
                 'CRASH_PENDING_NOT_FAIL_CLOSED')
        else:
            must(review['status']=='PASS_EXPECTED_REAL_HTTP_REFUSAL_FAIL_CLOSED',
                 'REFUSAL_WRONG_STATUS')
            first=review['first'];e=ex[first];rr=pending[first]
            must(rr['status']=='FAILED_CLOSED' and
                 classes[e['route']['class_id']]['status']=='QUARANTINED_LATE_REFERENCE_FAILURE',
                 'REFUSAL_NOT_QUARANTINED')
            must(review['original_early_execution_unchanged'] and
                 review['original_cp']==e['checkpoint_ids'],'ORIGINAL_EARLY_TAMPERED')
            must(rr['reference_id'] not in ex and counts['R068A_LATE_REAL_REFERENCE']==0,
                 'FAKE_COMPLETE_REFERENCE_ON_FAILURE')
            must(any(x['service']=='opaque_origin' and x.get('status')!=200 for x in wire),
                 'NO_REAL_ORIGIN_REFUSAL')
        result=dict(status='PASS',scenario=scenario,real_core_pairs=counts['PAIR_COMPUTED'],
                    real_probes=counts['PROBE_HTTP_OBSERVATION'],
                    validation_http=counts['VALIDATION_HTTP'],
                    original_early_without_prepare=True, genuine_late_origin=(scenario=='positive'),
                    physical_origin_certificates=len(cert), total_http=len(wire),
                    real_original_cp=True,duplicate_or_stale_no_execution=True,
                    scope='SINGLE_CONTROLLER_CURRENT_FLOW_MODEL; NO_VALID_LATE_MISMATCH_AND_RECOVERY_PROVEN')
        return result
    finally:db.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    p.add_argument('--scenario',choices=['positive','refusal'],required=True)
    a=p.parse_args();result=audit(a.path,a.scenario)
    print('R068A_INDEPENDENT_AUDIT='+result['status']+'; '+a.scenario.upper()+'; '
          +str(result['physical_origin_certificates'])+' PHYSICAL_ORIGIN_CERTS',flush=True)
    (a.path/'AUDIT_R068A.json').write_text(json.dumps(result,indent=2)+'\n')
