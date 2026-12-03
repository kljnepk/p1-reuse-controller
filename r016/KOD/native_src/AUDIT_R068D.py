"""R068D independent auditor of fixed synthetic stress cases and exact-witness guard.

Does not import oracle server, R068C recovery, R068D guard or runner.
Recomputes solver results from pinned graph and all genuine HTTP receipts.
"""
from __future__ import annotations
import argparse, collections, hashlib, json, sqlite3, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frozen'))
from WORKLOAD_R062A import make, RAW, canon
from REFERENCE_R062A import graph, maxflow, verify


def need(ok, reason):
    if not ok: raise AssertionError(reason)

def read_lines(p):return [json.loads(s) for s in Path(p).read_text().splitlines() if s]

def expected_veto(req, case):
    raw=(req['balance'],req['credit'],req['amount'],req['vip'])
    box=(req['vip'] is True and 50<=req['balance']<=55 and
         20<=req['credit']<=25 and 29<=req['amount']<=31)
    if case=='SINGLE_HOLE':return box and raw!=(50,20,30,True)
    if case=='SECOND_ISLAND':return box or raw==(62,22,30,True)
    raise AssertionError('UNKNOWN_CHALLENGE_CASE')

def eval_node(pred, req):
    kind=pred['kind']
    if kind=='field_eq':return req[pred['field']]==pred['value']
    if kind=='linear_ge_amount':return (pred['balance_coef']*req['balance']+
        pred['credit_coef']*req['credit']+pred['offset'])>=req['amount']
    if kind=='not':return not eval_node(pred['arg'],req)
    if kind=='and':return all(eval_node(p,req) for p in pred['args'])
    if kind=='or':return any(eval_node(p,req) for p in pred['args'])
    raise AssertionError('INVALID_RELATION')

def audit(root, guard):
    root=Path(root)
    pol=json.loads((root/'ORACLE_POLICY.json').read_text())
    pin=json.loads((root/'ORACLE_COMMITMENT.json').read_text())
    p=json.loads((root/'PROTOCOL.json').read_text())
    result=json.loads((root/'R068D_REVIEW.json').read_text())
    case=result['case'];need(case in ('SINGLE_HOLE','SECOND_ISLAND'),'UNKNOWN_CASE')
    need(pol['policy_version']==('r068d-hole-v1' if case=='SINGLE_HOLE' else 'r068d-two-v1') and
         pol['primary']==dict(vip_required=True,balance_inclusive=[50,55],
           credit_inclusive=[20,25],amount_inclusive=[29,31]) and
         pol['exclude_exact']==([50,20,30,True] if case=='SINGLE_HOLE' else None) and
         pol['extra_exact']==([] if case=='SINGLE_HOLE' else [[62,22,30,True]]),
         'FROZEN_POLICY_WRONG')
    digest=hashlib.sha256(canon(pol).encode()).hexdigest()
    need(pin['policy_sha256']==result['policy_sha256']==digest and
         p['version'].endswith(digest[:12]) and
         p['side_effect_signature'].endswith(digest[:12]) and
         pin['version']==p['version'] and pin['side_effect_signature']==p['side_effect_signature'] and
         pin['generation_before_http'] is True,'FROZEN_POLICY_NOT_PINNED')
    wire=read_lines(root/'RAW_HTTP.jsonl'); certs=read_lines(root/'ORIGIN_CERTIFICATES.jsonl')
    events=read_lines(root/'EVENTS.jsonl')
    need(len(wire)>300 and [r['seq'] for r in wire]==list(range(1,len(wire)+1)),'BROKEN_WIRE_SEQUENCE')
    need(all(r['endpoint'].startswith('http://127.0.0.1:') and r.get('status')==200 and
         r['request_bytes']==len(canon(r['payload']).encode()) for r in wire),'NOT_SUCCESSFUL_LOOPBACK')
    origins=[r for r in wire if r['service']=='opaque_origin']
    need(len(certs)==len(origins) and len(certs)>=100,'CERT_BIJECTION_SIZE')
    by_receipt={r['response']['receipt_id']:r for r in origins}
    need(len(by_receipt)==len(origins) and set(by_receipt)=={r['receipt'] for r in certs},'CERT_RECEIPTS')
    task=make()['tasks'][0]
    for cert in certs:
        w=by_receipt[cert['receipt']];req=w['payload']['request']
        g=graph(task['spec'],[req[k] for k in RAW]);dig=hashlib.sha256(canon(g).encode()).hexdigest()
        need(cert['request']==req and w['payload']['prepared']['request']==req and
             cert['graph_sha256']==dig==w['payload']['prepared']['graph_sha256'],
             'CERT_GRAPH_BINDING')
        flow=verify(g,cert)
        need(flow==maxflow(g),'SOLVER_CERT_INVALID')
        allow=flow>=req['amount']
        veto=allow and expected_veto(req,case)
        label='ALLOW' if allow and not veto else 'DENY'
        need(cert['policy_sha256']==digest and cert['policy_veto'] is veto and
             cert['flow_label']==('ALLOW' if allow else 'DENY') and
             cert['final_label']==label==w['response']['result'] and
             w['response']['node_version']==p['version'] and
             w['response']['side_effect_signature']==p['side_effect_signature'],
             'CERT_LABEL_OR_POLICY_FALSE')
    conn=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    conn.row_factory=sqlite3.Row
    try:
        need(conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and
             not conn.execute('PRAGMA foreign_key_check').fetchall(),'DB_INTEGRITY')
        sql_events=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],
                payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
              for r in conn.execute('SELECT * FROM events ORDER BY seq')]
        need(events==sql_events,'EXPORTED_EVENTS_DIFFER_FROM_DB')
        counter=collections.Counter(x['event_type'] for x in events)
        need(counter['PAIR_COMPUTED']==2 and counter['VALIDATION_HTTP']==16 and
             counter['R068C_PAID_SELECTION']==19 and
             counter['R068C_INDEPENDENT_VALIDATION_HTTP']==28 and
             counter['R068C_RECOVERY_VALIDATED']==1,'SOURCE_R068C_LEARNING_NOT_COMPLETE')
        def table(name):
            return {r['id']:json.loads(r['data_json']) for r in
                conn.execute('SELECT id,data_json FROM p1_'+name)}
        ex=table('executions');cl=table('classes');branch=table('branches')
        late=table('late_reviews');recovery=table('r068c_recoveries')
        prior=ex['MESH_1-R10']; review=late[prior['id']]
        need(prior['source_kind']=='REUSED' and prior['result']=='ALLOW' and
             prior['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
             review['status']=='MISMATCH_QUARANTINED' and
             review['reference_result']=='DENY' and review['repair']['status']=='OFF_EMPTY_H',
             'ORIGINAL_REAL_MISMATCH_NOT_PRESERVED')
        rec=recovery[prior['id']]
        need(rec['status']=='ACTIVE_VALIDATED' and len(rec['selection'])==19 and
             len(rec['validation'])==28 and len(rec['activated_children'])==3,
             'RECOVERY_NOT_VALIDATED')
        coords=tuple(result['challenge_coordinates'][k] for k in RAW)
        expected=(50,20,30,True) if case=='SINGLE_HOLE' else (62,22,30,True)
        need(coords==expected and result['challenge_in_paid_training'] is False,
             'CHALLENGE_INPUT_CHANGED')
        training={tuple(e['request'][k] for k in RAW) for e in rec['selection']+rec['validation']}
        need(coords not in training,'CHALLENGE_WAS_PAID_TRAINING')
        # Every eligibility witness must refer to REAL, recorded origin; these
        # references are never accepted merely from a mutable JSON field.
        def binding(seq, point, label):
            need(type(seq) is int and 1<=seq<=len(wire),'PAID_HTTP_SEQ_INVALID')
            w=wire[seq-1]
            need(w['service']=='opaque_origin' and w['response']['result']==label and
                 tuple(w['payload']['request'][k] for k in RAW)==
                 tuple(point[k] for k in RAW),'PAID_HTTP_WITNESS_FORGED')
        for sel in rec['selection']:
            need(sel['probe_http'] and len(sel['full_http'])==4 and
                 [wire[i-1]['service'] for i in sel['full_http']]==
                 ['normalize','context','prepare','opaque_origin'],
                 'SELECTION_FULL_CONTROL_NOT_PHYSICAL')
            binding(sel['probe_http'][-1],sel['request'],sel['result'])
            binding(sel['full_http'][-1],sel['request'],sel['result'])
        for val in rec['validation']:
            need(val['truth']==val['predicted'] and val['class_id'] in (0,1,2),
                 'VALIDATION_LABEL_FORGED')
            binding(val['http_seq'],val['request'],val['truth'])
            child_class=cl[rec['activated_children'][val['class_id']]]
            need(child_class['stored_result']==val['truth'] and
                 eval_node(child_class['predicate'],val['request']),
                 'VALIDATION_CLASS_CONTRADICTION')
        child=[cl[n] for n in rec['activated_children'] if eval_node(cl[n]['predicate'],result['challenge_coordinates'])]
        need(len(child)==1 and (child[0]['status']=='ACTIVE' or child[0]['status'].startswith('QUARANTINED')),
             'NOT_A_PROVEN_CLASS_PREDICTION')
        expect_class_label='DENY' if case=='SINGLE_HOLE' else 'ALLOW'
        need(child[0]['stored_result']==expect_class_label,'EXPECTED_H_GENERALIZATION_WRONG')
        key='MESH_1::R068D_'+case
        chosen=ex[key]
        if guard:
            need(result['forced_real_origin'] is True and
                 result['wrong_issued_count']==0 and
                 chosen['source_kind']=='REAL_ORIGIN' and
                 chosen['result']==('ALLOW' if case=='SINGLE_HOLE' else 'DENY') and
                 len(chosen['checkpoint_ids'])==3 and chosen['origin_http_seq'] is not None and
                 wire[chosen['origin_http_seq']-1]['service']=='opaque_origin',
                 'GUARD_DID_NOT_ISSUE_REAL_ORIGIN')
            need(counter['R068D_GUARD_DENIED_EARLY_REUSE']>=1 and
                 counter['R068D_GUARD_DENIED_LEGACY_REUSE']>=2,
                 'ROUTING_GUARDS_NOT_PROVEN')
            normal=ex['MESH_1::R068D_GUARD_LEGACY_'+case]
            need(normal['source_kind']=='REAL_ORIGIN' and normal['result']==chosen['result'],
                 'LEGACY_GUARD_FAILED')
            need(branch[prior['route']['branch']]['state']=='ACTIVE','GUARD_UNEXPECTED_QUARANTINE')
            known=ex[result['witnessed_early_reuse']]
            need(known['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                 known['source_kind']=='REUSED' and known['bypassed'] is True and
                 known['result']=='DENY' and len(known['checkpoint_ids'])==2 and
                 known['origin_http_seq'] is None, 'GUARD_DID_NOT_PRESERVE_VERIFIED_REUSE')
            known_late=late[known['id']]
            need(known_late['status']=='VERIFIED_MATCH' and
                 known_late['reference_result']=='DENY' and
                 result['witnessed_late_truth']=='DENY', 'WITNESSED_REUSE_NOT_REAL_VERIFIED')
            known_coords=tuple(known['request'][k] for k in RAW)
            need(known_coords in training and known_coords!=coords,
                 'WITNESSED_POINT_WAS_NOT_PAID_TRAINING')
        else:
            need(chosen['source_kind']=='REUSED' and
                 chosen['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                 chosen['result']==expect_class_label and chosen['origin_http_seq'] is None,
                 'BASELINE_NOT_UNSAFE_EARLY_REUSE')
            lr=late[key];need(lr['status']=='MISMATCH_QUARANTINED' and
                 lr['reference_result']!=chosen['result'] and
                 result['late_truth']==lr['reference_result'],
                 'BASELINE_MISMATCH_NOT_PHYSICAL')
            real=ex[lr['reference_id']]
            need(real['source_kind']=='REAL_ORIGIN' and real['result']==lr['reference_result'] and
                 real['origin_http_seq'] is not None,'BASELINE_REAL_LATE_REFERENCE_ABSENT')
            need(branch[prior['route']['branch']]['state']=='OFF_R068C_NEW_CONTRADICTION',
                 'BASELINE_LATE_MISMATCH_NOT_FAIL_CLOSED')
        return dict(status='PASS',case=case,guard=guard,origin_certificates=len(certs),
                    selected_probes=len(rec['selection']),validation=len(rec['validation']),
                    challenge=expected,source_label=expect_class_label,
                    actual_origin='ALLOW' if case=='SINGLE_HOLE' else 'DENY',
                    issued_wrong_before_late=not guard)
    finally:
        conn.close()

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--path',type=Path,required=True)
    parser.add_argument('--guard',choices=('on','off'),required=True)
    args=parser.parse_args();print(json.dumps(audit(args.path,args.guard=='on'),sort_keys=True))
