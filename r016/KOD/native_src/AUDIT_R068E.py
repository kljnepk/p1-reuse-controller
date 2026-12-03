"""Offline independent evidence replay for the R068E bounded two-shape experiment.
Does not import controller, runner, guard, learner or oracle server. Recomputes
all origin max-flow certificates and the frozen independently defined policy.
"""
from __future__ import annotations
import argparse,collections,hashlib,json,sqlite3,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frozen'))
from WORKLOAD_R062A import make, RAW, canon
from REFERENCE_R062A import graph,maxflow,verify

def need(ok,name):
    if not ok:raise AssertionError(name)
def read(p):return [json.loads(s) for s in p.read_text().splitlines() if s]
def evaluate(p,r):
    k=p['kind']
    if k=='field_eq':return r[p['field']]==p['value']
    if k=='linear_ge_amount':return p['balance_coef']*r['balance']+p['credit_coef']*r['credit']+p['offset']>=r['amount']
    if k=='not':return not evaluate(p['arg'],r)
    if k=='and':return all(evaluate(x,r) for x in p['args'])
    if k=='or':return any(evaluate(x,r) for x in p['args'])
    raise AssertionError('BAD_PREDICATE')
def policy_veto(r,case):
    b=(r['vip'] is True and 50<=r['balance']<=55 and
       20<=r['credit']<=25 and 29<=r['amount']<=31)
    key=tuple(r[k] for k in RAW)
    if case=='SINGLE_HOLE':return b and key!=(50,20,30,True)
    if case=='SECOND_ISLAND':return b or key==(62,22,30,True)
    raise AssertionError('UNKNOWN_CASE')
def coordinates(r):return tuple(r[k] for k in RAW)

def audit(root):
    root=Path(root)
    pol=json.loads((root/'ORACLE_POLICY.json').read_text())
    pin=json.loads((root/'ORACLE_COMMITMENT.json').read_text())
    proto=json.loads((root/'PROTOCOL.json').read_text())
    review=json.loads((root/'R068E_REVIEW.json').read_text())
    case=review['case']
    need(case in ('SINGLE_HOLE','SECOND_ISLAND'),'CASE')
    expected={'policy_version':'r068d-hole-v1' if case=='SINGLE_HOLE' else 'r068d-two-v1',
              'primary':{'vip_required':True,'balance_inclusive':[50,55],
                         'credit_inclusive':[20,25],'amount_inclusive':[29,31]},
              'exclude_exact':[50,20,30,True] if case=='SINGLE_HOLE' else None,
              'extra_exact':[] if case=='SINGLE_HOLE' else [[62,22,30,True]]}
    need(all(pol.get(k)==v for k,v in expected.items()),'POLICY_FROZEN')
    h=hashlib.sha256(canon(pol).encode()).hexdigest()
    need(review['policy_sha256']==h==pin['policy_sha256'] and
         proto['version'].endswith(h[:12]) and proto['side_effect_signature'].endswith(h[:12]) and
         pin['version']==proto['version'] and pin['side_effect_signature']==proto['side_effect_signature'] and
         pin['generation_before_http'] is True,'POLICY_COMMITMENT')
    wire=read(root/'RAW_HTTP.jsonl');certs=read(root/'ORIGIN_CERTIFICATES.jsonl')
    need(len(wire)>400 and [e['seq'] for e in wire]==list(range(1,len(wire)+1)),'BROKEN_HTTP')
    need(all(x['endpoint'].startswith('http://127.0.0.1:') and x['status']==200 and
             x['request_bytes']==len(canon(x['payload']).encode()) for x in wire),'HTTP_NOT_REAL')
    origins=[w for w in wire if w['service']=='opaque_origin']
    need(len(origins)==len(certs) and len(certs)>=130,'CERTIFICATES_MISSING')
    by_receipt={w['response']['receipt_id']:w for w in origins}
    need(len(by_receipt)==len(origins) and set(by_receipt)==set(c['receipt'] for c in certs),
         'CERTIFICATE_RECEIPT_BIJECTION')
    graphspec=make()['tasks'][0]['spec']
    for cert in certs:
        w=by_receipt[cert['receipt']]; r=w['payload']['request']
        g=graph(graphspec,[r[k] for k in RAW])
        gh=hashlib.sha256(canon(g).encode()).hexdigest()
        need(w['payload']['prepared']['request']==r==cert['request'] and
             gh==cert['graph_sha256']==w['payload']['prepared']['graph_sha256'],
             'CERT_GRAPH_BINDING')
        flow=verify(g,cert)
        need(flow==maxflow(g),'CERT_FLOW_INCORRECT')
        flow_allow=flow>=r['amount']
        veto=flow_allow and policy_veto(r,case)
        label='ALLOW' if flow_allow and not veto else 'DENY'
        need(cert['policy_sha256']==h and cert['policy_veto'] is veto and
             cert['flow_label']==('ALLOW' if flow_allow else 'DENY') and
             cert['final_label']==label==w['response']['result'] and
             w['response']['node_version']==proto['version'] and
             w['response']['side_effect_signature']==proto['side_effect_signature'],
             'CERT_LABEL_INCONSISTENT')
    db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
        events=read(root/'EVENTS.jsonl')
        sql_events=[dict(seq=e['seq'],claim_step=e['claim_step'],event_type=e['event_type'],
                    payload=json.loads(e['payload_json']),created_ns=e['created_ns'])
                    for e in db.execute('SELECT * FROM events ORDER BY seq')]
        need(events==sql_events,'EVENT_EXPORT_NOT_MATCHING_DB')
        kinds=collections.Counter(e['event_type'] for e in events)
        need(kinds['R068C_PAID_SELECTION']==19 and kinds['R068C_INDEPENDENT_VALIDATION_HTTP']==28 and
             kinds['R068C_RECOVERY_VALIDATED']==1 and kinds['R068E_PAID_SELECTION']>=6 and
             kinds['R068E_INDEPENDENT_VALIDATION']>=8 and kinds['R068E_ACTIVE_EXACT_ONLY']==1,
             'EXPECTED_PHYSICAL_EVENTS_MISSING')
        def table(name):return {r['id']:json.loads(r['data_json']) for r in
                                db.execute('SELECT id,data_json FROM p1_'+name)}
        ex=table('executions');cl=table('classes');br=table('branches');cy=table('cycles')
        old=table('r068c_recoveries');new=table('r068e_recoveries');late=table('late_reviews')
        original=ex['MESH_1-R10'];late_review=late[original['id']]
        need(original['source_kind']=='REUSED' and original['result']=='ALLOW' and
             late_review['status']=='MISMATCH_QUARANTINED' and late_review['reference_result']=='DENY' and
             late_review['previously_issued_error'] is True,'PREVIOUS_ERROR_ERASED')
        rec=old[review['prior_recovery']]
        need(rec['status']=='ACTIVE_VALIDATED' and len(rec['selection'])==19 and
             len(rec['validation'])==28,'PRIOR_RECOVERY_CHANGED')
        row=new[review['new_e2_real']]
        need(row['status']=='ACTIVE_VALIDATED' and row['prior_recovery_id']==rec['id'] and
             row['branch']==rec['branch'] and row['original_e1']==rec['original_e1'] and
             row['original_e1_checkpoint']==rec['original_e1_checkpoint'] and
             row['original_e2']==rec['id'] and len(row['new_e2_delta'])>=2 and
             len(row['selection'])==review['paid_selection']==6 and
             len(row['validation'])==review['validation']==8 and
             len(row['activated_children'])==3,'R068E_REPAIR_NOT_PHYSICAL')
        source=ex[row['original_e1']];seed=ex[row['new_e2_real_origin']]
        need(source['source_kind']=='REAL_ORIGIN' and source['result']=='ALLOW' and
             source['origin_http_seq'] and len(source['checkpoint_ids'])==3 and
             seed['source_kind']=='REAL_ORIGIN' and seed['origin_http_seq'] and
             len(seed['checkpoint_ids'])==3,'NOT_GENUINE_E1_E2')
        need(row['original_e1_checkpoint'] in source['checkpoint_ids'], 'E1_CHECKPOINT_NOT_FROM_E1')
        cp=db.execute('SELECT * FROM checkpoints WHERE checkpoint_id=?',
                      (row['original_e1_checkpoint'],)).fetchone()
        need(cp and cp['request_id']==source['id'] and cp['stage_index'] in (1,2) and
             cp['safe']==1 and 'balance' in json.loads(cp['trace_json'])[-1]['mutable_fields'],
             'CHECKPOINT_NOT_LEGAL')
        delta={k:[source['request'][k],seed['request'][k]] for k in RAW
               if source['request'][k]!=seed['request'][k]}
        need(row['new_e2_delta']==delta,'DELTA_NOT_FROM_E1_E2')
        shape='HOLE' if case=='SINGLE_HOLE' else 'ISLAND'
        s=(50,20,30,True) if case=='SINGLE_HOLE' else (62,22,30,True)
        need(coordinates(seed['request'])==s and
             coordinates(row['seed']['request'])==s and
             row['seed']['origin_http_seq']==seed['origin_http_seq'] and
             row['seed']['result']==seed['result'] and
             row['hypothesis']['shape']==shape and
             row['hypothesis']['status']=='VALIDATED_FINITE_POINTS','NEW_E2_NOT_TIED')
        def binding(seq,request,label):
            need(type(seq) is int and 1<=seq<=len(wire),'HTTP_SEQ_FORGED')
            w=wire[seq-1]
            need(w['service']=='opaque_origin' and w['status']==200 and
                 w['response']['result']==label and coordinates(w['payload']['request'])==coordinates(request) and
                 w['payload']['request']['node_version']==source['request']['node_version'],
                 'PROOF_ORIGIN_NOT_MATCHED')
        binding(row['seed']['origin_http_seq'],row['seed']['request'],row['seed']['result'])
        need(coordinates(seed['request']) not in {coordinates(v['request']) for v in rec['selection']+rec['validation']},
             'SEED_LEAKED_PRIOR_VALIDATION')
        for entry in row['selection']:
            need(entry['checkpoint_id']==row['original_e1_checkpoint'] and
                 entry['source_e1']==source['id'] and len(entry['full_http'])==4 and
                 [wire[i-1]['service'] for i in entry['full_http']]==
                 ['normalize','context','prepare','opaque_origin'] and
                 entry['probe_http'] and wire[entry['probe_http'][-1]-1]['service']=='opaque_origin',
                 'R068E_REPLAY_OR_FULL_MISSING')
            binding(entry['probe_http'][-1],entry['request'],entry['result'])
            binding(entry['full_http'][-1],entry['request'],entry['result'])
        for entry in row['validation']:
            need(entry['result']==entry['predicted'] and
                 [wire[i-1]['service'] for i in range(entry['http_seq']-3,entry['http_seq']+1)]==
                 ['normalize','context','prepare','opaque_origin'],
                 'VALIDATION_INCONSISTENT')
            binding(entry['http_seq'],entry['request'],entry['result'])
        b=br[row['branch']];cycle=cy[row['cycle_id']]
        need(b['state']=='ACTIVE' and b['revision']==row['new_revision'] and
             b['current_cycle']==row['cycle_id'] and
             b['r068e_language']['status']=='VALIDATED_FINITE_POINTS' and
             b['r068e_language']['hypothesis']==row['hypothesis'] and
             cycle['state']=='ACTIVE' and cycle['passed'] is True and
             cycle['children']==row['activated_children'],'COMMIT_PROVENANCE_CHANGED')
        preds=[cl[x]['predicate'] for x in row['activated_children']]
        need([cl[x]['stored_result'] for x in row['activated_children']]==
             ['ALLOW','DENY','DENY'] and
             all(cl[x]['status']=='ACTIVE' and cl[x]['generation']==row['new_revision']
                 for x in row['activated_children']),'ACTIVE_CHILD_LABELS_WRONG')
        for r in [row['seed']]+row['selection']+row['validation']+rec['selection']+rec['validation']:
            q=r['request'];label=r.get('result',r.get('truth'))
            indices=[i for i,p in enumerate(preds) if evaluate(p,q)]
            need(len(indices)<=1,'AMBIGUOUS_NEW_CLASSES')
            if indices:need(cl[row['activated_children'][indices[0]]]['stored_result']==label,
                            'NEW_H_VIOLATES_PAID_EVIDENCE')
        for eid in (review['early_reused_paid'],review['prior_paid_reused']):
            e=ex[eid]
            need(e['source_kind']=='REUSED' and e['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                 e['result']==('ALLOW' if eid==review['early_reused_paid'] and shape=='HOLE' else 'DENY') and
                 e['origin_http_seq'] is None and len(e['checkpoint_ids'])==2,
                 'WITNESSED_EARLY_REUSE_FALSE')
        u=ex[review['unknown_origin_id']]
        need(coordinates(u['request'])==tuple(review['unknown_coords']) and
             u['source_kind']=='REAL_ORIGIN' and u['origin_http_seq'] and not u['bypassed'] and
             coordinates(u['request']) not in {coordinates(x['request']) for x in
                  rec['selection']+rec['validation']+row['selection']+row['validation']+[row['seed']]},
             'UNSEEN_NOT_SENT_TO_ORIGIN')
        heldout=review.get('heldout_results',[])
        need(len(heldout)==2 and
             [tuple(e['coordinates']) for e in heldout]==
                [(53,24,31,True),(54,21,29,True)],'FROZEN_HELDOUT_SET_CHANGED')
        for held in heldout:
            record=ex[held['id']]
            need(record['source_kind']=='REAL_ORIGIN' and record['bypassed'] is False and
                 record['origin_http_seq']==held['origin_http_seq'] and
                 record['result']==held['label'] and
                 coordinates(record['request'])==tuple(held['coordinates']) and
                 coordinates(record['request']) not in {coordinates(x['request']) for x in
                     rec['selection']+rec['validation']+row['selection']+row['validation']+[row['seed']]},
                 'HELDOUT_WAS_EITHER_CONTAMINATED_OR_NOT_ORIGIN')
            binding(record['origin_http_seq'],record['request'],record['result'])
        # Independent test-oracle scoring of every new primary issuance.
        new_ids=[k for k in ex if '::R068E_' in k]
        errors=[]
        for eid in new_ids:
            e=ex[eid];r=e['request'];g=graph(graphspec,[r[k] for k in RAW])
            flow=maxflow(g);expected='ALLOW' if flow>=r['amount'] and not policy_veto(r,case) else 'DENY'
            if e['result']!=expected:errors.append(eid)
        need(not errors and review['wrong_issued_after_guard']==0 and review['negative_controls_pass'] is True,
             'WRONG_NEW_ISSUED:'+str(errors))
        return dict(status='PASS_INDEPENDENT_OFFLINE_R068E',case=case,
                    total_origin_certificates=len(certs),paid_selection=len(row['selection']),
                    validation=len(row['validation']),wrong_new_issued=len(errors),
                    original_wrong_issuance_preserved=True,shape=shape,patch_volume=row['hypothesis']['patch_volume'],
                    admission='EXACT_PAID_ORIGIN_ONLY',no_general_region_certification=True)
    finally:db.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--path',type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.path),sort_keys=True,ensure_ascii=False))
