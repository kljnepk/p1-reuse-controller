"""Independent R068F evidence audit. Reads records only, no HTTP or learner.
Recomputes max-flow receipts, registered synthetic rule and all heldout labels.
The verifier never imports MULTIREGION_*, GUARD_* or OPAQUE_ORACLE_*.
"""
from __future__ import annotations
import argparse,collections,hashlib,json,sqlite3,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frozen'))
from WORKLOAD_R062A import make, RAW, canon, network
from REFERENCE_R062A import graph,maxflow,verify

POLICIES={
 'HOLE_BOX_12':dict(policy_version='r068f-hole-box-12-v1',mode='HOLE_BOX',
     patch={'balance':[54,55],'credit':[23,24],'amount':[29,31]}),
 'ISLAND_BOX_27':dict(policy_version='r068f-island-box-27-v1',mode='ISLAND_BOX',
     patch={'balance':[62,64],'credit':[21,23],'amount':[29,31]}),
 'CROSS_ISLAND':dict(policy_version='r068f-cross-island-v1',mode='CROSS_ISLAND',
     center=[63,22,30])
}
SEEDS={'HOLE_BOX_12':(54,23,30,True),'ISLAND_BOX_27':(63,22,30,True),
       'CROSS_ISLAND':(63,22,30,True)}
HELDOUT={
 'HOLE_BOX_12':[(55,24,31,True),(54,24,29,True),(56,24,30,True),
                (55,25,30,True),(54,24,30,False)],
 'ISLAND_BOX_27':[(62,21,29,True),(64,23,31,True),(61,21,30,True),
                  (64,24,30,True),(63,22,30,False)],
 'CROSS_ISLAND':[(62,21,29,True),(64,23,31,True),(61,21,30,True),
                 (64,24,30,True),(63,22,30,False)]
}
BASE=dict(vip_required=True,balance_inclusive=[50,55],
          credit_inclusive=[20,25],amount_inclusive=[29,31])

def need(flag,name):
    if not flag:raise AssertionError(name)
def read_json(path):return json.loads(path.read_text())
def read_lines(path):return [json.loads(s) for s in path.read_text().splitlines() if s.strip()]
def coords(r):return tuple(r[k] for k in RAW)
def veto(r,case):
    rule=POLICIES[case]
    primary=r['vip'] is True and all(BASE[k+'_inclusive'][0]<=r[k]<=BASE[k+'_inclusive'][1]
                                     for k in ('balance','credit','amount'))
    mode=rule['mode']
    if mode!='CROSS_ISLAND':
        patch=r['vip'] is True and all(rule['patch'][k][0]<=r[k]<=rule['patch'][k][1]
                      for k in ('balance','credit','amount'))
    else:
        x=[r[k] for k in ('balance','credit','amount')]
        y=rule['center']
        patch=r['vip'] is True and (x==y or (
          sum(xi!=yi for xi,yi in zip(x,y))==1 and
          sum(abs(xi-yi) for xi,yi in zip(x,y))==1))
    return primary and not patch if mode=='HOLE_BOX' else primary or patch

def eval_pred(p,r):
    k=p['kind']
    if k=='field_eq':return r[p['field']]==p['value']
    if k=='linear_ge_amount':return p['balance_coef']*r['balance']+p['credit_coef']*r['credit']+p['offset']>=r['amount']
    if k=='and':return all(eval_pred(x,r) for x in p['args'])
    if k=='or':return any(eval_pred(x,r) for x in p['args'])
    if k=='not':return not eval_pred(p['arg'],r)
    raise AssertionError('UNKNOWN_PREDICATE')

def audit(root):
    root=Path(root)
    review=read_json(root/'R068F_REVIEW.json')
    case=review['case']
    need(case in POLICIES,'CASE_NOT_PREREGISTERED')
    policy=read_json(root/'ORACLE_POLICY.json')
    pin=read_json(root/'ORACLE_COMMITMENT.json')
    proto=read_json(root/'PROTOCOL.json')
    expected=dict(POLICIES[case],primary=BASE)
    need(all(policy.get(k)==v for k,v in expected.items()),'POLICY_CONTENT_CHANGED')
    policy_sha=hashlib.sha256(canon(policy).encode('utf-8')).hexdigest()
    hc=hashlib.sha256(canon(dict(case=case,seed=list(SEEDS[case]),
           heldout=[list(x) for x in HELDOUT[case]])).encode('utf-8')).hexdigest()
    need(policy_sha==pin['policy_sha256']==review['policy_sha256'] and
         pin['heldout_sha256']==hc==review['heldout_commitment'] and
         pin['generation_before_http'] is True and
         pin['version']==proto['version'] and pin['side_effect_signature']==proto['side_effect_signature'] and
         proto['version'].endswith(policy_sha[:12]) and proto['side_effect_signature'].endswith(policy_sha[:12]),
         'POLICY_HELDOUT_COMMITMENT_INCONSISTENT')
    wire=read_lines(root/'RAW_HTTP.jsonl')
    certs=read_lines(root/'ORIGIN_CERTIFICATES.jsonl')
    need(len(wire)>400 and [x['seq'] for x in wire]==list(range(1,len(wire)+1)),'WIRE_SEQ')
    need(all(x['endpoint'].startswith('http://127.0.0.1:') and x['status']==200 and
             x['request_bytes']==len(canon(x['payload']).encode('utf-8')) for x in wire),
             'WIRE_CONSISTENCY')
    origin=[x for x in wire if x['service']=='opaque_origin']
    need(len(origin)==len(certs) and len(certs)>=125,'MISSING_ORIGIN')
    by_receipt={x['response']['receipt_id']:x for x in origin}
    need(len(by_receipt)==len(origin) and set(by_receipt)=={x['receipt'] for x in certs},
         'ORIGIN_CERT_BIJECTION')
    source_tasks=make()['tasks']
    tenants=list(proto['tenants'])
    need(len(tenants)==1 and tenants[0] in ('MESH_1','MESH_2'),'UNPINNED_TENANT')
    tenant=tenants[0]
    original=source_tasks[0]
    spec=original['spec'] if tenant=='MESH_1' else network(620203,original['layers'],original['width'])
    need(proto['tenants']=={tenant:tenant} and
         proto['profile_definitions']=={tenant:spec},'TENANT_TOPOLOGY_CHANGED')
    for cert in certs:
        w=by_receipt[cert['receipt']];r=w['payload']['request']
        graph_data=graph(spec,[r[k] for k in RAW])
        graph_sha=hashlib.sha256(canon(graph_data).encode('utf-8')).hexdigest()
        need(w['payload']['prepared']['request']==r==cert['request'] and
             cert['graph_sha256']==graph_sha==w['payload']['prepared']['graph_sha256'],
             'ORIGIN_GRAPH_PROVENANCE')
        flow=verify(graph_data,cert)
        need(flow==maxflow(graph_data),'FLOW_PROOF_INVALID')
        feasible=flow>=r['amount']
        vetoed=feasible and veto(r,case)
        label='ALLOW' if feasible and not vetoed else 'DENY'
        need(cert['policy_sha256']==policy_sha and cert['policy_veto'] is vetoed and
             cert['flow_label']==('ALLOW' if feasible else 'DENY') and
             cert['final_label']==w['response']['result']==label and
             w['response']['node_version']==proto['version'] and
             w['response']['side_effect_signature']==proto['side_effect_signature'],
             'ORIGIN_CERT_LABEL_FALSE')
    db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_BAD')
        events=read_lines(root/'EVENTS.jsonl')
        stored=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],
              payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
              for r in db.execute('SELECT * FROM events ORDER BY seq')]
        need(events==stored,'SQLITE_EVENTS_EXPORT_DIFFER')
        kinds=collections.Counter(x['event_type'] for x in events)
        need(kinds['R068C_PAID_SELECTION']==19 and kinds['R068C_INDEPENDENT_VALIDATION_HTTP']==28 and
             kinds['R068C_RECOVERY_VALIDATED']==1 and kinds['R068E_ACTIVE_EXACT_ONLY']==1 and
             kinds['R068E_PAID_SELECTION']==review['paid_selection'] and
             kinds['R068E_INDEPENDENT_VALIDATION']==review['validation'] and
             kinds['R068E_PENDING']==1,'PAID_EVENTS_DISCREPANCY')
        def table(name):return {r['id']:json.loads(r['data_json']) for r in
                          db.execute('SELECT id,data_json FROM p1_'+name)}
        executions=table('executions');classes=table('classes');branches=table('branches')
        cycles=table('cycles');old=table('r068c_recoveries');new=table('r068e_recoveries')
        late=table('late_reviews');counter=table('r068f_counterexamples')
        historic=executions[tenant+'-R10']
        need(historic['source_kind']=='REUSED' and historic['result']=='ALLOW' and
             late[historic['id']]['reference_result']=='DENY' and
             late[historic['id']]['status']=='MISMATCH_QUARANTINED' and
             late[historic['id']]['previously_issued_error'] is True,
             'ORIGINAL_E2_ERROR_HIDDEN')
        prior=old[review['prior_recovery']]
        need(prior['status']=='ACTIVE_VALIDATED' and len(prior['selection'])==19 and
             len(prior['validation'])==28,'PRIOR_LINEAGE_LOST')
        row=new[review['new_e2_real']];source=executions[row['original_e1']]
        se=executions[row['new_e2_real_origin']]
        need(row['original_e1']==prior['original_e1'] and row['original_e1_checkpoint']==
             prior['original_e1_checkpoint'] and row['original_e2']==prior['id'] and
             row['branch']==prior['branch'] and len(row['new_e2_delta'])>=2 and
             source['source_kind']=='REAL_ORIGIN' and source['result']=='ALLOW' and
             se['source_kind']=='REAL_ORIGIN' and se['origin_http_seq'] and
             coords(se['request'])==SEEDS[case] and
             coords(row['seed']['request'])==SEEDS[case] and
             row['seed']['origin_http_seq']==se['origin_http_seq'] and
             row['seed']['result']==se['result'] and
             review['source_e1']==source['id'] and review['legal_cp']==row['original_e1_checkpoint'],
             'NEW_E2_NOT_FROM_REAL_E1')
        cp=db.execute('SELECT * FROM checkpoints WHERE checkpoint_id=?',
                      (row['original_e1_checkpoint'],)).fetchone()
        need(cp is not None and cp['request_id']==source['id'] and cp['safe']==1 and
             cp['stage_index'] in (1,2) and
             'balance' in json.loads(cp['trace_json'])[-1]['mutable_fields'],
             'CHECKPOINT_UNJUSTIFIED')
        need(row['new_e2_delta']=={k:[source['request'][k],se['request'][k]] for k in RAW
             if source['request'][k]!=se['request'][k]},'DELTA_FALSIFIED')
        h=row['hypothesis'];shape='HOLE' if case=='HOLE_BOX_12' else 'ISLAND'
        target_bounds=POLICIES[case].get('patch',POLICIES['ISLAND_BOX_27']['patch'])
        need(h['language']=='R068E_BOX_PATCH_V1' and h['shape']==shape and
             h['patch_bounds']==target_bounds and h['patch_volume']==
                (12 if case=='HOLE_BOX_12' else 27) and
             h['status']=='VALIDATED_FINITE_POINTS' and
             h['training']==len(row['selection'])+1 and h['validation']==len(row['validation']) and
             review['hypothesis_at_promotion']==h and review['patch_volume']==h['patch_volume'],
             'LEARNED_BOX_NOT_PROVEN_TO_MATCH_EXPECTATIONS')
        def origin_binding(seq,req,label):
            need(type(seq) is int and 1<=seq<=len(wire),'BAD_ORIGIN_SEQ')
            w=wire[seq-1]
            need(w['service']=='opaque_origin' and w['status']==200 and
                 coords(w['payload']['request'])==coords(req) and
                 w['payload']['request']['node_version']==source['request']['node_version'] and
                 w['payload']['request']['execution_context']==source['request']['execution_context'] and
                 w['response']['result']==label,'NOT_PAID_ORIGIN_EVIDENCE')
        origin_binding(row['seed']['origin_http_seq'],row['seed']['request'],row['seed']['result'])
        paid_old={coords(x['request']) for x in prior['selection']+prior['validation']}
        need(SEEDS[case] not in paid_old,'CHALLENGE_LEAKED_INTO_PRIOR')
        for x in row['selection']:
            need(x['source_e1']==source['id'] and x['checkpoint_id']==cp['checkpoint_id'] and
                 len(x['full_http'])==4 and len(x['probe_http'])>=1 and
                 [wire[i-1]['service'] for i in x['full_http']]==
                  ['normalize','context','prepare','opaque_origin'], 'PAID_REPLAY_NOT_FULL')
            origin_binding(x['probe_http'][-1],x['request'],x['result'])
            origin_binding(x['full_http'][-1],x['request'],x['result'])
        for x in row['validation']:
            need(x['result']==x['predicted'] and
                [wire[i-1]['service'] for i in range(x['http_seq']-3,x['http_seq']+1)]==
                ['normalize','context','prepare','opaque_origin'],'VALIDATION_NOT_INDEPENDENT_HTTP')
            origin_binding(x['http_seq'],x['request'],x['result'])
        need(len(row['selection'])==review['paid_selection'] and
             len(row['validation'])==review['validation'] and
             len(row['validation'])>=8 and len(row['selection'])>=10,'INSUFFICIENT_SAMPLE_EVENTS')
        child_ids=row['activated_children']
        need(len(child_ids)==3 and row['candidate_children']==child_ids and
             [classes[k]['stored_result'] for k in child_ids]==['ALLOW','DENY','DENY'] and
             all(classes[k]['generation']==row['new_revision'] for k in child_ids),'CHILDREN_WRONG')
        preds=[classes[k]['predicate'] for k in child_ids]
        def classify(request):
            matched=[j for j,p in enumerate(preds) if eval_pred(p,request)]
            need(len(matched)<=1,'H_CLASS_OVERLAP')
            return classes[child_ids[matched[0]]]['stored_result'] if matched else None
        for x in row['selection']+row['validation']+[row['seed']]:
            need(classify(x['request'])==x['result'],'H_CONTRADICTS_TRAIN')
        for x in prior['selection']+prior['validation']:
            lbl=x.get('result',x.get('truth'))
            if classify(x['request']) is not None:
                need(classify(x['request'])==lbl,'H_CONTRADICTS_ORIGINAL_EVIDENCE')
        for eid in (review['witnessed_reuse'],review['prior_paid_reuse']):
            e=executions[eid]
            need(e['source_kind']=='REUSED' and e['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                 e['origin_http_seq'] is None and e['bypassed'] is True,
                 'EXACT_PAID_REUSE_NOT_PROVEN')
        spent=paid_old|{SEEDS[case]}|{coords(x['request']) for x in row['selection']+row['validation']}
        saved_heldout=review['heldout']
        need(len(saved_heldout)==len(HELDOUT[case])==5 and
             [tuple(x['coordinates']) for x in saved_heldout]==HELDOUT[case],
             'HELDOUT_POSTHOC_ALTERED')
        hypothesis_errors=0
        for x in saved_heldout:
            eid=x['id'];e=executions[eid]
            r=e['request']; need(coords(r)==tuple(x['coordinates']) and
                coords(r) not in spent,'HELDOUT_ALREADY_TRAINED')
            origin_binding(x['origin_http_seq'],r,x['actual'])
            need(e['source_kind']=='REAL_ORIGIN' and not e['bypassed'] and
                 e['origin_http_seq']==x['origin_http_seq'] and e['result']==x['actual'],
                 'HELDOUT_NOT_REAL_ORIGIN')
            full_graph=graph(spec,[r[k] for k in RAW]);f=maxflow(full_graph)
            correct='ALLOW' if f>=r['amount'] and not veto(r,case) else 'DENY'
            h_label=classify(r)
            disagree=h_label is not None and h_label!=correct
            hypothesis_errors+=bool(disagree)
            need(correct==x['expected']==x['actual'] and
                 h_label==x['hypothesis_prediction'] and x['mismatch'] is bool(disagree),
                 'HELDOUT_SCORING_FALSE')
        need(review['hypothesis_errors']==hypothesis_errors,'HYPOTHESIS_ERRORS_HIDDEN')
        branch=branches[row['branch']];cycle=cycles[row['cycle_id']]
        need(branch['current_cycle']==row['cycle_id'] and
             branch.get('r068e_language',{}).get('hypothesis')==h,
             'BRANCH_COMMIT_CHANGED')
        if case=='CROSS_ISLAND':
            need(hypothesis_errors==2 and len(counter)==1 and
                 kinds['R068F_COUNTEREXAMPLE_QUARANTINE']==1 and
                 row['status']=='QUARANTINED_R068F_COUNTEREXAMPLE' and
                 branch['state']=='OFF_R068F_COUNTEREXAMPLE' and
                 branch['revision']==row['new_revision']+1 and
                 all(classes[k]['status']=='QUARANTINED_R068F_COUNTEREXAMPLE' for k in child_ids) and
                 cycle['state']=='QUARANTINED_R068F_COUNTEREXAMPLE' and
                 cycle['r068f_formerly_passed'] is True and cycle['passed'] is False,
                 'COUNTEREXAMPLE_DID_NOT_QUARANTINE')
            cx=next(iter(counter.values()))
            need(cx['id']==saved_heldout[0]['id']==review['counterexample_id'] and
                 cx['predicted']=='DENY' and cx['actual']=='ALLOW' and
                 cx['origin_http_seq']==saved_heldout[0]['origin_http_seq'] and
                 row['r068f_counterexample']==cx['id'] and
                 cx['source_kind']=='REAL_ORIGIN' and
                 cx['prior_revision']==row['new_revision'] and
                 cx['class_id'] in child_ids,'COUNTEREXAMPLE_PROVENANCE_INVALID')
            post=executions[review['after_quarantine']]
            need(post['source_kind']=='REAL_ORIGIN' and not post['bypassed'] and
                 post['origin_http_seq'] and coords(post['request'])==SEEDS[case],
                 'FAILED_CLOSED_AFTER_QUARANTINE_BROKEN')
        else:
            need(hypothesis_errors==0 and not counter and
                 kinds['R068F_COUNTEREXAMPLE_QUARANTINE']==0 and
                 row['status']=='ACTIVE_VALIDATED' and branch['state']=='ACTIVE' and
                 branch['revision']==row['new_revision'] and cycle['state']=='ACTIVE' and
                 cycle['passed'] is True and
                 all(classes[k]['status']=='ACTIVE' for k in child_ids),
                 'VALID_BOX_NOT_ACTIVE')
        wrong=[]
        for eid,e in executions.items():
            if '::R068F_' not in eid:continue
            r=e['request'];g=graph(spec,[r[k] for k in RAW]);flow=maxflow(g)
            expected='ALLOW' if flow>=r['amount'] and not veto(r,case) else 'DENY'
            if e['result']!=expected:wrong.append(eid)
        need(not wrong and review['wrong_issued']==0,'WRONG_NEW_ISSUANCES:'+str(wrong))
        return dict(case=case,status='PASS_INDEPENDENT_R068F',origin_certificates=len(certs),
             paid_selection=len(row['selection']),validation=len(row['validation']),
             heldout=len(saved_heldout),box_volume=h['patch_volume'],
             hypothesis_errors=hypothesis_errors,wrong_issued=len(wrong),
             quarantine_events=len(counter),proof_mode='EXACT_ORIGIN_ONLY',
             benchmark=False)
    finally:db.close()

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--path',type=Path,required=True)
    args=a.parse_args();print(json.dumps(audit(args.path),sort_keys=True))
