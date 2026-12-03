"""Independent raw-evidence auditor for R068C bounded-exception research.

NO import from RECOVER_R068C, TEST_R068C or oracle handler. Reconstructs
classification and box boundaries directly from paid, pinned HTTP/SQLite and
checks maxflow certificates with independent math. Do not claim universality.
"""
from __future__ import annotations
import argparse,collections,hashlib,itertools,json,sqlite3,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frozen'))
from REFERENCE_R062A import graph,maxflow,verify
from WORKLOAD_R062A import make,RAW,canon
AXES=('balance','credit','amount')

def need(x,message):
    if not x:raise AssertionError(message)

def lines(p):return [json.loads(s) for s in Path(p).read_text(encoding='utf-8').splitlines() if s]

def eval_node(pred,req):
    t=pred['kind']
    if t=='field_eq':return req[pred['field']]==pred['value']
    if t=='linear_ge_amount':return (int(pred['balance_coef'])*req['balance']+
                                      int(pred['credit_coef'])*req['credit']+
                                      int(pred['offset'])>=req['amount'])
    if t=='not':return not eval_node(pred['arg'],req)
    if t=='and':return all(eval_node(q,req) for q in pred['args'])
    if t=='or':return any(eval_node(q,req) for q in pred['args'])
    raise AssertionError('UNRECOGNIZED_EXECUTABLE_RELATION')

def expected_box(bounds,vip):
    terms=[{'kind':'field_eq','field':'vip','value':vip}]
    for name in AXES:
        terms.append({'kind':'or','args':[{'kind':'field_eq','field':name,'value':n}
                            for n in range(bounds[name][0],bounds[name][1]+1)]})
    return {'kind':'and','args':terms}

def same_raw(a,b):return all(a[k]==b[k] for k in RAW)

def audited(path):
    root=Path(path)
    p=json.loads((root/'PROTOCOL.json').read_text())
    policy=json.loads((root/'ORACLE_POLICY.json').read_text())
    pin=json.loads((root/'ORACLE_COMMITMENT.json').read_text())
    need(set(policy)=={'policy_version','reason','vip_required','balance_inclusive',
                      'credit_inclusive','amount_inclusive','effect'},'POLICY_SCHEMA')
    digest=hashlib.sha256(canon(policy).encode()).hexdigest()
    need(pin['policy_sha256']==digest and p['version'].endswith(digest[:12]) and
         p['side_effect_signature'].endswith(digest[:12]) and
         pin['version']==p['version'] and pin['side_effect_signature']==p['side_effect_signature'] and
         pin['generation_before_http'] is True,'FROZEN_ORACLE_COMMITMENT')
    wire=lines(root/'RAW_HTTP.jsonl');certs=lines(root/'ORIGIN_CERTIFICATES.jsonl')
    events=lines(root/'EVENTS.jsonl')
    report=json.loads((root/'R068C_REVIEW.json').read_text())
    need(wire and [r['seq'] for r in wire]==list(range(1,len(wire)+1)),'RAW_HTTP_SEQUENCE')
    need(all(r['endpoint'].startswith('http://127.0.0.1:') and
             r.get('status')==200 and r['request_bytes']==len(canon(r['payload']).encode())
             for r in wire),'WIRE_NOT_PHYSICAL_SUCCESSFUL_LOOPBACK')
    origins=[r for r in wire if r['service']=='opaque_origin'];
    need(len(origins)==len(certs) and len(certs)>=90,'ORIGIN_CERT_BIJECTION_SIZE')
    byreceipt={r['response']['receipt_id']:r for r in origins}
    need(len(byreceipt)==len(origins) and
         {c['receipt'] for c in certs}==set(byreceipt),'ORIGIN_CERT_RECEIPTS')
    task=make()['tasks'][0]
    for cr in certs:
        wr=byreceipt[cr['receipt']];req=wr['payload']['request']
        need(cr['request']==req and wr['payload']['prepared']['request']==req and
             wr['payload']['opaque_payload']==wr['payload']['prepared']['opaque_payload'],
             'ORIGIN_REQUEST_GRAPH_BINDING')
        g=graph(task['spec'],[req[f] for f in RAW]);digest_graph=hashlib.sha256(canon(g).encode()).hexdigest()
        need(cr['graph_sha256']==digest_graph==wr['payload']['prepared']['graph_sha256'],
             'GRAPH_HASH_OR_TEMPLATE_WRONG')
        actual=verify(g,cr);need(actual==maxflow(g),'SOLVER_FLOW_CERTIFICATE_INVALID')
        flow_label='ALLOW' if actual>=req['amount'] else 'DENY'
        held=(req['vip'] is policy['vip_required'] and
              all(policy[f+'_inclusive'][0]<=req[k]<=policy[f+'_inclusive'][1]
                  for f,k in (('balance','balance'),('credit','credit'),('amount','amount'))))
        veto=flow_label=='ALLOW' and held
        label='DENY' if veto else flow_label
        need(cr['policy_sha256']==digest and cr['policy_veto'] is veto and
             cr['flow_label']==flow_label and cr['final_label']==label and
             wr['response']['result']==label and
             wr['response']['node_version']==p['version'] and
             wr['response']['side_effect_signature']==p['side_effect_signature'],
             'ORIGIN_RESPONSE_NOT_EXPLAINED_BY_INDEPENDENT_POLICY')
    db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and
             not db.execute('PRAGMA foreign_key_check').fetchall(),'DATABASE_INTEGRITY')
        event_sql=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],
                        payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
                   for r in db.execute('SELECT * FROM events ORDER BY seq')]
        need(event_sql==events,'SQLITE_EVENT_LEDGER_DIFFERS_FROM_EXPORTED_EVENTS')
        def read(table):
            return {r['id']:json.loads(r['data_json']) for r in
                    db.execute('SELECT id,data_json FROM p1_'+table)}
        ex=read('executions');branch=read('branches');cl=read('classes');cy=read('cycles')
        late=read('late_reviews');recovery=read('r068c_recoveries')
        cps={r['checkpoint_id']:dict(r) for r in db.execute('SELECT * FROM checkpoints')}
        count=collections.Counter(e['event_type'] for e in events)
        need(count['PAIR_COMPUTED']==2 and count['VALIDATION_HTTP']==16 and
             count['VALIDATION_COMMITTED']==2,'BASE_P1_CYCLES_NOT_PAID')
        need(count['R068C_PAID_SELECTION']==19 and
             count['R068C_INDEPENDENT_VALIDATION_HTTP']>=12 and
             count['R068C_RECOVERY_VALIDATED']==1 and
             count['R068C_H_EXTENDED_FROM_PROBES']==1,'R068C_PHASES_NOT_PROVEN')
        need(count['R068A_LATE_START']==2 and count['R068A_LATE_REAL_REFERENCE']==2 and
             count['R068A_LATE_VERDICT']==2,'REAL_LATE_REFERENCE_COUNT')
        ident=report['original_late_execution'];prior=ex[ident]
        old_route=prior['route'];bid=old_route['branch'];row=recovery[ident]
        ref=ex[late[ident]['reference_id']]
        orig_src=ex[old_route['source_execution_id']]
        need(prior['result']=='ALLOW' and prior['source_kind']=='REUSED' and
             prior['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and prior['bypassed'] is True and
             prior['origin_http_seq'] is None and 'prepared' not in prior and
             len(prior['checkpoint_ids'])==2 and report['old_early_checkpoint_ids']==prior['checkpoint_ids'],
             'PRIOR_EARLY_FALSIFIED')
        need(ref['result']=='DENY' and ref['source_kind']=='REAL_ORIGIN' and
             ref['execution_kind']=='R068A_DELAYED_REAL_REFERENCE' and
             ref['verified_for_execution_id']==ident and len(ref['checkpoint_ids'])==3,
             'LATE_MISMATCH_REFERENCE_NOT_REAL')
        need(same_raw(prior['request'],ref['request']) and
             all(prior['request'][f]==ref['request'][f] for f in
                 ('node_version','tenant_id','execution_context')),'MISMATCH_CONTEXT_WRONG')
        need(orig_src['source_kind']=='REAL_ORIGIN' and orig_src['result']=='ALLOW' and
             orig_src['id']==report['original_e1'] and len(orig_src['checkpoint_ids'])==3,
             'NOT_ORIGINAL_E1')
        need(row['original_e1']==orig_src['id'] and
             row['original_e1_checkpoint'] in orig_src['checkpoint_ids'] and
             cps[row['original_e1_checkpoint']]['request_id']==orig_src['request']['request_id'] and
             cps[row['original_e1_checkpoint']]['stage_index'] in (1,2) and
             cps[row['original_e1_checkpoint']]['safe']==1,
             'ILLEGAL_E1_CHECKPOINT_FOR_PAID_PROBES')
        need(all(cps[x]['request_id']==prior['request']['request_id']
                 for x in prior['checkpoint_ids']) and
             all(cps[x]['request_id']==ref['request']['request_id']
                 for x in ref['checkpoint_ids']) and
             not (set(prior['checkpoint_ids']) & set(ref['checkpoint_ids'])),
             'FICTITIOUS_OR_REUSED_CHECKPOINT')
        need(late[ident]['status']=='MISMATCH_QUARANTINED' and
             late[ident]['repair']['status']=='OFF_EMPTY_H' and
             row['status']=='ACTIVE_VALIDATED' and row['previous_issued_error'] is True,
             'H_EXHAUSTION_RECOVERY_PROVENANCE')
        h=row['hypothesis'];bounds=h['bounds'];seed=h['seed']
        need(h['language']=='R068C_BOUNDED_BOX_V1' and
             h['status']=='BOUNDED_FROM_PAID_PROBES' and
             set(bounds)==set(AXES) and set(seed)==set((*AXES,'vip')) and
             all(seed[k]==ref['request'][k] for k in (*AXES,'vip')),
             'H_MATERIAL_NOT_DERIVED_FROM_LATE_SEED')
        selection=row['selection'];validation=row['validation']
        need(len(selection)==report['paid_selection_probe_count']==19 and
             len(validation)==report['independent_validation_count']>=12 and
             h['selection_count']==len(selection),'MISSING_PAID_ORIGIN_PROBES')
        pairs=set();truth={} # indexed by raw, label
        for s in selection:
            req=s['request'];key=tuple(req[k] for k in RAW)
            need(key not in pairs,'DUPLICATE_H_OBSERVATION')
            pairs.add(key);truth[key]=s['result']
            need(s['checkpoint_id']==row['original_e1_checkpoint'] and
                 len(s['probe_http'])>=1 and len(s['full_http'])==4 and
                 [wire[i-1]['service'] for i in s['full_http']]==
                 ['normalize','context','prepare','opaque_origin'] and
                 [wire[i-1]['service'] for i in s['probe_http']][-1]=='opaque_origin',
                 'PROBE_NOT_ACTUAL_E1_CHECKPOINT_REPLAY_PLUS_FULL_CONTROL')
            need(wire[s['probe_http'][-1]-1]['response']['result']==
                 wire[s['full_http'][-1]-1]['response']['result']==s['result'] and
                 same_raw(wire[s['probe_http'][-1]-1]['payload']['request'],req) and
                 same_raw(wire[s['full_http'][-1]-1]['payload']['request'],req),
                 'PROBE_HTTP_TRUTH_NOT_PHYSICAL')
        vipkey=tuple(seed[f] for f in AXES)+(not seed['vip'],)
        need(truth.get(vipkey)=='ALLOW' and any(s['kind']=='VIP_CONTROL' for s in selection),
             'VIP_DISCRIMINATION_NOT_PAID')
        for axis in AXES:
            changes=[s for s in selection if s['kind'].startswith(axis+'_')]
            need(changes,'NUMERIC_AXIS_NOT_TESTED:'+axis)
            for sign,tag in ((-1,'_LOW'),(1,'_HIGH')):
                subset=[s for s in changes if s['kind']==axis+tag]
                observed=[]
                for s in subset:
                    req=s['request']
                    need(all(req[x]==seed[x] for x in AXES if x!=axis) and
                         req['vip']==seed['vip'],'NOT_A_COORDINATE_ISOLATION_PROBE')
                    observed.append((req[axis],s['result']))
                need(observed and [x[0] for x in observed]==
                     [seed[axis]+sign*i for i in range(1,len(observed)+1)],
                     'AXIS_PROBE_NOT_A_CONTIGUOUS_WALK')
                need(all(y=='DENY' for _,y in observed[:-1]) and observed[-1][1]=='ALLOW',
                     'H_BOUNDARY_NOT_DISCOVERED_BY_OBSERVATIONS')
                derived=seed[axis]+sign*(len(observed)-1)
                expected=bounds[axis][0 if sign==-1 else 1]
                need(derived==expected,'H_BOUND_NOT_FROM_PAID_OBSERVATIONS')
        volume=1
        for a,(lo,hi) in bounds.items():
            need(type(lo) is int and type(hi) is int and hi>=lo and
                 hi-lo+1<=h['max_walk'] and lo<=seed[a]<=hi,'INVALID_H_BOUNDS')
            volume*=hi-lo+1
        need(volume==h['volume']==report['volume'] and volume<=h['max_volume'],
             'BOUND_BOX_VOLUME')
        olda=cl[row['old_class_ids'][0]];oldd=cl[row['old_class_ids'][1]]
        need(olda['stored_result']=='ALLOW' and oldd['stored_result']=='DENY' and
             olda['generation']==oldd['generation']==1 and
             olda['status']==oldd['status']=='RETIRED_REPLACED',
             'PRIOR_LEARNED_PARTITION_NOT_PRESERVED')
        active=branch[bid];current=cy[row['cycle_id']]
        need(active['state']=='ACTIVE' and active['current_cycle']==current['id'] and
             current['state']=='ACTIVE' and current['passed'] is True and
             current['children']==report['active_children']==row['activated_children'] and
             len(current['children'])==3,'NOT_VALIDATED_AND_ACTIVE_REPAIR_CYCLE')
        bspec=expected_box(bounds,seed['vip'])
        expected_preds=({'kind':'and','args':[olda['predicate'],{'kind':'not','arg':bspec}]},
                        oldd['predicate'],
                        {'kind':'and','args':[olda['predicate'],bspec]})
        children=[cl[x] for x in current['children']]
        for i,(candidate,predicted) in enumerate(zip(children,expected_preds)):
            need(candidate['predicate']==predicted and candidate['status']=='ACTIVE' and
                 candidate['generation']==current['generation'] and
                 candidate['parent_id']==active['root'] and
                 candidate['support']==active['envelope'] and
                 candidate['branch']==bid,'ACTIVE_CLASS_NOT_DERIVED_FROM_PRIOR_PLUS_EXCEPTION')
            source=ex[candidate['source_execution_id']]
            need(source['source_kind']=='REAL_ORIGIN' and
                 source['result']==candidate['stored_result'] and
                 len(source['checkpoint_ids'])==3 and source['origin_http_seq'] is not None,
                 'CLASS_SOURCE_NOT_REAL_ORIGIN')
            if i==0:need(candidate['stored_result']=='ALLOW','ALLOW_SOURCE_REPLACED')
            else:need(candidate['stored_result']=='DENY','DENY_SOURCE_REPLACED')
        # Independently recompute every validation, incl. truly held-out corners/shells.
        seen_val=set();coverage=[0,0,0]
        for val in validation:
            req=val['request'];key=tuple(req[k] for k in RAW)
            need(key not in seen_val and key not in pairs and
                 key!=tuple(seed[f] for f in RAW),'SELECTION_VALIDATION_DATA_LEAK')
            seen_val.add(key)
            matches=[i for i,clrow in enumerate(children) if eval_node(clrow['predicate'],req)]
            need(len(matches)==1 and matches[0]==val['class_id'],
                 'VALIDATION_CLASS_ASSIGNMENT_NOT_UNIQUE')
            i=matches[0];coverage[i]+=1
            expected=children[i]['stored_result']
            need(val['predicted']==val['truth']==expected and
                 wire[val['http_seq']-1]['service']=='opaque_origin' and
                 wire[val['http_seq']-1]['response']['result']==expected and
                 same_raw(wire[val['http_seq']-1]['payload']['request'],req),
                 'VALIDATION_LABEL_OR_ORIGIN_FALSIFIED')
            seq=val['http_seq']
            need([wire[j-1]['service'] for j in range(seq-3,seq+1)]==
                 ['normalize','context','prepare','opaque_origin'],
                 'INDEPENDENT_VALIDATION_NOT_PAID')
        need(coverage==current['validation_coverage']==row['coverage'] and
             coverage[0]>=4 and coverage[2]>=6,'INSUFFICIENT_VALIDATION_COVERAGE')
        need(sum(v['kind']=='CORNER' for v in validation)>=6 and
             sum(v['kind']=='BOUNDARY_GUARD' for v in validation)>=4 and
             any(v['kind']=='VIP_GUARD' for v in validation),
             'MISSING_HOLDOUT_CORNER_OR_SHELL')
        for name,h in current['outside_before'].items():
            # Original snapshot of unrelated classes was recorded with canonical SHA.
            need(hashlib.sha256(canon(cl[name]).encode()).hexdigest()==h,
                 'UNRELATED_P1_CLASS_CHANGED')
        new=ex[report['heldout_new_execution']]
        need(new['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
             new['bypassed'] is True and new['result']=='DENY' and
             new['route']['class_id']==children[2]['class_id'] and
             new['source_kind']=='REUSED' and len(new['checkpoint_ids'])==2 and
             'prepared' not in new and
             new['origin_http_seq'] is None,'NEW_EARLY_DID_NOT_GENERALIZE')
        hreq=report['heldout_new_request'];key=tuple(hreq[k] for k in RAW)
        need(key not in pairs and key not in seen_val and
             key!=tuple(seed[k] for k in RAW) and
             eval_node(children[2]['predicate'],hreq),
             'HELDOUT_EXAMPLE_LEAKED_INTO_TRAINING')
        later=late[new['id']]
        verified=ex[report['heldout_late_reference']]
        need(later['status']=='VERIFIED_MATCH' and
             later['reference_result']=='DENY' and
             verified['source_kind']=='REAL_ORIGIN' and verified['result']=='DENY' and
             verified['verified_for_execution_id']==new['id'] and
             len(verified['checkpoint_ids'])==3 and
             set(new['checkpoint_ids']).isdisjoint(verified['checkpoint_ids']) and
             same_raw(new['request'],verified['request']),
             'GENERALIZED_UNSEEN_NOT_LATER_VERIFIED_PHYSICALLY')
        need(report['previously_issued_error'] is True and
             report['no_claim_general_completeness'] is True and
             report['not_external_benchmark'] is True,'FALSE_RESEARCH_CLAIM')
        need(count['R068C_RECOVERY_FAILED_CLOSED']==0,'PARTIAL_RECOVERY_NOT_PASS')
        return dict(status='PASS_LIMITED_BOUNDED_EXCEPTION_REPAIR',
                    synthetic_fixed_oracle=True,independent_benchmark=False,
                    issued_error_before_discovery=True,
                    old_late_reference_mismatch='ALLOW->DENY',
                    h_language='R068C_BOUNDED_BOX_V1',
                    h_learned_bounds=bounds,learned_box_volume=volume,
                    original_e1_id=orig_src['id'],replay_checkpoint=row['original_e1_checkpoint'],
                    paid_selection=len(selection),paid_full_replays=len(selection),
                    independent_validation=len(validation),
                    unseen_early_reuse='DENY',unseen_late_origin='DENY',
                    active_repair_classes=len(children),
                    original_pairs=count['PAIR_COMPUTED'],
                    original_probes=count['PROBE_HTTP_OBSERVATION']-len(selection),
                    original_validations=count['VALIDATION_HTTP'],
                    genuine_origin_certificates=len(certs),total_http=len(wire),
                    boundary_assumption='single connected axis-aligned exception, finite tests only')
    finally:db.close()

if __name__=='__main__':
    pa=argparse.ArgumentParser();pa.add_argument('--path',type=Path,required=True)
    a=pa.parse_args()
    result=audited(a.path)
    (a.path/'AUDIT_R068C.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('R068C_INDEPENDENT_AUDIT=PASS; CERTS='+str(result['genuine_origin_certificates'])+
          '; PAID_SELECTION='+str(result['paid_selection'])+
          '; INDEPENDENT_VALIDATION='+str(result['independent_validation'])+
          '; UNSEEN_LATE_REFERENCE=PASS',flush=True)
