#!/usr/bin/env python3
"""R062A adaptation of the separate R060C evidence auditor. Offline audit, independently implemented: no controller import, no HTTP.
Re-evaluates predicates/H, E1 substitutions, physical suffix/full I/O, validation,
revision order, source binding and authoritative routing from the event ledger.
This is code/evidence independence, not a separate research team or blind trial.
"""
from __future__ import annotations
import argparse, collections, hashlib, itertools, json, math, sqlite3
from pathlib import Path

RAW=('balance','credit','amount','vip')

def need(ok, message):
    if not ok:raise ValueError(message)

def canon(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def digest(x):return hashlib.sha256(canon(x).encode()).hexdigest()

def load(p):return json.loads(p.read_text(encoding='utf-8'))

def pred(spec,r):
    k=spec['kind']
    if k=='linear_ge_amount':return spec['balance_coef']*r['balance']+spec['credit_coef']*r['credit']+spec['offset']>=r['amount']
    if k=='field_eq':return r[spec['field']]==spec['value']
    if k=='not':return not pred(spec['arg'],r)
    if k=='and':return all(pred(v,r) for v in spec['args'])
    if k=='or':return any(pred(v,r) for v in spec['args'])
    raise ValueError('UNKNOWN_PREDICATE')

# Independent decoder. This auditor imports no hypothesis/runtime/adapter module.
BASE_ROWS=[(g,a,c,d) for g in ('always','vip','not_vip') for a in range(3) for c in range(3) if a or c for d in range(-3,4)]
def family():return [{'id':i} for i in range(168*201)]
def decode(h):
    need(set(h)=={'id'} and type(h['id']) is int and 0<=h['id']<168*201,'INVALID_HYPOTHESIS_CODE')
    b,k=divmod(h['id'],201)
    return b,k,BASE_ROWS[b]
def prediction(h,r):
    b,k,(g,a,c,d)=decode(h)
    gate=g=='always' or (r['vip'] if g=='vip' else not r['vip'])
    return 'ALLOW' if gate and a*r['balance']+c*r['credit']+d>=r['amount'] and r['amount']<=k else 'DENY'
def narrowed(hs,r,y):return [h for h in hs if prediction(h,r)==y]
def base_spec(index):
    g,a,c,d=BASE_ROWS[index]
    rel=dict(kind='linear_ge_amount',balance_coef=a,credit_coef=c,offset=d,raw_coordinates=[f for f,n in (('balance',a),('credit',c)) if n]+['amount'])
    if g=='always':return rel
    return dict(kind='and',args=[dict(kind='field_eq',field='vip',value=g=='vip'),rel])
def cap_spec(k):return dict(kind='linear_ge_amount',balance_coef=0,credit_coef=0,offset=k,raw_coordinates=['amount'])
def relation(h):
    i,k,_=decode(h)
    return dict(kind='and',args=[base_spec(i),cap_spec(k)])
def compiled(hs,label,root):
    groups={}
    for h in hs:
        i,k,_=decode(h);groups.setdefault(i,[]).append(k)
    if label=='ALLOW':parts=[base_spec(i) for i in sorted(groups)]+[cap_spec(min(k for ks in groups.values() for k in ks))]
    else:parts=[dict(kind='not',arg=dict(kind='and',args=[base_spec(i),cap_spec(max(groups[i]))])) for i in sorted(groups)]
    return dict(kind='and',args=[root]+parts)

def envelope(e,p):
    r=p['request']
    for f in ('node_version','tenant_id','execution_context','side_effect_signature'):
        if p.get(f)!=e[f]:return False
    for f in ('node_version','tenant_id','execution_context'):
        if r.get(f)!=p.get(f):return False
    return all(bounds[0]<=r[f]<=bounds[1] for f,bounds in e['numeric_ranges'].items()) and r['vip'] in e['vip_domain']

def snapshot(rows):return {k:{'class':v,'hash':digest(v)} for k,v in sorted(rows.items())}

def candidate_keys():
    protocol=_CURRENT_PROTOCOL
    keys=set()
    for a in (0,10,20,25,30,35,40,45,50,55,59,60,65,70):
        for c in (0,5,10,15,20,25,30,35,40,50):
            for d in (40,50,55,60,65,70,75,80):
                for v in (False,True):keys.add((a,c,d,v))
    for a,c in ((0,0),(0,50),(0,100),(50,100),(100,0),(100,100),(199,100)):
        for d in range(201):
            keys.add((a,c,d,False));keys.add((a,c,d,True))
    exclusions={tuple(x) for states in protocol['validation_states'].values() for x in states}
    return sorted(k for k in keys if k[0]<k[2] and k not in exclusions)

def best_adaptive(hs,used,base):
    # Independently build suffix histograms rather than import runtime bisect tables.
    counts={}
    for h in hs:
        i,k,_=decode(h)
        counts.setdefault(i,[0]*201)[k]+=1
    for row in counts.values():
        for k in range(199,-1,-1):row[k]+=row[k+1]
    best=None
    for key in candidate_keys():
        if key in used:continue
        a,c,d,v=key;n=0
        for i,table in counts.items():
            g,aa,cc,off=BASE_ROWS[i]
            if (g=='always' or (v if g=='vip' else not v)) and aa*a+cc*c+off>=d:n+=table[d]
        if n in (0,len(hs)):continue
        z=n/len(hs);ent=-z*math.log2(z)-(1-z)*math.log2(1-z)
        r=dict(zip(RAW,key))
        score=(ent,-sum(r[f]!=base[f] for f in RAW),-sum(abs(r[f]-base[f]) for f in RAW[:3]),tuple(-int(x) for x in key))
        if best is None or score>best[0]:best=(score,key)
    return best[1] if best else None


def audit_integrated(out:Path):
    global _CURRENT_PROTOCOL
    protocol=load(out/'ARM_PROTOCOL.json');_CURRENT_PROTOCOL=protocol;native=load(out/'ARM_RESULT.json')
    need(native['status']=='COMPLETE_MEASUREMENTS_AUDIT_PENDING','NATIVE_NOT_COMPLETE')
    events=[json.loads(x) for x in (out/'EVENTS.jsonl').read_text().splitlines() if x]
    wire=[json.loads(x) for x in (out/'RAW_HTTP.jsonl').read_text().splitlines() if x]
    need([x['seq'] for x in wire]==list(range(1,len(wire)+1)),'WIRE_SEQUENCE')
    need(len(wire)==native['http_calls']<=protocol['limits']['http_calls'],'WIRE_COUNT')
    w={x['seq']:x for x in wire}
    for row in wire:
        need(row.get('status')==200 and 'error' not in row,'WIRE_ERROR')
        need(row['endpoint'].startswith('http://127.0.0.1:'),'NONLOCAL_WIRE')
        need(row['request_bytes']==len(canon(row['payload']).encode()),'REQUEST_BYTES')
        need(row['response_bytes']==len(canon(row['response']).encode()),'RESPONSE_BYTES')
        if row['service']=='opaque_origin':
            need(all(row['payload']['request'][f]==row['payload']['opaque_payload'][f] for f in RAW),'WIRE_DUAL_INCONSISTENCY')
    db=sqlite3.connect(out.joinpath('authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    db.row_factory=sqlite3.Row
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        expected_events=[dict(seq=r['seq'],claim_step=r['claim_step'],event_type=r['event_type'],payload=json.loads(r['payload_json']),created_ns=r['created_ns'])
                         for r in db.execute('SELECT * FROM events ORDER BY seq')]
        need(events==expected_events,'DB_EVENT_EXPORT_MISMATCH')
        final_classes={r['id']:json.loads(r['data_json']) for r in db.execute('SELECT * FROM p1_classes')}
        final_branches={r['id']:json.loads(r['data_json']) for r in db.execute('SELECT * FROM p1_branches')}
        executions={r['id']:json.loads(r['data_json']) for r in db.execute('SELECT * FROM p1_executions')}
        cycles_db={r['id']:json.loads(r['data_json']) for r in db.execute('SELECT * FROM p1_cycles')}
        checkpoints={r['checkpoint_id']:dict(r) for r in db.execute('SELECT * FROM checkpoints')}
    finally:db.close()
    need(load(out/'FINAL_CLASSES.json')==snapshot(final_classes),'FINAL_CLASS_EXPORT')
    need({x['id']:x for x in load(out/'FINAL_BRANCHES.json')}==final_branches,'FINAL_BRANCH_EXPORT')
    tenant=native['task']
    declarations={tenant:{'root':tenant+'/ROOT','mode':'unanimous' if native['arm']=='P1_BQC' else 'adaptive_single',
                          'class_kind':'DENY','tenant':tenant},
                  tenant+'/ALLOW_FAMILY':{'root':tenant+'/UNAFFECTED','mode':'unanimous','class_kind':'ALLOW','tenant':tenant}}
    need(set(final_branches)==set(declarations),'BRANCH_SET')
    for bid,decl in declarations.items():
        br=final_branches[bid]
        need(br['root']==decl['root'] and br['mode']==decl['mode'] and br['initial_result']==decl['class_kind'],'BRANCH_CONFIGURATION')
        need(br['envelope']['tenant_id']==decl['tenant'] and final_classes[br['root']]['branch']==bid,'CROSS_TENANT_OR_ROOT_BINDING')
    def origin(seq,req,result=None):
        row=w[seq]
        need(row['service']=='opaque_origin','NOT_ORIGIN_REFERENCE')
        need(row['payload']['request']==req,'ORIGIN_REQUEST_MISMATCH')
        if result is not None:need(row['response']['result']==result,'ORIGIN_RESULT_MISMATCH')
        return row
    live={};pairs={};families={};used={};probe_counts=collections.Counter();staged={};validations=collections.defaultdict(list)
    route_by_id={};case_counts=collections.Counter();audit_mismatches=0;adaptive=0;delta=0
    validated_active=set(); early_reuses=0
    selected={};inferred={};disabled=set();source_completed=set();primary_count=0
    for ev in events:
        kind=ev['event_type'];x=ev['payload'];case_counts[kind]+=1
        if kind=='COMPLETED_EXECUTION':
            need(x==executions[x['id']] and x['source_kind']=='REAL_ORIGIN','SOURCE_EXECUTION')
            origin(x['origin_http_seq'],x['prepared']['request'],x['result'])
            need(len(x['trace'])==4 and len(x['checkpoint_ids'])==3,'SOURCE_TRACE')
            need(all(checkpoints[c]['request_id']==x['request']['request_id'] for c in x['checkpoint_ids']),'SOURCE_CP_OWNER')
            source_completed.add(x['id'])
        elif kind=='BOOTSTRAPPED':
            old=live;live={k:v['class'] for k,v in x['snapshot'].items()}
            need(all(live.get(k)==v for k,v in old.items()),'BOOTSTRAP_CHANGED_OLD_CLASSES')
            initial_branches=[x['branch'],x['allow_branch']]
            need({v['initial_result'] for v in initial_branches}=={'DENY','ALLOW'},'BOOTSTRAP_NOT_TWO_LABELS')
            need({v['root'] for v in initial_branches}==set(live)-set(old),'BOOTSTRAP_ROOT_CLASS_SET')
            for br in initial_branches:
                c=live[br['root']]
                need(c['branch']==br['id'] and c['parent_id'] is None and c['stored_result']==br['initial_result'], 'BOOTSTRAP_ROOT_BINDING')
                need(br['source_e1']==c['source_execution_id'] and br['hypotheses']==[] and br['pair'] is None,'READY_MODEL_IN_BOOTSTRAP')
            for k in set(live)-set(old):
                c=live[k];e=executions[c['source_execution_id']]
                need(e['id'] in source_completed and c['stored_result']==e['result'] and pred(c['predicate'],e['prepared']['request']),'INITIAL_BINDING')
        elif kind=='ROUTE_DECIDED':
            req=x['request'];rid=req['request_id'];decision=x['decision']
            stored=executions.get(rid)
            is_early=stored is not None and stored.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT'
            prepare=[r for r in wire if r['mode']==rid+'/PREPARE' and r['service']=='prepare']
            if is_early:
                need(not prepare,'EARLY_MUST_NOT_PREPARE')
                prefix=[r for r in wire if r['mode']==rid+'/PREPARE']
                need([x['service'] for x in prefix]==['normalize','context'], 'EARLY_PREFIX_WIRE')
                need(prefix[0]['payload']=={'request':req},'EARLY_NORMALIZE_REQUEST')
                need(prefix[1]['payload']=={'request':req},'EARLY_CONTEXT_REQUEST')
                need(prefix[0]['response'].get('stage')=='normalize' and
                     prefix[1]['response'].get('stage')=='context' and
                     prefix[0]['response'].get('side_effect_free') is True and
                     prefix[1]['response'].get('side_effect_free') is True,'EARLY_PREFIX_IMPURE')
                tenant=req['tenant_id']; spec=protocol['profile_definitions'][protocol['tenants'][tenant]]
                need(prefix[1]['response']['topology']==spec and
                     prefix[1]['response']['topology_sha256']==digest(spec),'EARLY_CONTEXT_TOPOLOGY')
                need(req['node_version']==protocol['version'] and
                     req['execution_context']=='flow:'+digest(spec),'EARLY_VERSION_CONTEXT')
                need(all(type(req.get(f)) is (bool if f=='vip' else int) for f in RAW) and
                     all(0<=req[f]<=10000 for f in RAW[:3]),'EARLY_RAW_SCHEMA')
                view=stored.get('routing_view')
                need(view=={'request':req,'node_version':req['node_version'],
                       'tenant_id':tenant,'execution_context':req['execution_context'],
                       'side_effect_signature':protocol['side_effect_signature']},'EARLY_VIEW_BINDING')
                need(stored.get('context_binding')=={'topology_sha256':digest(spec),
                     'version':protocol['version'],
                     'side_effect_signature':protocol['side_effect_signature']},'EARLY_PIN_INVALID')
                need(stored['trace']==[{'stage_index':i,'stage_name':name,
                      'network_service_invocation':True,'side_effect_free':True,
                      'mutable_fields':list(RAW)} for i,name in ((1,'normalize'),(2,'context'))],
                     'EARLY_TRACE_FALSE')
                need(len(stored['checkpoint_ids'])==2 and
                     set(stored).isdisjoint({'prepared','flow_graph','graph_sha256'}),'EARLY_FAKE_PREPARE')
                for i,cid in enumerate(stored['checkpoint_ids']):
                    cp=checkpoints[cid]
                    need(cp['stage_index']==i+1 and cp['request_id']==rid and cp['safe']==1 and
                         json.loads(cp['state_json'])==prefix[i]['response'] and
                         json.loads(cp['trace_json'])==stored['trace'][:i+1],
                         'EARLY_CP_NOT_REAL')
                prepared=view; early_reuses+=1
            else:
                need(len(prepare)==1 and prepare[0]['response']['request']==req,'NO_REAL_PREPARE')
                prepared=prepare[0]['response']
            matches=[c for c in live.values() if c['status']=='ACTIVE' and envelope(c['support'],prepared) and pred(c['predicate'],req)]
            need((decision['route']=='REUSE')==(len(matches)==1),'ROUTE_DOES_NOT_MATCH_AUTHORITY')
            if len(matches)==1:
                c=matches[0]
                need(decision['class_id']==c['class_id'] and decision['result']==c['stored_result'] and
                     decision['class_revision']==c['revision'] and decision['predicate']==c['predicate'] and
                     decision['source_execution_id']==c['source_execution_id'],'REUSE_STALE_OR_UNBOUND')
                if is_early:
                    need(c['class_id'] in validated_active and c['generation']>0 and
                         c['parent_id'] is not None and c['source_execution_id'] in executions,
                         'EARLY_NOT_VALIDATED_DESCENDANT')
                    source=executions[c['source_execution_id']]
                    need(source['source_kind']=='REAL_ORIGIN' and source['result']==c['stored_result'],
                         'EARLY_UNPAID_CLASS_SOURCE')
                    origin(source['origin_http_seq'],source['prepared']['request'],source['result'])
            else:need(decision['match_count']==len(matches),'AMBIGUITY_COUNT')
            need(not is_early or decision['route']=='REUSE','EARLY_MUST_REUSE')
            route_by_id[rid]=decision
        elif kind=='PRIMARY_RESPONSE':
            primary_count+=1
            need(x==executions[x['id']] and x['route']==route_by_id[x['id']],'PRIMARY_EXECUTION')
            calls=[r for r in wire if r['mode']==x['id']+'/PRIMARY_ORIGIN']
            need(len(calls)==int(not x['bypassed'])==x['primary_origin_calls'],'PRIMARY_ORIGIN_COUNT')
            need(x['bypassed']==(x['source_kind']=='REUSED'),'PRIMARY_SOURCE_KIND')
            if x.get('execution_kind')=='EARLY_REUSE_AFTER_CONTEXT':
                need(not calls and x['bypassed'] and x['origin_http_seq'] is None and
                     x['result']==x['route']['result'] and
                     x['id'] in route_by_id and len(x['checkpoint_ids'])==2,
                     'EARLY_PRIMARY_FABRICATION')
            elif calls:
                need(x.get('execution_kind') in (None,'FULL') and
                     x['prepared']['request']==x['request'],'UNKNOWN_FULL_KIND')
                origin(calls[0]['seq'],x['prepared']['request'],x['result'])
            else:
                need(x.get('execution_kind') in (None,'FULL') and
                     x['result']==x['route']['result'],'REUSED_VALUE_CHANGED')
        elif kind=='AUDIT_REFERENCE':
            e=executions[x['execution_id']];r=executions[x['reference_id']]
            row=origin(x['http_seq'],e['prepared']['request'],x['truth'])
            need(r['source_kind']=='REAL_ORIGIN' and r['result']==x['truth'] and r['origin_http_seq']==row['seq'],'AUDIT_SOURCE')
            need(x['mismatch']==(x['truth']!=x['primary_result']) and x['primary_result']==e['result'],'AUDIT_ERROR_HIDDEN')
            audit_mismatches+=int(x['mismatch'])
        elif kind=='BRANCH_DISABLED':
            br=final_branches[x['branch']];root=br['root']
            for c in live.values():
                if (c['class_id']==root or c['parent_id']==root) and c['status']=='ACTIVE':
                    c['status']='QUARANTINED';c['revision']+=1
            need(snapshot(live)==x['snapshot'],'DISABLED_WRONG_CLASSES')
            disabled.add(x['branch'])
        elif kind=='PAIR_COMPUTED':
            pair=x['pair'];ident=x['branch'];pairs[ident]=pair
            need(ident in disabled,'DIAGNOSIS_WITHOUT_QUARANTINE')
            e1=executions[pair['first_execution_id']];e2=executions[pair['second_execution_id']];ref=executions[pair['reference_execution_id']]
            need(e1['source_kind']=='REAL_ORIGIN' and e2['bypassed'] and ref['source_kind']=='REAL_ORIGIN','PAIR_EXECUTION_KINDS')
            need(e1['result']==e2['result']==pair['cached_result'] and ref['result']==pair['reference_result']!=e2['result'],'PAIR_RESULTS')
            need(e1['prepared']['request']==pair['first_request'] and e2['prepared']['request']==pair['second_request'],'PAIR_INPUTS')
            dif={f:{'first_value':pair['first_request'][f],'second_value':pair['second_request'][f]} for f in RAW
                 if pair['first_request'][f]!=pair['second_request'][f]}
            need(dif==pair['differences'] and len(dif)>=2,'DERIVED_DELTA')
            need(e2['route']['source_execution_id']==e1['id'],'PAIR_WRONG_SOURCE_E1')
        elif kind=='CHECKPOINT_SELECTION':
            ident=x['branch'];valid=[r for r in x['candidates'] if not r['reasons']]
            chosen=max(valid,key=lambda r:r['stage']) if valid else None
            need(x['selected']==(chosen['checkpoint_id'] if chosen else None),'NOT_LATEST_LEGAL_CP')
            need([v['stage'] for v in x['candidates']]==[3,2,1], 'CHECKPOINT_CANDIDATE_ORDER')
            need(x['candidates'][0]['reasons']==['REPREPARE_REQUIRED_FOR_DERIVED_GRAPH'] and
                 not x['candidates'][1]['reasons'] and not x['candidates'][2]['reasons'], 'GRAPH_CHECKPOINT_REASONS')
            if chosen:
                cp=checkpoints[chosen['checkpoint_id']];source=executions[x['source']]
                st=json.loads(cp['state_json'])
                need(cp['request_id']==source['request']['request_id'] and st['request']==source['prepared']['request'],'SELECTED_SOURCE_WRONG')
                need(cp['safe']==1 and len(json.loads(cp['trace_json']))==chosen['stage'],'SELECTED_CHECKPOINT_SAFETY')
                spec=protocol['profile_definitions'][protocol['tenants'][st['request']['tenant_id']]]
                need(chosen['stage']==2 and st['topology']==spec and st['topology_sha256']==digest(spec),'UNSAFE_STATIC_TOPOLOGY')
                selected[ident]=(chosen['checkpoint_id'],chosen['stage'])
        elif kind=='FAMILY_INITIAL_FILTER':
            need(x['family']==family(),'DIFFERENT_FAMILY')
            hs=family()
            for ob in x['observations']:
                origin(ob['http_seq'],ob['request'],ob['result']);hs=narrowed(hs,ob['request'],ob['result'])
            need(hs==x['remaining'],'INITIAL_H_FILTER')
            families[x['branch']]=hs;used[x['branch']]={tuple(o['request'][f] for f in RAW) for o in x['observations']}
        elif kind=='PROBE_HTTP_OBSERVATION':
            ident=x['branch'];pair=pairs[ident]
            need(x['pair_id']==pair['id'] and (x['checkpoint_id'],x['stage'])==selected[ident],'PROBE_PAIR_CP')
            req=dict(pair['first_request']);req.update(x['replacements'])
            need(req==x['request']==x['prepared']['request'],'PROBE_E1_REPLACEMENTS')
            if x['kind']=='DELTA_SUBSET':
                fields=x['selected_delta_fields']
                need(fields and len(fields)==len(set(fields)) and set(fields)<set(pair['differences']),'NOT_PROPER_SUBSET')
                need(x['replacements']=={f:pair['differences'][f]['second_value'] for f in fields},'SUBSET_NOT_E2_VALUES')
                delta+=1
            else:
                need(x['kind']=='ADAPTIVE' and len({prediction(h,req) for h in families[ident]})==2,'ADAPTIVE_NOT_DISAGREEMENT')
                need(tuple(req[f] for f in RAW)==best_adaptive(families[ident],used[ident],pair['second_request']),'ADAPTIVE_SELECTION_MISMATCH')
                adaptive+=1
            calls=[w[n] for n in x['probe_http']]
            expect=('normalize','context','prepare','opaque_origin')
            need(x['replay'] in ('CHECKPOINT','FULL'),'UNKNOWN_REPLAY')
            if x['replay']=='CHECKPOINT':expect=expect[x['stage']:]
            need(tuple(r['service'] for r in calls)==expect,'PROBE_STAGE_SEQUENCE')
            need(all(r['payload'].get('request',r['payload'].get('contextual',{}).get('request'))==req for r in calls),'PROBE_WIRE_SUBSTITUTION')
            origin(x['http_seq'],req,x['result'])
            need(x['hypotheses_before']==families[ident],'H_BEFORE_NOT_PREVIOUS_H')
            hs=narrowed(families[ident],req,x['result'])
            need(hs==x['hypotheses_after'],'H_ELIMINATION_ERROR')
            families[ident]=hs;used[ident].add(tuple(req[f] for f in RAW));probe_counts[ident]+=1
        elif kind=='INFERRED_FROM_HTTP':
            need(x['hypotheses']==families[x['branch']] and probe_counts[x['branch']]==x['selection_probe_count'],'INFERENCE_NOT_FROM_PROBES')
            need(x['hypotheses'],'INFERRED_EMPTY_H')
            if x['mode']=='adaptive_single':need(len(x['hypotheses'])==1,'SINGLE_NOT_UNIQUE')
            inferred[x['branch']]=x
        elif kind=='FAMILY_UPDATED_FROM_HTTP':
            ident=x['branch'];origin(x['http_seq'],x['request'],x['result'])
            need(x['before']==families[ident],'H_REVISION_NOT_CHAINED')
            hs=narrowed(families[ident],x['request'],x['result'])
            need(hs==x['after'] and hs!=families[ident],'H_REVISION_NOT_OBSERVATION')
            families[ident]=hs
        elif kind=='CANDIDATES_STAGED':
            cycle=x['cycle'];ident=cycle['branch'];br=final_branches[ident];root=br['root']
            need(cycle['hypotheses']==families[ident] and cycle['pair_id']==pairs[ident]['id'],'STAGED_READY_RULE_NOT_LEARNED')
            need(snapshot(live)==x['before'],'STAGE_BEFORE_DIFFERS_FROM_AUTHORITY')
            hs=cycle['hypotheses'];before=x['before'];after=x['after']
            for cid,old in before.items():
                if not(cid==root or old['class']['parent_id']==root):need(after[cid]==old,'STAGE_TOUCHED_UNRELATED')
                else:need(after[cid]['class']['status']!='ACTIVE','OLD_CLASS_NOT_WITHDRAWN')
            need(len(cycle['children'])==(2 if hs else 0),'WRONG_CHILD_COUNT')
            for cid in cycle['children']:
                c=after[cid]['class'];label=c['stored_result'];e=executions[c['source_execution_id']]
                expected=compiled(hs,label,before[root]['class']['predicate'])
                need(c['predicate']==expected and c['parent_id']==root and c['status']=='PENDING_VALIDATION','INVALID_OR_PREACTIVE_CHILD')
                need(e['source_kind']=='REAL_ORIGIN' and e['result']==label and e['id'] in br['source_results'].values(),'CHILD_RESULT_WITHOUT_SOURCE')
                origin(e['origin_http_seq'],e['prepared']['request'],label)
            live={k:v['class'] for k,v in after.items()};staged[cycle['id']]=cycle
        elif kind=='PENDING_REQUEST_FELL_BACK':
            r=x['response'];cycle=staged[x['cycle']]
            need(not r['bypassed'] and executions[r['execution_id']]['primary_origin_calls']==1,'PENDING_BYPASS')
            need(all(live[c]['status']=='PENDING_VALIDATION' for c in cycle['children']),'PENDING_PROBE_AFTER_PROMOTION')
        elif kind=='VALIDATION_HTTP':
            cycle=staged[x['cycle']];origin(x['http_seq'],x['prepared']['request'],x['truth'])
            need(x['request']==x['prepared']['request'],'VALIDATION_INPUT_DIFFERS')
            kids=[live[c] for c in cycle['children']]
            need(all(c['status']=='PENDING_VALIDATION' for c in kids),'VALIDATING_ACTIVE_CLASSES')
            matches=[c for c in kids if envelope(c['support'],x['prepared']) and pred(c['predicate'],x['request'])]
            need(x['predicted']==(matches[0]['stored_result'] if len(matches)==1 else None),'VALIDATION_PREDICTED_WRONG')
            need(x['child']==(matches[0]['class_id'] if len(matches)==1 else None),'VALIDATION_CHILD')
            validations[x['cycle']].append(x)
        elif kind=='VALIDATION_COMMITTED':
            cycle=staged[x['cycle']];rows=validations[x['cycle']];br=final_branches[cycle['branch']]
            profile=br.get('validation_profile','single' if br['mode']=='adaptive_single' else 'unanimous')
            need([[r['request'][f] for f in RAW] for r in rows]==protocol['validation_states'][profile],'VALIDATION_STATES_CHANGED')
            counts=collections.Counter(r['child'] for r in rows if r['child'])
            passed=all(counts[k]>=2 for k in cycle['children']) and all(r['predicted']==r['truth'] and r['supported'] for r in rows)
            need(x['passed']==passed and dict(counts)==x['coverage'],'INVALID_VALIDATION_PROMOTION')
            for cid in cycle['children']:
                c=live[cid];c['status']='ACTIVE' if passed else 'QUARANTINED_VALIDATION';c['revision']+=1
            need(snapshot(live)==x['after'],'PROMOTION_CHANGED_OTHER_CLASSES')
            if passed:validated_active.update(cycle['children'])
            need(cycles_db[x['cycle']]['validation']==rows and cycles_db[x['cycle']]['passed']==passed,'CYCLE_DB_VALIDATION')
        elif kind=='DECLARED_CLASS_COLLISION_INJECTION':
            c=x['inserted'];need(c['class_id']=='TEST_COLLISION_ONLY','UNDECLARED_INJECTION');live[c['class_id']]=c
        elif kind=='DECLARED_CLASS_COLLISION_DISABLED':
            live[x['class_id']]['status']='QUARANTINED_TEST_ONLY'
        elif kind=='UNSUPPORTED_CLASS_DISABLED':
            c=x['class'];old=live[c['class_id']]
            need(c['status']=='QUARANTINED_UNSUPPORTED_REPAIR' and c['revision']==old['revision']+1,'UNSUPPORTED_CLASS_NOT_DISABLED')
            live[c['class_id']]=c
    need(snapshot(live)==snapshot(final_classes),'FINAL_REGISTRY_NOT_RECONSTRUCTIBLE')
    for ident,hs in families.items():
        if ident in inferred:need(final_branches[ident]['hypotheses']==hs,'FINAL_H_DIFFERS_FROM_EVIDENCE')
    need(inferred,'NO_SUCCESSFUL_FULL_CYCLE')
    need(all(stage==2 for cid,stage in selected.values()),'GRAPH_PREPARATION_WAS_NOT_REPLAYED')
    return dict(status='PASS_INTEGRATED_FLOW_EVIDENCE_REPLAY',
                initial_inference_cycles=len(inferred),recorded_revisions=len(staged),
                selection_probes=sum(probe_counts.values()),proper_delta_subset_probes=delta,
                adaptive_disagreement_probes=adaptive,validation_origin_calls=sum(map(len,validations.values())),
                observed_wrong_primary_reuses=audit_mismatches,primary_responses=primary_count,
                http_calls=len(wire),origin_calls=sum(r['service']=='opaque_origin' for r in wire),
                db_integrity='ok',inferred_branches=sorted(inferred),
                both_source_families_inferred=len(inferred)==2,early_reuses=early_reuses,
                scope='Operational cold full-cycle pilot; no universal or population claim',
                files_audited=['SQLite','EVENTS.jsonl','RAW_HTTP.jsonl','protocol','final snapshots'])


