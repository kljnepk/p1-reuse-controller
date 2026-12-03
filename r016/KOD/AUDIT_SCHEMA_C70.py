"""Independent finite replay audit. No controller/schema/learner/worker imports.
The hidden rule is read only here after execution; it never grants runtime reuse.
"""
import argparse,hashlib,hmac,itertools,json,math,sqlite3,sys
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(x,msg):
 if not x:raise AssertionError('AUDIT_C70_'+msg)
def db(path):c=sqlite3.connect(path);c.row_factory=sqlite3.Row;ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY');return c
def get(q,path):
 for n in path.split('.'):q=q[n]
 return q
def setv(q,path,v):
 p=q;ns=path.split('.')
 for n in ns[:-1]:p=p.setdefault(n,{})
 p[ns[-1]]=v
def clone(x):return json.loads(js(x))
def g1(q,g):return sum(get(q,t['field'])*t['coefficient'] for t in g['terms'])==g['value']
def pred(h,q):
 if not g1(q,h['g1']):return 'DENY'
 if h['kind']=='INITIAL_G1':return 'ALLOW'
 v=sum(get(q,t['field'])*t['coefficient'] for t in h['terms']);ck(h['op'] in ('>=','<='),'H_OPERATOR')
 return 'ALLOW' if (v>=h['threshold'] if h['op']=='>=' else v<=h['threshold']) else 'DENY'
def truth(q,policy):return 'ALLOW' if g1(q,policy['g1']) and sum(t['coefficient']*get(q,t['field']) for t in policy['terms'])>=policy['threshold'] else 'DENY'
def encode(q,entries,roles=('A','B')):return {e['path']:get(q,e['path'])*e['multiplier']+e['offset'] for e in entries if e['role'] in roles}
def points(schema,reference=None,box=None):
 fs=schema['fields'];ranges=[]
 for e in fs:
  vals=[get(reference,e['path'])] if reference is not None and e['representative_fixed'] else e['values']
  if box is not None:vals=[v for v in vals if box[e['path']][0]<=v<=box[e['path']][1]]
  ranges.append(vals)
 for vs in itertools.product(*ranges):
  q={}
  for e,v in zip(fs,vs):setv(q,e['path'],v)
  yield q

def family_from_observations(observations,paths,g,terms,coefficients):
 # Independently enumerate the declared family; no production synthesizer call.
 contrasts=[(p,q) if y=='ALLOW' else (q,p) for i,(p,y) in enumerate(observations) for q,z in observations[i+1:] if y!=z and g1(p,g) and g1(q,g)];result={}
 for size in range(1,min(len(paths),terms)+1):
  for fs in itertools.combinations(sorted(paths),size):
   for cs in itertools.product(sorted(set(coefficients)),repeat=size):
    if cs[0]<0 or math.gcd(*cs)>1:continue
    ts=[{'field':f,'coefficient':c} for f,c in zip(fs,cs)];cuts=set()
    for a,b in contrasts:
     va=sum(get(a,f)*c for f,c in zip(fs,cs));vb=sum(get(b,f)*c for f,c in zip(fs,cs))
     if va>vb:cuts.update(('>=',v) for v in range(vb+1,va+1))
     elif va<vb:cuts.update(('<=',v) for v in range(va,vb))
    for op,cut in cuts:
     h={'kind':'RELATIONAL_LINEAR','terms':ts,'op':op,'threshold':cut,'g1':g}
     if all(pred(h,q)==y for q,y in observations):result[js(h)]=h
 return result

def audit_case(work,code):
 work=Path(work);code=Path(code);config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());schema=config['schema'];entries=schema['fields'];paths=[e['path'] for e in entries];scenario=json.loads((work/'SCENARIO.json').read_text());variant=scenario['variant'];report=json.loads((work/'RUN_REPORT_C70.json').read_text());c=db(work/'MACHINE.sqlite');physical={r:db(work/('LIVE_'+r)/'PHYSICAL.sqlite') for r in ('A','B','TARGET')}
 try:
  ck(config['profile']=='SCHEMA_NATIVE_C70' and not any(p.startswith(('graph.','sql.')) for p in paths),'NATIVE_SCHEMA_NO_OLD_ALIAS')
  ck(set(config)=={'profile','schema','source_id','e1','seed_negative','max_subset_budget','max_linear_terms','linear_coefficients','linear_search_budget','candidate_budget','max_adaptive_queries'},'PUBLIC_INPUT_NO_HIDDEN_POLICY')
  bind=c.execute('SELECT * FROM c70_binding').fetchall();ck(len(bind)==1,'ONE_BINDING');body=json.loads(bind[0]['body']);ck(body['contract']==config and dg(body)==bind[0]['digest'] and all(sha((code/n).read_bytes())==h for n,h in body['source_sha256'].items()),'CONTRACT_AND_CODE_BINDING')
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));byop={}
  prev='0'*64
  for e in events:
   ck(e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN');prev=e['digest'];byop.setdefault(e['op'],[]).append(e)
  ck(len(byop.get('70_SCHEMA_BOUND',[]))==1 and json.loads(byop['70_SCHEMA_BOUND'][0]['payload'])=={'digest':dg(body)},'SCHEMA_BOUND_EVENT')
  configs={r:json.loads((work/'PRIVATE'/(r+'.json')).read_text()) for r in physical};policy=configs['TARGET']['policy'];ck(policy['g1']==schema['g1'],'PRIVATE_PUBLIC_G1_CONTRACT');ready={r:json.loads((work/('LIVE_'+r)/'READY.json').read_text()) for r in physical};origins={}
  for role,p in physical.items():
   origins[role]={r['id']:r for r in p.execute('SELECT * FROM origins')}
   for ident,r in origins[role].items():
    request=json.loads(r['request']);rec=json.loads(r['receipt']);unsigned={k:v for k,v in rec.items() if k!='signature'}
    ck(r['request_sha']==dg(request) and rec['signature']==hmac.new(configs[role]['key'].encode(),js(unsigned).encode(),hashlib.sha256).hexdigest(),'PHYSICAL_REQUEST_AND_SIGNATURE')
    ck(rec['id']==ident==request['id'] and rec['coord']==request['coord'] and rec['epoch']==ready[role]['epoch'] and rec['schema_sha']==dg(schema),'PHYSICAL_IDENTITY')
    ck(all(type(get(request['coord'],e['path'])) is int and get(request['coord'],e['path']) in e['values'] for e in entries),'PHYSICAL_DECLARED_DOMAIN')
    if role!='TARGET':
     ck(rec['label']=='ALLOW' and rec['prepared']==encode(request['coord'],entries,(role,)),'PHYSICAL_PREPARATION')
     if role=='B':ck(request['prior_prepared']==encode(request['coord'],entries,('A',)),'PHYSICAL_B_INPUT')
    else:ck(request['prepared']==encode(request['coord'],entries) and rec['prepared_sha']==dg(request['prepared']) and rec['label']==truth(request['coord'],policy) and rec['phase']==1,'INDEPENDENT_PHYSICAL_TARGET_RULE')
  paid={r['id']:r for r in c.execute("SELECT * FROM paid WHERE domain='JOINT'")};calls={r['id']:r for r in c.execute('SELECT * FROM c70_calls')}
  ck(set(paid)==set(calls)==set(origins['TARGET']),'EXACT_PHYSICAL_PAID_SET')
  paid_event={json.loads(e['payload'])['id']:e for e in byop['PAID'] if e['domain']=='JOINT'};ck(set(paid)==set(paid_event),'PAID_EVENT_SET')
  for ident,p in paid.items():
   raw=json.loads(p['receipt']);request=json.loads(calls[ident]['body']);physical_rec=json.loads(origins['TARGET'][ident]['receipt'])
   ck(calls[ident]['digest']==dg(request) and request==json.loads(origins['TARGET'][ident]['request']),'PAID_PLAN_EXACT')
   ck(p['receipt_sha']==dg(raw) and raw['join_receipt']==physical_rec and raw['request_sha']==dg(request) and raw['coord']==json.loads(p['coord'])==request['coord'] and raw['label']==p['label']==physical_rec['label'] and p['mode']==request['mode'],'PAID_PHYSICAL_CONTENT')
   ck(json.loads(paid_event[ident]['payload'])=={'id':ident,'coord':raw['coord'],'label':p['label'],'mode':p['mode'],'receipt_sha':p['receipt_sha']},'PAID_EVENT_BIND')
  saved=c.execute('SELECT * FROM c70_original').fetchall();ck(len(saved)==1,'ONE_ORIGINAL_E1');original=json.loads(saved[0]['body']);ck(saved[0]['digest']==dg(original) and original['id']==config['source_id'] and original['coord']==config['e1'] and original['receipt_sha']==paid[original['id']]['receipt_sha'],'ORIGINAL_SOURCE_BIND')
  ck(original['checkpoints']==json.loads(paid[original['id']]['receipt'])['join_receipt']['checkpoints'],'ORIGINAL_CP_RECEIPT');cps={cp['body']['id']:cp for cp in original['checkpoints']};ck({v['body']['stage'] for v in cps.values()}=={1,2},'TWO_ORIGINAL_STAGES')
  for ident,cp in cps.items():
   b=cp['body'];r=c.execute('SELECT * FROM checkpoints WHERE id=?',(ident,)).fetchone();remote=physical['TARGET'].execute('SELECT * FROM checkpoints WHERE id=?',(ident,)).fetchone();roles=('A',) if b['stage']==1 else ('A','B')
   ck(cp['digest']==dg(b) and r and r['details']==js(cp) and r['source']==original['id'] and remote['body']==js(b) and remote['digest']==cp['digest'],'ORIGINAL_CHECKPOINT_BYTES')
   ck(b['request']==config['e1'] and b['prepared']==encode(config['e1'],entries,roles) and set(b['mutable'])==set(paths) and b['schema_sha']==dg(schema),'ORIGINAL_CHECKPOINT_STATE')
   for role in roles:ck(b['upstream_receipts'][role]==json.loads(origins[role][original['id']+'/'+role]['receipt']),'ORIGINAL_UPSTREAM_PROVENANCE')
  ck(sum(p['mode']=='ORIGINAL_E1' for p in paid.values())==1,'NO_REBUILT_SOURCE')
  effects=db(work/'INITIAL_DOWNSTREAM.sqlite');initial=list(c.execute('SELECT * FROM c70_initial'));ck(len(initial)==2 and effects.execute('SELECT count(*) FROM effects').fetchone()[0]==2,'TWO_INITIAL_PHYSICAL_USES')
  for r in initial:
   raw=json.loads(r['receipt']);effect=raw['effect'];remote=effects.execute('SELECT * FROM effects WHERE op_id=?',(r['id'],)).fetchone();use=next(e for e in byop['70_ORIGINAL_Y1_CONSUMED'] if json.loads(e['payload'])['id']==r['id'])
   ck(effect['request']==json.loads(r['coord']) and effect['op_id']==r['id'] and effect['source']==original['id'] and effect['source_receipt']==original['receipt_sha'] and effect['reused_y1']==original['label'] and remote['request']==r['coord'],'REAL_Y1_SOURCE_EFFECT')
   ck(raw['sha256']==dg(effect)==remote['committed_sha'] and use['seq']<paid_event[r['physical_id']]['seq'],'Y1_BEFORE_REFERENCE')
  effects.close();matched=[r for r in initial if r['stage']=='MATCHED'];mismatch=[r for r in initial if r['stage']=='REPAIR_STARTED'];ck(len(matched)==len(mismatch)==1,'INITIAL_MATCH_MISMATCH')
  e2=paid[mismatch[0]['physical_id']];e2q=json.loads(e2['coord']);ck(g1(e2q,schema['g1']) and e2['label']!=original['label'],'E2_CONTRADICTION_SAME_G1')
  jobs=list(c.execute('SELECT * FROM l_repairs'));ck(len(jobs)==1,'ONE_REPAIR');job=jobs[0];data=json.loads(job['data']);delta=sorted(p for p in paths if get(e2q,p)!=get(original['coord'],p));ck(len(delta)==4 and data['delta_fields']==delta and data['source']==original,'GENERIC_DELTA_AND_ORIGINAL')
  subsets=list(c.execute('SELECT * FROM l_subsets'));expected_masks={js(list(v)) for n in range(1,5) for v in itertools.combinations(delta,n)};replays={r['id']:r for r in c.execute('SELECT * FROM c70_replays')};saved_orig_sha=dg(original)
  if variant=='NO_LEGAL_CP':ck(not subsets and not replays and data['off_reason']=='NO_LEGAL_ORIGINAL_CHECKPOINT','REFUSED_BEFORE_PHYSICAL_TRIAL')
  else:ck({r['mask'] for r in subsets}==expected_masks and len(subsets)==15,'ALL_FIFTEEN_DELTA_SUBSETS')
  for r in subsets:
   mask=json.loads(r['mask']);q=clone(original['coord'])
   for p in mask:setv(q,p,get(e2q,p))
   ck(r['coord']==js(q)==paid[r['paid_id']]['coord'] and r['record']==replays[r['paid_id']]['body'],'SUBSTITUTION_AND_UNCHANGED_FIELDS')
  stages=[];avoided=0
  for ident,r in replays.items():
   rec=json.loads(r['body']);request=json.loads(calls[ident]['body']);cp=cps.get(rec['checkpoint']['id']);ck(cp and r['digest']==dg(rec) and rec['source_binding_sha']==saved_orig_sha and rec['checkpoint']['digest']==cp['digest'],'REPLAY_ORIGINAL_BIND')
   b=cp['body'];q=json.loads(paid[ident]['coord']);patch={p:get(q,p) for p in paths if get(q,p)!=get(original['coord'],p)};ck(rec['patch']==patch==request['patch'] and set(patch)<=set(b['mutable']),'REPLAY_PATCH_ONLY_ALLOWED')
   statuses=rec['versions_checked'];eligible=[v for v in cps.values() if all(statuses[k]['version']==version and statuses[k]['epoch']==v['body']['epochs'][k] and statuses[k]['context']==v['body']['context'] for k,version in v['body']['versions'].items())]
   ck(eligible and b['stage']==max(v['body']['stage'] for v in eligible),'LATEST_LEGAL_CHECKPOINT')
   for role,st in statuses.items():ck(any(json.loads(row['reply'])==st for row in physical[role].execute("SELECT reply FROM wire WHERE path='/status' AND status=200")),'ACTUAL_VERSION_OBSERVATION')
   state=clone(b);state['request']=q;state['prepared']=encode(q,entries,('A',) if b['stage']==1 else ('A','B'));ck(state==rec['trial_state'] and request['prepared']==encode(q,entries),'REQUEST_AND_PREPARED_COHERENCE')
   ck(ident+'/A' not in origins['A'],'UPSTREAM_A_ACTUALLY_SKIPPED')
   if b['stage']==2:ck(ident+'/B' not in origins['B'],'UPSTREAM_B_ACTUALLY_SKIPPED')
   else:ck(request['fresh_b']==json.loads(origins['B'][ident+'/B']['receipt']) and request['fresh_b']['version']==statuses['B']['version'],'FRESH_B_AFTER_CP1')
   stages.append(b['stage']);avoided+=b['stage']
  expected_stage=1 if variant=='LATEST_LEGAL_CP1' else 2;ck(not stages or set(stages)=={expected_stage},'EXPECTED_REAL_CP_STAGE')
  success=variant in ('NATIVE','RENAMED_SCALED','LATEST_LEGAL_CP1');hs=data['models'];state={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')}
  if variant!='NO_LEGAL_CP' and variant!='SEARCH_BUDGET_ABLATION':
   discovery=[i for i in data['evidence'] if paid[i]['mode'] in ('REFERENCE_E2_AFTER_Y1','ORIGINAL_E1','DELTA_SUBSET')];obs=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in discovery];rebuilt=family_from_observations(obs,delta,schema['g1'],config['max_linear_terms'],config['linear_coefficients'])
   generated_initial=sorted(rebuilt.values(),key=lambda h:'L:'+','.join(str(t['coefficient'])+'*'+t['field'] for t in h['terms'])+':'+h['op']+':'+str(h['threshold']))
   generated=byop.get('70_LANGUAGE_FROM_PHYSICAL_CONTRASTS',[]);ck(len(generated)==1 and json.loads(generated[0]['payload'])['models_sha']==dg(generated_initial),'INITIAL_GENERATED_FAMILY')
   remaining=generated_initial;seen={js(q) for q,_ in obs};active=[i for i in data['evidence'] if paid[i]['mode']=='ACTIVE_CHECKPOINT']
   for ident in active:
    candidates=[]
    for q in points(schema,original['coord']):
     if not g1(q,schema['g1']) or js(q) in seen:continue
     yes=sum(pred(h,q)=='ALLOW' for h in remaining);no=len(remaining)-yes
     if yes and no:candidates.append((-min(yes,no),js(q)))
    ck(candidates and min(candidates)[1]==paid[ident]['coord'],'INDEPENDENT_ACTIVE_DISAGREEMENT_SELECTION');seen.add(paid[ident]['coord']);remaining=[h for h in remaining if pred(h,json.loads(paid[ident]['coord']))==paid[ident]['label']]
   ck(len(active)==data['probes'],'ACTIVE_QUERY_COUNT')
   for ident in data['evidence']:remaining=[h for h in remaining if pred(h,json.loads(paid[ident]['coord']))==paid[ident]['label']]
   ck({js(h) for h in remaining}=={js(h) for h in hs},'INDEPENDENT_RECONSTRUCTION_OF_H')
  if success:
   ck(job['stage']=='DONE' and state['mode']=='READY' and state['revision']==2 and hs and all(len(h['terms'])==4 and h['g1']==schema['g1'] for h in hs),'FOUR_FIELD_REPAIR_ACTIVE')
   ck(all(all(pred(h,q)==truth(q,policy) for h in hs) for q in points(schema)),'PRIVATE_FINITE_DOMAIN_CHECK_AFTER_RUN')
   grid=list(c.execute('SELECT * FROM u_checks'));expected_grid={js(q) for q in points(schema,original['coord']) if g1(q,schema['g1'])};ck({r['coord'] for r in grid}==expected_grid,'ENTIRE_DECLARED_VALIDATION_GRID')
   for r in grid:ck(r['id'] in data['evidence'] and paid[r['id']]['mode']=='PROSPECTIVE_GRID_VALIDATION' and paid[r['id']]['coord']==r['coord'] and paid[r['id']]['label']==r['actual']==r['expected'],'PHYSICAL_GRID_BIND')
   family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=2").fetchone();ck(json.loads(family['models'])==hs and json.loads(family['evidence'])==data['evidence'],'PUBLISHED_FAMILY')
   parents=[]
   for role in ('A','B'):
    cert=c.execute('SELECT * FROM certificates WHERE id=?',('C6D:PREP_'+role+':1:ALLOW',)).fetchone();ck(cert['status']=='ACTIVE','PARENT_STILL_ACTIVE');parents.append({'domain':'PREP_'+role,'epoch':ready[role]['epoch'],'certificate':cert['id'],'proof_sha':dg(json.loads(cert['proof']))})
   certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"));ck(len(certs)==2,'TWO_CHILD_CERTIFICATES')
   for cert in certs:
    proof=json.loads(cert['proof']);box=json.loads(cert['box']);anchor=paid[data['validations'][cert['label']]['id']];scope=list(points(schema,box=box))
    ck(bool(scope) and json.loads(anchor['coord']) in scope and cert['status']=='ACTIVE' and anchor['id']==cert['source'] and anchor['mode']=='PROSPECTIVE_VALIDATION' and anchor['label']==cert['label'] and all(g1(q,schema['g1']) and {pred(h,q) for h in hs}=={cert['label']} for q in scope),'CHILD_SCOPE_ANCHOR_UNANIMITY')
    expected={'kind':'SCHEMA_NATIVE_OBSERVATION_AUTHORITY','schema_sha':dg(schema),'parent_bindings':parents,'phase':1,'epoch':ready['TARGET']['epoch'],'revision':2,'box':box,'label':cert['label'],'h_sha':dg(hs),'anchor_sha':anchor['receipt_sha'],'evidence_sha':dg([{'id':i,'receipt_sha':paid[i]['receipt_sha']} for i in data['evidence']]),'grid_sha':dg([dict(r) for r in grid]),'points':len(scope),'universal_equivalence_claim':False};ck(proof==expected,'INDEPENDENT_OBSERVATION_AUTHORITY')
  else:
   reason={'NO_LEGAL_CP':'NO_LEGAL_ORIGINAL_CHECKPOINT','THREE_TERM_ABLATION':'EMPTY_DECLARED_H','SEARCH_BUDGET_ABLATION':'C6Z_SEARCH_BUDGET_EXHAUSTED'}[variant]
   ck(job['stage']=='OFF_FINAL' and state['mode']=='SAFE_FALLBACK' and not hs and data['off_reason']==reason and not c.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone(),'DISTINCT_FAIL_CLOSED_REASONS')
  ck([list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")]==json.loads((work/'PARENTS_BEFORE.json').read_text()),'OTHER_CLASSES_UNCHANGED')
  out=list(c.execute('SELECT * FROM l_outbox'));remote=list(physical['TARGET'].execute('SELECT * FROM effects'));ck(len(out)==len(remote)==(2 if success else 0),'EXACT_REMOTE_EFFECT_COUNT')
  for o in out:
   payload=json.loads(o['payload']);remote_effect=next(r for r in remote if r['id']==o['id']);issue=c.execute('SELECT * FROM issues WHERE id=?',(o['id'],)).fetchone();dispatch=c.execute('SELECT * FROM u_dispatch WHERE id=?',(o['id'],)).fetchone();source=paid[o['source_id']];cert=c.execute('SELECT * FROM certificates WHERE id=?',(issue['certificate'],)).fetchone();receipt=json.loads(o['response'])
   ck(o['state']=='ACKED' and issue['status']=='ACKED' and remote_effect['payload']==js(payload) and dispatch['payload_sha']==dg(payload),'DURABLE_DISPATCH_RECEIVER')
   ck(payload['label']==source['label']==issue['label'] and payload['coord']==json.loads(issue['coord']) and payload['source_sha']==source['receipt_sha'] and payload['cert_sha']==dg(json.loads(cert['proof'])) and payload['coord']!=json.loads(source['coord']),'YCHILD_FROM_ACTUAL_PAID_SOURCE')
   pe=next(e for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==o['id']);ck(not any(p['coord']==issue['coord'] and paid_event[p['id']]['seq']<pe['seq'] for p in paid.values()),'NONEXACT_NOT_PREVIOUSLY_PAID')
   ck(receipt['lease_sha']==dg(payload['lease']) and receipt['status']=='COMMITTED' and json.loads(remote_effect['receipt'])['coord']==payload['coord'],'REMOTE_REPLY_BIND')
   post=paid[o['request_id']+':POST'];ck(post['label']==payload['label']==truth(payload['coord'],policy),'LATER_PHYSICAL_POSTCHECK')
   ack=c.execute('SELECT * FROM receiver WHERE id=?',(o['id'],)).fetchone();expected=dg({'id':o['id'],'domain':'JOINT','revision':issue['revision'],'epoch':issue['epoch'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate']});ck(ack and ack['receipt_sha']==expected,'LOCAL_ACK_RECONCILED')
  if success:ck(any(json.loads(o['response']).get('reconciled') for o in out),'REAL_REMOTE_EFFECT_RECONCILED')
  faults=json.loads((work/'FAULT_EVIDENCE.json').read_text());ck(len(faults)==(2 if success else (0 if variant=='NO_LEGAL_CP' else 1)) and all(f['returncode']==-9 for f in faults),'ACTUAL_SIGKILLS')
  boots=list(c.execute('SELECT * FROM c70_boots'));kills={f['pid'] for f in faults};ck(len(boots)==len(report['controller_runs']) and {b['pid'] for b in boots}=={r['pid'] for r in report['controller_runs']},'EVERY_CONTROLLER_BOOT')
  for boot in boots:ck(boot['state']==('OPEN' if boot['pid'] in kills else 'CLOSED') and boot['source_sha']==sha((code/'CONTROLLER_SCHEMA_C70.py').read_bytes()),'BOOT_CODE_AND_RECOVERY')
  for f in faults:ck(f['events_count']<=len(events) and f['events_digest']==dg([list(e) for e in events[:f['events_count']]]),'KILLED_EVENT_PREFIX_PRESERVED')
  services=json.loads((work/'SERVICES_STARTED.json').read_text());ck(services['starts']==1 and len(set(services['pids']))==3,'SAME_LIVE_SERVICES')
  ck(report['delta_subsets']==len(subsets) and report['retained_effects']==len(remote) and report['real_sigkills']==len(faults) and report['surviving_h']==len(hs) and report['delta_fields']==delta and report['reason']==data.get('off_reason'),'REPORT_MATCHES_EVIDENCE')
  return {'variant':variant,'status':'PASS_INDEPENDENT_SCHEMA_C70','delta_subsets':len(subsets),'actual_checkpoint_replays':len(replays),'selected_stages':sorted(set(stages)),'avoided_upstream_executions_in_replays':avoided,'child_effects':len(remote),'initial_cached_y1_effects':len(initial),'real_sigkills':len(faults),'surviving_h':len(hs),'reason':data.get('off_reason'),'physical_origins':{r:len(v) for r,v in origins.items()},'domain_points_checked_offline':sum(1 for _ in points(schema)) if success else 0}
 finally:
  c.close()
  for p in physical.values():p.close()

def run(work,code):
 work=Path(work);cases={p.name:audit_case(p,code) for p in sorted(work.iterdir()) if p.is_dir() and (p/'RUN_REPORT_C70.json').exists()};ck(len(cases)==6,'SIX_SCHEMA_CASES')
 report={'status':'PASS_INDEPENDENT_C70_SIX_SCHEMA_CASES','cases':cases,'scenarios':len(cases),'real_sigkills':sum(v['real_sigkills'] for v in cases.values()),'delta_subsets':sum(v['delta_subsets'] for v in cases.values()),'child_effects':sum(v['child_effects'] for v in cases.values()),'avoided_upstream_executions_in_replays':sum(v['avoided_upstream_executions_in_replays'] for v in cases.values()),'limits':['FINITE_INTEGER_LINEAR_DECLARATIONS','NEW_SCHEMA_MODE_STATIONARY_FIRST_REPAIR; LATER_REPAIR_FAILS_CLOSED','REFERENCE_PROFILE_ADVANCED_LIFECYCLE_RETAINED_SEPARATELY','EMPIRICAL_RUNTIME_SCOPE; INDEPENDENT_OFFLINE_FINITE_RULE_CHECK','PYTHON_PRIVATE_DATA_GUARD_NOT_OS_ISOLATION','LIVE_VERSION_METADATA_CHANGE_NOT_CODE_OR_HOST_MIGRATION','SINGLE_HOST_NO_COMPETITIVE_ADVANTAGE_CLAIM']};(work/'AUDIT_RESULT_SCHEMA_C70.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k!='cases'}));return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--case',action='store_true');a=p.parse_args()
 if a.case:print(js(audit_case(a.work,a.code)))
 else:run(a.work,a.code)
