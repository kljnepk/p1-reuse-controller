"""Independent finite replay audit. No controller/schema/learner/worker imports.
The hidden rule is read only here after execution; it never grants runtime reuse.
"""
import argparse,hashlib,hmac,itertools,json,math,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_EVIDENCE_C74 import audit_grid

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def ck(x,msg):
 if not x:raise AssertionError('AUDIT_C71_'+msg)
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
def truth(q,policy):return 'ALLOW' if g1(q,policy['g1']) and all(get(q,t['field'])!=t['value'] for t in policy.get('exclude',[])) and sum(t['coefficient']*get(q,t['field']) for t in policy['terms'])>=policy['threshold'] else 'DENY'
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
 work=Path(work);code=Path(code);audit_grid(work,code,json.loads((work/'RUN_REPORT_C71.json').read_text())['controller_runs']);config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());schema=config['schema'];entries=schema['fields'];paths=[e['path'] for e in entries];scenario=json.loads((work/'SCENARIO.json').read_text());variant=scenario['variant'];report=json.loads((work/'RUN_REPORT_C71.json').read_text());c=db(work/'MACHINE.sqlite');physical={r:db(work/('LIVE_'+r)/'PHYSICAL.sqlite') for r in ('A','B','TARGET')}
 try:
  ck(config['profile']=='SCHEMA_LIFECYCLE_C71' and not any(p.startswith(('graph.','sql.')) for p in paths),'NATIVE_SCHEMA_NO_OLD_ALIAS')
  ck(set(config)=={'profile','hypothesis_mode','schema','source_id','e1','seed_negative','max_subset_budget','max_linear_terms','linear_coefficients','linear_search_budget','candidate_budget','max_adaptive_queries'},'PUBLIC_INPUT_NO_HIDDEN_POLICY')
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
    else:ck(request['prepared']==encode(request['coord'],entries) and rec['prepared_sha']==dg(request['prepared']) and rec['label']==truth(request['coord'],policy) and rec['phase']==rec['version'] and rec['phase'] in (1,2),'INDEPENDENT_PHYSICAL_TARGET_RULE')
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
  jobs=list(c.execute('SELECT * FROM l_repairs'));ck(len(jobs)==(3 if variant=='LATE_EMPTY' else 2),'CONTINUOUS_REPAIR_COUNT');job=jobs[0];data=json.loads(job['data']);delta=sorted(p for p in paths if get(e2q,p)!=get(original['coord'],p));ck(len(delta)==4 and data['delta_fields']==delta and data['source']==original,'GENERIC_DELTA_AND_ORIGINAL')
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
  bind71=c.execute('SELECT * FROM c71_binding').fetchall();ck(len(bind71)==1,'ONE_CURRENT_BUILD');b71=json.loads(bind71[0]['body']);ck(bind71[0]['digest']==dg(b71) and all(sha((code/n).read_bytes())==h for n,h in b71.items()),'CURRENT_BUILD_BYTES')
  ck(config['hypothesis_mode']=='CONSENSUS' and tuple(c.execute('SELECT * FROM v_policy').fetchone())==(1,'CONSENSUS'),'FIXED_QUERY_POLICY')
  ck(not any(p['mode']=='ACTIVE_CHECKPOINT' for p in paid.values()),'CONSENSUS_NOT_FORCED_SINGLETON')
  discovery=[i for i in data['evidence'] if paid[i]['mode'] in ('REFERENCE_E2_AFTER_Y1','ORIGINAL_E1','DELTA_SUBSET')];obs=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in discovery]
  rebuilt=family_from_observations(obs,delta,schema['g1'],config['max_linear_terms'],config['linear_coefficients'])
  initial_h=sorted(rebuilt.values(),key=lambda h:'L:'+','.join(str(t['coefficient'])+'*'+t['field'] for t in h['terms'])+':'+h['op']+':'+str(h['threshold']))
  generated=byop.get('70_LANGUAGE_FROM_PHYSICAL_CONTRASTS',[]);ck(len(generated)==1 and json.loads(generated[0]['payload'])['models_sha']==dg(initial_h),'INITIAL_H_INDEPENDENTLY_REBUILT')
  families={r['revision']:r for r in c.execute("SELECT * FROM family WHERE domain='JOINT'")};ck(set(families)=={1,2,3},'THREE_REVISIONS')
  clarifications=c.execute('SELECT * FROM v_clarifications').fetchall();ck(len(clarifications)==1,'ONE_DURABLE_CLARIFICATION');clar=clarifications[0];before=json.loads(clar['before_h']);after=json.loads(clar['after_h']);p=paid[clar['paid_id']];q=json.loads(p['coord'])
  ck(before==json.loads(families[2]['models']) and len({pred(h,q) for h in before})==2 and after==[h for h in before if pred(h,q)==p['label']] and 0<len(after)<len(before),'PHYSICAL_DISAGREEMENT_STRICT_ELIMINATION')
  plan=c.execute('SELECT * FROM v_disputes').fetchall();ck(len(plan)==1 and tuple(plan[0])==(clar['request_id'],clar['paid_id'],2,dg(before),'APPLIED'),'DISPUTE_PLAN_APPLIED_ONCE')
  request=c.execute('SELECT * FROM l_inbox WHERE id=?',(clar['request_id'],)).fetchone();ck(p['mode']=='PAID_FALLBACK' and request['coord']==p['coord'] and json.loads(request['result'])=={'mode':'PHYSICAL_FALLBACK','label':p['label'],'physical_id':p['id']},'DISPUTE_RETURN_BIND')
  event_revoked=next(e for e in byop['V_FAMILY_REVOKED'] if json.loads(e['payload'])['paid_id']==p['id']);publish3=next(e for e in byop['FAMILY_PUBLISHED'] if json.loads(e['payload'])['rev']==3)
  ck(paid_event[p['id']]['seq']<event_revoked['seq']==clar['event_seq']<publish3['seq'],'REVOKED_BEFORE_NEW_PUBLICATION')
  parent_bindings=[]
  for role in ('A','B'):
   cert=c.execute('SELECT * FROM certificates WHERE id=?',('C6D:PREP_'+role+':1:ALLOW',)).fetchone();ck(cert['status']=='ACTIVE','PARENT_AUTHORITY_RETAINED');parent_bindings.append({'domain':'PREP_'+role,'epoch':ready[role]['epoch'],'certificate':cert['id'],'proof_sha':dg(json.loads(cert['proof']))})
  certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"));ck(len(certs)==4 and all(r['status']=='REVOKED' for r in certs),'OLD_AND_CURRENT_CERTIFICATES_REVOKED')
  for rev,expected_h in [(2,initial_h),(3,after)]:
   family=families[rev];hs=json.loads(family['models']);jobrow=next(r for r in jobs if json.loads(r['data']).get('revision')==rev);jd=json.loads(jobrow['data']);evidence=jd['evidence']
   filtered=[h for h in expected_h if all(pred(h,json.loads(paid[i]['coord']))==paid[i]['label'] for i in evidence)]
   ck(hs==filtered==jd['models'] and hs and len(evidence)==len(set(evidence)) and json.loads(family['evidence'])==evidence and jd['source']==original and jobrow['stage']=='DONE','LIFETIME_FAMILY_AND_ORIGINAL_SOURCE')
   if rev==3:ck(jd['v_clarification'] and not jd['subset_budget_exhaustive'] and jd['total_nonempty']==0,'CLARIFICATION_DOES_NOT_CLAIM_NEW_SUBSETS')
   fresh_grid=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(jobrow['id'],)));carried_grid=[dict(r) for r in c.execute('SELECT * FROM c74_reused_checks WHERE job=? ORDER BY coord',(jobrow['id'],))];grid=fresh_grid+[c.execute('SELECT * FROM u_checks WHERE id=?',(json.loads(r['body'])['paid_id'],)).fetchone() for r in carried_grid];required={js(q) for q in points(schema,original['coord']) if g1(q,schema['g1']) and len({pred(h,q) for h in hs})==1}
   ck(required and required=={r['coord'] for r in grid},'COMPLETE_UNANIMOUS_GRID')
   for r in grid:ck(r['id'] in evidence and paid[r['id']]['coord']==r['coord'] and paid[r['id']]['mode']=='PROSPECTIVE_GRID_VALIDATION' and paid[r['id']]['label']==r['actual']==r['expected'] and {pred(h,json.loads(r['coord'])) for h in hs}=={r['actual']},'GRID_PHYSICAL_BIND')
   for cert in [r for r in certs if r['revision']==rev]:
    proof=json.loads(cert['proof']);box=json.loads(cert['box']);anchor=paid[cert['source']];scope=list(points(schema,box=box))
    ck(jd['validations'][cert['label']]=={'id':anchor['id'],'coord':json.loads(anchor['coord'])} and anchor['mode']=='PROSPECTIVE_VALIDATION' and anchor['id'] in evidence and anchor['label']==cert['label'] and json.loads(anchor['coord']) in scope and scope and all(g1(q,schema['g1']) and {pred(h,q) for h in hs}=={cert['label']} for q in scope),'EMPIRICAL_SCOPE_ANCHOR_CONSENSUS')
    expected={'kind':'SCHEMA_C74_PHYSICAL_AND_CARRIED_GRID_AUTHORITY','schema_sha':dg(schema),'parent_bindings':parent_bindings,'phase':1,'epoch':ready['TARGET']['epoch'],'revision':rev,'box':box,'label':cert['label'],'h_sha':dg(hs),'anchor_sha':anchor['receipt_sha'],'evidence_sha':dg([{'id':i,'receipt_sha':paid[i]['receipt_sha']} for i in evidence]),'grid_sha':dg([dict(r) for r in fresh_grid]),'reused_grid_sha':dg(carried_grid),'points':len(scope),'universal_equivalence_claim':False}
    ck(proof==expected,'INDEPENDENT_CURRENT_CERTIFICATE')
  cancelled=list(c.execute('SELECT * FROM u_cancelled'));out={r['id']:r for r in c.execute('SELECT * FROM l_outbox')};remote={r['id']:r for r in physical['TARGET'].execute('SELECT * FROM effects')};dispatch={r['id']:r for r in c.execute('SELECT * FROM u_dispatch')};receivers={r['id']:r for r in c.execute('SELECT * FROM receiver')}
  ck(len(cancelled)==4 and set(remote)==set(dispatch)==set(receivers) and set(out)==set(remote)|{r['id'] for r in cancelled},'EXACT_CANCELLED_AND_COMMITTED_PARTITION')
  for r in cancelled:
   o=out[r['id']];issue=c.execute('SELECT * FROM issues WHERE id=?',(r['id'],)).fetchone();ev=next(e for e in events if e['seq']==r['event_seq']);payload=json.loads(ev['payload'])
   ck(o['state']==issue['status']=='CANCELLED' and o['request_id']==r['request_id'] and o['revision']==issue['revision']==r['revision'] and dg(json.loads(o['payload']))==r['payload_sha'] and r['id'] not in dispatch and r['id'] not in remote,'CANCEL_ONLY_ACTUAL_UNSENT_INTENT')
   ck(r['id'] in payload['cancelled'] and r['physical_id'] in paid and paid_event[r['physical_id']]['seq']<ev['seq'],'CANCEL_PHYSICAL_CAUSE')
   ck(r['physical_id']==(payload.get('physical_id') or payload.get('paid_id')) and ev['op'] in ('V_FAMILY_REVOKED','U_BRANCH_REVOKED','X_CONTEXT_FENCED'),'CANCEL_EVENT_BIND')
  wrong=[]
  for ident,r in remote.items():
   o=out[ident];payload=json.loads(o['payload']);issue=c.execute('SELECT * FROM issues WHERE id=?',(ident,)).fetchone();src=paid[o['source_id']];cert=next(x for x in certs if x['id']==issue['certificate']);post=paid[o['request_id']+':POST'];ack=receivers[ident]
   ck(o['state']==issue['status']=='ACKED' and r['payload']==o['payload'] and dispatch[ident]['payload_sha']==dg(payload) and dispatch[ident]['revision']==issue['revision']==o['revision']==3,'EXACTLY_ONCE_PHYSICAL_DELIVERY')
   ck(payload['label']==src['label']==issue['label'] and payload['coord']==json.loads(issue['coord']) and payload['source_sha']==src['receipt_sha'] and payload['cert_sha']==dg(json.loads(cert['proof'])) and src['coord']!=issue['coord'],'CONCRETE_YCHILD_SOURCE')
   issued=next(e for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==ident);ck(not any(p['coord']==issue['coord'] and paid_event[p['id']]['seq']<issued['seq'] for p in paid.values()),'NONEXACT_UNPAID_AT_ADMISSION')
   ck(post['coord']==issue['coord'] and post['mode']=='AFTER_DURABLE_EFFECT' and post['label']==truth(payload['coord'],policy),'TRUE_POSTCHECK')
   expected=dg({'id':ident,'domain':'JOINT','revision':3,'epoch':issue['epoch'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate']});ck(ack['receipt_sha']==expected,'RETAINED_HISTORICAL_ACK')
   response=json.loads(o['response']);ck(response['status']=='COMMITTED' and response['lease_sha']==dg(payload['lease']),'REMOTE_RESPONSE_BIND')
   if post['label']!=payload['label']:wrong.append(o['request_id'])
  ck(any(json.loads(o['response']).get('reconciled') for o in out.values() if o['state']=='ACKED'),'REAL_REMOTE_COMMIT_RECONCILIATION')
  state={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')};ck(state['mode']=='SAFE_FALLBACK' and state['revision']==3 and not c.execute("SELECT 1 FROM l_inbox WHERE state NOT IN ('DONE','REJECTED')").fetchone(),'FINAL_SAFE_FALLBACK')
  if variant=='LATE_EMPTY':
   ck(wrong==['late/consumed'] and len(remote)==3,'LATE_WRONG_EFFECT_RECORDED_HONESTLY');last=jobs[-1];lastdata=json.loads(last['data']);late=paid['late/consumed:POST'];old=json.loads(families[3]['models'])
   ck(last['stage']=='OFF_FINAL' and lastdata['old_revision']==3 and lastdata['source']==original and lastdata['e2_id']==late['id'] and lastdata['later_elimination'] and not lastdata['models'] and lastdata['off_reason']=='EMPTY_SURVIVING_H_AFTER_LATE_OBSERVATION','LATE_TERMINAL_ORIGINAL_BIND')
   ck(old and all(pred(h,json.loads(late['coord']))!=late['label'] for h in old),'REAL_EMPTY_SURVIVING_FAMILY');ck(len(byop.get('71_TERMINAL_EMPTY',[]))==1 and c.execute('SELECT count(*) FROM u_terminal').fetchone()[0]==1,'ONE_TERMINAL_EMPTY')
   ck(not physical['TARGET'].execute('SELECT 1 FROM transitions').fetchone(),'NO_POLICY_OR_GENERATION_FLIP_FOR_LATE_FAILURE')
  else:
   ck(not wrong and len(remote)==2,'CONTEXT_NO_EXTRA_EFFECT');fences=list(c.execute('SELECT * FROM x_context_fences'));ck(len(fences)==1,'ONE_PHYSICAL_CONTEXT_FENCE');f=fences[0];body=json.loads(f['body']);p=paid[body['physical_id']];rec=json.loads(p['receipt'])['join_receipt'];mon=c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(body['ticket'],)).fetchone()
   ck(f['digest']==dg(body) and body['old_phase']==1 and body['new_phase']==2 and body['old_revision']==3 and body['same_label']==p['label']==mon['actual']==mon['expected'] and mon['state']=='PASS' and p['mode']=='GUARD_CANARY' and rec['phase']==2 and mon['receipt_sha']==p['receipt_sha'],'MATCHING_LABEL_CONTEXT_STILL_INVALIDATES')
   ck(len(body['cancelled'])==2 and families[3]['status']=='OFF' and json.loads(families[3]['models']),'NONEMPTY_H_OFF_FOR_CONTEXT');ck([tuple(r)[1:] for r in physical['TARGET'].execute('SELECT * FROM transitions')]==[(1,2)],'SINGLE_LIVE_GENERATION_CHANGE')
  for role in ('A','B'):ck(not physical[role].execute('SELECT 1 FROM transitions').fetchone(),'PREPARATION_CONTEXT_UNCHANGED')
  for i in range(2):
   r=c.execute('SELECT * FROM l_inbox WHERE id=?',('terminal/fallback/'+str(i),)).fetchone();ck(json.loads(r['result'])['mode']=='PHYSICAL_FALLBACK' and r['id'] not in out,'POST_TERMINAL_PHYSICAL_ROUTING')
  ck([list(r) for r in c.execute("SELECT * FROM family WHERE domain!='JOINT' ORDER BY domain")]==json.loads((work/'PARENTS_BEFORE.json').read_text()),'OTHER_CLASSES_UNCHANGED')
  faults=json.loads((work/'FAULT_EVIDENCE.json').read_text());ck(len(faults)==(12 if variant=='LATE_EMPTY' else 10) and all(f['returncode']==-9 for f in faults),'REAL_SIGKILLS');kills={f['pid'] for f in faults};boots=list(c.execute('SELECT * FROM c71_boots'))
  ck({b['pid'] for b in boots}=={r['pid'] for r in report['controller_runs']} and len(boots)==len(report['controller_runs']),'ALL_CURRENT_CONTROLLER_BOOTS')
  for boot in boots:ck(boot['state']==('OPEN' if boot['pid'] in kills else 'CLOSED') and boot['source_sha']==sha((code/'CONTROLLER_C71.py').read_bytes()),'CURRENT_BOOT_BUILD')
  inherited_boots=list(c.execute('SELECT * FROM c70_boots'));ck({b['pid'] for b in inherited_boots}=={b['pid'] for b in boots} and all(b['state']==('OPEN' if b['pid'] in kills else 'CLOSED') and b['source_sha']==sha((code/'CONTROLLER_SCHEMA_C70.py').read_bytes()) for b in inherited_boots),'INHERITED_BOOT_GUARD_RETAINED')
  for f in faults:ck(f['events_digest']==dg([list(e) for e in events[:f['events_count']]]),'CRASH_PREFIX_RETAINED')
  for point in ('DISPUTE_PAID_DURABLE',)+(('CONTEXT_BEFORE_FENCE',) if variant=='SAME_LABEL_CONTEXT' else ()):
   snapshot=db(work/('SNAPSHOT_'+point+'.sqlite'))
   try:
    ev=next(f for f in faults if f['where']==point);rows=list(snapshot.execute('SELECT * FROM events ORDER BY seq'));ck(len(rows)==ev['events_count'] and dg([list(r) for r in rows])==ev['events_digest'],'ACTUAL_PAUSED_SNAPSHOT_EVENT_PREFIX')
    ck(snapshot.execute('SELECT body FROM c70_original').fetchone()[0]==js(original) and snapshot.execute("SELECT count(*) FROM l_outbox WHERE state='INTENT'").fetchone()[0]==2,'ACTUAL_PAUSED_SNAPSHOT_SOURCE_PENDING')
   finally:snapshot.close()
  services=json.loads((work/'SERVICES_STARTED.json').read_text());ck(services['starts']==1 and len(set(services['pids']))==3,'SAME_LIVE_SERVICES')
  ck(report['source_sha256']==sha((code/'CONTROLLER_C71.py').read_bytes()) and report['family_sizes']==[len(before),len(after)] and report['private_rule_sha256']==dg(policy) and report['same_rule_throughout'] and report['final_mode']==state['mode'] and report['final_revision']==state['revision'] and report['retained_effects']==len(remote) and report['cancelled_pending']==len(cancelled) and report['real_sigkills']==len(faults),'REPORT_MATCHES_PHYSICAL_EVIDENCE')
  return {'status':'PASS_INDEPENDENT_C71_CONTINUOUS_SCHEMA','variant':variant,'family_sizes':[len(before),len(after)],'original_e1_sources':1,'delta_subsets':len(subsets),'cancelled_actual_pending':len(cancelled),'retained_effects':len(remote),'late_wrong_effects_detected':len(wrong),'real_sigkills':len(faults),'observed_context_fences':c.execute('SELECT count(*) FROM x_context_fences').fetchone()[0],'terminal_empty_h':variant=='LATE_EMPTY','physical_origins':{k:len(v) for k,v in origins.items()}}
 finally:
  c.close()
  for p in physical.values():p.close()

def run(work,code):
 work=Path(work);cases={name:audit_case(work/name,code) for name in ('LATE_EMPTY','SAME_LABEL_CONTEXT')}
 report={'status':'PASS_C76_INHERITED_LIFECYCLE','cases':cases,'scenarios':2,'real_sigkills':sum(x['real_sigkills'] for x in cases.values()),'cancelled_actual_pending':sum(x['cancelled_actual_pending'] for x in cases.values()),'retained_effects':sum(x['retained_effects'] for x in cases.values()),'late_wrong_effects_detected':sum(x['late_wrong_effects_detected'] for x in cases.values()),'limits':['SYNTHETIC_DECLARED_SCHEMAS_NOT_EXTERNAL_BENCHMARK','EMPIRICAL_CERTIFICATES_ALLOW_LATE_COUNTEREXAMPLES','EMPTY_SURVIVING_H_STOPS_WITHOUT_INVENTING_NEW_LANGUAGE','CONTEXT_CHANGE_STOPS_NO_AUTOMATIC_REBIND','PYTHON_GUARD_NOT_OS_ISOLATION','SINGLE_HOST_NO_COST_ADVANTAGE_CLAIM']}
 (work/'AUDIT_RESULT_PARENT_LIFECYCLE_C76.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in report.items() if k!='cases'}));return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--case',action='store_true');a=p.parse_args()
 if a.case:print(js(audit_case(a.work,a.code)))
 else:run(a.work,a.code)
