"""Independent measurement audit. No engine, schema, learner, or service imports.
Checks full physical cost and every returned label against post-run private truth.
Incorrect empirical effects are measured outcomes, never silently discarded.
"""
import argparse,collections,hashlib,hmac,json,math,sqlite3
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def read(p):return json.loads(Path(p).read_text())
def ck(v,s):
 if not v:raise AssertionError('AUDIT_C72_'+s)
def db(p):
 ck(Path(p).is_file(),'DATABASE_MISSING');c=sqlite3.connect(Path(p).resolve().as_uri()+'?mode=ro',uri=True);c.row_factory=sqlite3.Row;ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE');return c
def get(q,p):
 for n in p.split('.'):q=q[n]
 return q
def truth(q,p):return 'ALLOW' if sum(get(q,t['field'])*t['coefficient'] for t in p['g1']['terms'])==p['g1']['value'] and all(get(q,t['field'])!=t['value'] for t in p.get('exclude',[])) and sum(get(q,t['field'])*t['coefficient'] for t in p['terms'])>=p['threshold'] else 'DENY'
def encoded(q,fields,roles=('A','B')):return {e['path']:get(q,e['path'])*e['multiplier']+e['offset'] for e in fields if e['role'] in roles}
def audit_arm(work,code,w,arm):
 work=Path(work);code=Path(code);report=read(work/'RUN_C72.json');contract=read(work/'PUBLIC_CONTRACT.json');wanted=read_json_copy(w['contract'])
 if arm=='P1_RESTRICTED':wanted['max_linear_terms']=1
 ck(contract==wanted,'IDENTICAL_CONTRACT_EXCEPT_DECLARED_ABLATION');schema=contract['schema'];fields=schema['fields'];policy=w['private_policy'];requests=w['requests']
 ck(report['world']==w['id'] and report['arm']==arm and report['request_stream_sha256']==dg(requests) and report['requested_requests']==len(requests),'STREAM_REPORT_BIND')
 ck(report['engine_sha256']==sha((code/'CONTROLLER_C71.py').read_bytes()) and report['services_started_once'] and len(set(report['service_pids']))==3,'ENGINE_REPORT_BIND')
 runs=report['runs'];submitted=report['submitted_requests'];rr=[r for r in runs if r['tag'].startswith('REQUEST_')];ck(len(rr)==submitted and [r['tag'] for r in rr]==['REQUEST_'+str(i) for i in range(submitted)] and submitted<=len(requests),'REQUEST_RUN_SET')
 ck(all(math.isfinite(r[k]) and r[k]>=0 for r in runs for k in ('wall_seconds','cpu_seconds')),'RUN_TIMING')
 ck(abs(sum(r['cpu_seconds'] for r in runs)-report['client_cpu_seconds'])<.001 and report['total_children_cpu_seconds']>=report['client_cpu_seconds'] and report['total_wall_seconds']>=sum(r['wall_seconds'] for r in runs),'TOTAL_TIMING')
 if report['status']=='COMPLETE':ck(report['failure'] is None and submitted==len(requests) and all(r['returncode']==0 for r in runs),'COMPLETE_ALL_REQUESTS')
 else:ck(report['status']=='ENGINE_FAILURE_RECORDED' and report['failure'] and any(r['returncode']!=0 for r in runs),'FAILURE_HONESTLY_RECORDED')
 ck({p.name for p in (work/'INPUTS').glob('*.json')}=={str(i)+'.json' for i in range(submitted)},'INPUT_FILE_SET')
 for i in range(submitted):ck(read(work/'INPUTS'/(str(i)+'.json'))==requests[i],'EXACT_INPUT_STREAM')
 origins={};wire={};remote={};config={};ready={};modes={};http={};failed=0;replays=0
 for role in ('A','B','TARGET'):
  config[role]=read(work/'PRIVATE'/(role+'.json'));ready[role]=read(work/('LIVE_'+role)/'READY.json');cfg=config[role];ck(cfg['role']==role and cfg['schema']==schema,'PRIVATE_SCHEMA_BIND')
  if role=='TARGET':ck(cfg['policy']==policy and cfg['upstream_keys']=={r:config[r]['key'] for r in ('A','B')},'PRIVATE_POLICY_BIND')
  c=db(work/('LIVE_'+role)/'PHYSICAL.sqlite')
  try:
   origins[role]={r['id']:dict(r) for r in c.execute('SELECT * FROM origins ORDER BY seq')};wire[role]=[dict(r) for r in c.execute('SELECT * FROM wire ORDER BY seq')];remote[role]=[dict(r) for r in c.execute('SELECT * FROM effects')]
   ck(c.execute('SELECT count(*) FROM transitions').fetchone()[0]==0,'STATIC_GENERATION')
  finally:c.close()
  modes[role]=dict(sorted(collections.Counter(json.loads(r['request'])['mode'] for r in origins[role].values()).items()));http[role]=dict(sorted(collections.Counter(r['path'] for r in wire[role]).items()));failed+=sum(r['status']!=200 for r in wire[role])
  seen=set()
  for row in wire[role]:
   b=json.loads(row['body']);reply=json.loads(row['reply']);path=row['path']
   ck(path in ('/origin','/status','/commit'),'WIRE_KNOWN_COST')
   if row['status']!=200:continue
   if path=='/origin':
    ck(b['id'] in origins[role],'WIRE_ORIGIN_EXISTS');o=origins[role][b['id']];ck(json.loads(o['request'])==b and json.loads(o['receipt'])==reply,'WIRE_ORIGIN_EXACT');replays+=b['id'] in seen;seen.add(b['id'])
   elif path=='/status':ck(reply=={'role':role,'epoch':ready[role]['epoch'],'version':1,'context':schema['context'],'schema_sha':dg(schema)},'STATUS_GENERATION')
   else:ck(role=='TARGET' and any(json.loads(e['payload'])==b for e in remote[role]),'COMMIT_WIRE_PHYSICAL_EFFECT')
  ck(seen==set(origins[role]),'ALL_ORIGINS_COUNTED')
  for ident,row in origins[role].items():
   b=json.loads(row['request']);r=json.loads(row['receipt']);unsigned={k:v for k,v in r.items() if k!='signature'};q=b['coord']
   ck(row['request_sha']==dg(b) and r['signature']==hmac.new(cfg['key'].encode(),js(unsigned).encode(),hashlib.sha256).hexdigest(),'SIGNED_PHYSICAL_RECEIPT')
   ck(ident==b['id']==r['id'] and r['coord']==q and r['mode']==b['mode'] and r['role']==role and r['epoch']==ready[role]['epoch'] and r['version']==1 and r['schema_sha']==dg(schema),'ORIGIN_BINDING')
   ck(all(type(get(q,e['path'])) is int and get(q,e['path']) in e['values'] for e in fields),'DECLARED_DOMAIN')
   if role!='TARGET':
    ck(r['label']=='ALLOW' and r['prepared']==encoded(q,fields,(role,)),'PREPARED_VALUES')
    if role=='B':ck(b['prior_prepared']==encoded(q,fields,('A',)),'PREPARED_A_INPUT')
   else:
    ck(b['prepared']==encoded(q,fields) and r['prepared_sha']==dg(b['prepared']) and r['label']==truth(q,policy),'INDEPENDENT_TARGET_RULE')
    for up,signed in b.get('upstream',{}).items():ck(signed==json.loads(origins[up][signed['id']]['receipt']) and signed['coord']==q,'PHYSICAL_UPSTREAM_RECEIPT')
 effects=[];initial=[];results=[];state={};paid_modes={};exact_hits=0;events_count=0
 for e in remote['TARGET']:
  b=json.loads(e['payload']);r=json.loads(e['receipt']);lease=b['lease'];ck(lease==json.loads(origins['TARGET'][lease['paid_id']]['receipt'])['lease'],'EFFECT_LEASE');ck(r=={**{k:b[k] for k in ('id','coord','label','cert_sha','source_sha')},'status':'COMMITTED','lease_sha':dg(lease),'phase':1,'reconciled':False},'EFFECT_RECEIPT');effects.append({'id':b['id'],'label':b['label'],'truth':truth(b['coord'],policy)})
 if arm.startswith('P1'):
  c=db(work/'MACHINE.sqlite')
  try:
   prev='0'*64
   for e in c.execute('SELECT * FROM events ORDER BY seq'):
    ck(e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN');prev=e['digest'];events_count+=1
   calls={r['id']:r for r in c.execute('SELECT * FROM c70_calls')};paid={r['id']:r for r in c.execute("SELECT * FROM paid WHERE domain='JOINT'")};ck(set(paid)<=set(calls)<=set(origins['TARGET']),'PAID_CALLS_PHYSICAL_SUBSET')
   if report['status']=='COMPLETE':ck(set(paid)==set(calls)==set(origins['TARGET']),'ALL_PAID_COST_COUNTED')
   for ident,p in paid.items():
    rec=json.loads(p['receipt']);physical=json.loads(origins['TARGET'][ident]['receipt']);ck(p['receipt_sha']==dg(rec) and rec['join_receipt']==physical and p['label']==physical['label'] and p['coord']==js(physical['coord']) and p['mode']==physical['mode'],'PAID_RECEIPT_BIND');ck(calls[ident]['digest']==dg(json.loads(calls[ident]['body'])) and json.loads(calls[ident]['body'])==json.loads(origins['TARGET'][ident]['request']),'PAID_PLAN')
   paid_modes=dict(collections.Counter(p['mode'] for p in paid.values()));state={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')};inbox={r['id']:r for r in c.execute('SELECT * FROM l_inbox')};ck(set(inbox)=={i['id'] for i in requests[:submitted]},'INBOX_SUBMITTED_SET')
   for item in requests[:submitted]:
    row=inbox[item['id']];ck(json.loads(row['coord'])==item['coord'],'INBOX_COORD')
    if row['state']=='DONE':
     r=json.loads(row['result']);results.append({'id':item['id'],'label':r['label'],'truth':truth(item['coord'],policy),'mode':r['mode']})
     if r['mode']=='PHYSICAL_FALLBACK':ck(r['physical_id'] in paid and paid[r['physical_id']]['label']==r['label'] and json.loads(paid[r['physical_id']]['coord'])==item['coord'],'FALLBACK_RESULT')
     elif r['mode']=='YCHILD_REUSE':ck(any(e['id']==r['effect_id']==item['id'] and e['label']==r['label'] for e in effects),'REUSE_RESULT')
     else:ck(r['mode']=='ORIGINAL_Y1_MATCHED','KNOWN_RESULT_MODE')
   if report['status']=='COMPLETE':ck(len(results)==submitted,'COMPLETE_INBOX_DONE')
   ic=db(work/'INITIAL_DOWNSTREAM.sqlite')
   try:
    saved={r['op_id']:r for r in ic.execute('SELECT * FROM effects')}
    for r in c.execute('SELECT * FROM c70_initial'):
     e=json.loads(r['receipt']);b=e['effect'];ck(e['sha256']==dg(b)==saved[r['id']]['committed_sha'] and saved[r['id']]['request']==r['coord'] and b['request']==json.loads(r['coord']),'INITIAL_COMMITTED_EFFECT');initial.append({'id':r['id'],'label':b['reused_y1'],'truth':truth(b['request'],policy)})
   finally:ic.close()
   late=[json.loads(r['body']) for r in c.execute("SELECT * FROM l_decisions WHERE kind='POST_RESULT'")];late_wrong=sum(not r['match'] for r in late)
   for e in effects:
    if e['label']!=e['truth']:ck(any(r['id']==e['id'] and r['label']==e['truth'] and not r['match'] for r in late) or report['status']!='COMPLETE','LATE_WRONG_EFFECT_DETECTION')
  finally:c.close()
 else:
  c=db(work/'BASELINE.sqlite')
  try:
   rows=list(c.execute('SELECT * FROM requests ORDER BY rowid'));ck(len(rows)==submitted and not effects,'BASELINE_RESULT_SET');seen={}
   for item,r in zip(requests,rows):
    q=item['coord'];rec=json.loads(r['receipt']);ck(r['id']==item['id'] and json.loads(r['coord'])==q==rec['coord'] and rec==json.loads(origins['TARGET'][r['source']]['receipt']) and r['label']==rec['label']==truth(q,policy),'BASELINE_ACTUAL_LABEL')
    generation={role:{'role':role,'epoch':ready[role]['epoch'],'version':1,'context':schema['context'],'schema_sha':dg(schema)} for role in ready} if arm=='EXACT' else {};ck(json.loads(r['generation'])==generation,'BASELINE_GENERATION_BIND')
    if r['mode']=='EXACT_HIT':ck(arm=='EXACT' and js(q) in seen and r['source']==seen[js(q)] and r['id'] not in origins['TARGET'],'CACHE_HIT_VALID');exact_hits+=1
    else:ck(r['mode']=='FULL' and r['source']==r['id'],'BASELINE_FULL_BIND');seen[js(q)]=r['id']
    results.append({'id':r['id'],'label':r['label'],'truth':truth(q,policy),'mode':r['mode']})
   expected=submitted if arm=='FULL' else len({js(x['coord']) for x in requests[:submitted]});ck(all(len(origins[r])==expected for r in ready),'BASELINE_PHYSICAL_COUNTS')
   if arm=='EXACT':ck(all(http[r].get('/status',0)==submitted for r in ready),'EXACT_CACHE_CHECKS_COUNTED')
  finally:c.close()
  late_wrong=0
 return {'world':w['id'],'arm':arm,'status':report['status'],'failure':report['failure'],'requested':len(requests),'submitted':submitted,'completed':len(results),'wrong_returned_labels':sum(r['label']!=r['truth'] for r in results),'result_modes':dict(collections.Counter(r['mode'] for r in results)),'initial_committed_effects':len(initial),'initial_wrong_effects':sum(r['label']!=r['truth'] for r in initial),'later_committed_effects':len(effects),'later_wrong_effects':sum(r['label']!=r['truth'] for r in effects),'late_errors_detected':late_wrong,'exact_hits':exact_hits,'physical_origins':{r:len(o) for r,o in origins.items()},'target_origins':len(origins['TARGET']),'origin_modes':modes,'paid_modes':paid_modes,'http_by_role_path':http,'all_http_calls':sum(sum(v.values()) for v in http.values()),'failed_http_calls':failed,'idempotent_origin_repeats':replays,'event_chain':events_count,'final_mode':state.get('mode'),'final_revision':state.get('revision'),'total_wall_seconds':report['total_wall_seconds'],'setup_wall_seconds':report['setup_wall_seconds'],'client_cpu_seconds':report['client_cpu_seconds'],'total_children_cpu_seconds':report['total_children_cpu_seconds'],'returned_results':results}
def read_json_copy(x):return json.loads(js(x))
def audit(work,code):
 work=Path(work);code=Path(code);challenge=read(work/'CHALLENGE_C72.json');ck(challenge==read(code/'CHALLENGE_C72.json'),'FROZEN_CHALLENGE');freeze=read(code/'ENGINE_FREEZE_C72.json');ck(challenge['freeze_sha256']==sha((code/'ENGINE_FREEZE_C72.json').read_bytes()) and all(sha((code/n).read_bytes())==h for n,h in freeze['engine_sha256'].items()),'ENGINE_FREEZE_495');ck(len(freeze['engine_sha256'])==495 and freeze['engine_changes']==0 and challenge['generator_sha256']==sha((code/'GENERATE_C72.py').read_bytes()),'FROZEN_GENERATOR');ck(challenge['screened_worlds']==0 and challenge['external_private_benchmark'] is False,'HONEST_GENERATED_SCOPE')
 rows=[audit_arm(work/w['id']/a,code,w,a) for w in challenge['worlds'] for a in challenge['arms']];totals={}
 for a in challenge['arms']:
  ar=[r for r in rows if r['arm']==a];keys=['requested','submitted','completed','wrong_returned_labels','initial_committed_effects','initial_wrong_effects','later_committed_effects','later_wrong_effects','late_errors_detected','exact_hits','target_origins','all_http_calls','failed_http_calls','total_wall_seconds','total_children_cpu_seconds'];totals[a]={k:sum(r[k] for r in ar) for k in keys};totals[a]['complete_arms']=sum(r['status']=='COMPLETE' for r in ar)
 return {'status':'PASS_C72_INDEPENDENT_MEASUREMENT_NOT_COST_ADVANTAGE','host':read(work/challenge['worlds'][0]['id']/challenge['arms'][0]/'RUN_C72.json')['host'],'engine_files_unchanged':495,'worlds':len(challenge['worlds']),'arms':len(rows),'totals':totals,'rows':rows,'limits':['GENERATED_PUBLIC_LINEAR_TASKS_NOT_EXTERNAL_PRIVATE_BENCHMARK','FOUR_WORLDS_ONE_SEED_NO_STATISTICAL_GENERALIZATION','LABEL_BASELINES_DO_NOT_IMPLEMENT_P1_DURABLE_EFFECT_PROTOCOL','ALL_SETUP_DIAGNOSIS_VALIDATION_MONITOR_POST_AND_FALLBACK_COUNTED','LOCAL_ARITHMETIC_SERVICES_SINGLE_HOST_PYTHON_GUARD_NOT_OS_ISOLATION','LOCAL_TIMING_INCLUDES_PROCESS_STARTUP_NO_REPEATED_LATENCY_BENCHMARK','EMPIRICAL_ERRORS_RETAINED_AND_MEASURED','NO_NEW_SIGKILL_REGRESSION_IN_MEASUREMENT_STAGE']}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--verify-summary',action='store_true');a=p.parse_args();r=audit(a.work,a.code);out=Path(a.work)/'AUDIT_RESULT_C72.json'
 if a.verify_summary:ck(read(out)==r,'SUMMARY_RECOMPUTATION')
 else:out.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
 print(js({k:v for k,v in r.items() if k!='rows'}))
