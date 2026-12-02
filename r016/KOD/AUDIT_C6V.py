"""Independent original-E1 and multi-H queue audit; inherited ACTIVE audit.
Does not import the current controller, generator or service implementation.
"""
from __future__ import annotations
import argparse,hashlib,hmac,itertools,json,sqlite3,collections,base64,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6M import truth as historical_truth,pred,fit
from AUDIT_C6K import models_old, synth

FIELDS=('graph.amount','sql.locked','sql.requested')

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6V_'+msg)
def rows(path):return [json.loads(x) for x in Path(path).read_text().splitlines()]
def valmac(key,rec):
 return hmac.compare_digest(hmac.new(key,js({k:v for k,v in rec.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),rec['mac'])
def mix(e1,e2,mask):
 x=json.loads(js(e1))
 for f in mask:
  d,k=f.split('.');x[d][k]=e2[d][k]
 return x

import math

def truth(q,phase,gl='ALLOW',sl='ALLOW'):
 if phase!=3:return historical_truth(q,phase,gl,sl)
 if gl!='ALLOW' or sl!='ALLOW' or q['graph']['amount']-q['sql']['requested']!=23:return 'DENY'
 return 'ALLOW' if q['graph']['credit']>=2*q['sql']['stock']-q['sql']['locked'] else 'DENY'

def extended(obs,fields):
 # Different enumeration: solve feasible threshold intervals across ALL paid
 # positives/negatives, rather than constructing cuts from individual pairs.
 result=[]
 data=[(q,y) for q,y in obs if q['graph']['amount']-q['sql']['requested']==23]
 for count in range(1,min(3,len(fields))+1):
  for fs in itertools.combinations(sorted(fields),count):
   for coeffs in itertools.product((-2,-1,1,2),repeat=count):
    if coeffs[0]<0 or math.gcd(*coeffs)>1:continue
    terms=[{'field':f,'coefficient':v} for f,v in zip(fs,coeffs)]
    positives=[];negatives=[]
    for q,y in data:
     v=sum(t['coefficient']*q[t['field'].split('.')[0]][t['field'].split('.')[1]] for t in terms)
     (positives if y=='ALLOW' else negatives).append(v)
    if not positives or not negatives:continue
    allowed=[]
    if min(positives)>max(negatives):allowed += [('>=',v) for v in range(max(negatives)+1,min(positives)+1)]
    if max(positives)<min(negatives):allowed += [('<=',v) for v in range(max(positives),min(negatives))]
    for op,cut in allowed:
     ident='L:'+','.join(str(t['coefficient'])+'*'+t['field'] for t in terms)+':'+op+':'+str(cut)
     h={'kind':'LINEAR_RELATION','id':ident,'terms':terms,'op':op,'threshold':cut,'bridge_offset':23}
     if fit([h],obs):result.append(h)
 return sorted(result,key=lambda h:h['id'])

def box_points(box):
 fields=[(d,k) for d in ('graph','sql') for k in sorted(box[d]) if k!='vip']
 for values in itertools.product(*(range(box[d][k][0],box[d][k][1]+1) for d,k in fields)):
  point={'graph':{'vip':True},'sql':{}}
  for (d,k),v in zip(fields,values):point[d][k]=v
  yield point

def choose_independent(c,models,observed):
 box={d:json.loads(c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{parent}:2:ALLOW',)).fetchone()[0]) for d,parent in [('graph','GRAPH'),('sql','SQL')]}
 seen={js(q) for q,y in observed};ranks=[]
 for q in box_points(box):
  if js(q) in seen or q['graph']['amount']-q['sql']['requested']!=23 or q['sql']['reserved']+q['sql']['locked']>q['sql']['stock']:continue
  yes=sum(pred(h,q)=='ALLOW' for h in models);no=len(models)-yes
  if not yes or not no:continue
  key=tuple(q[d][f] for d,f in [('graph','balance'),('graph','credit'),('graph','amount'),('sql','stock'),('sql','reserved'),('sql','locked'),('sql','requested')])
  ranks.append((-min(yes,no),-yes*no,key,q))
 return min(ranks)[3] if ranks else None

def audit_consensus(work,code,deep=True):
 work=Path(work);code=Path(code)
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids'];variant=scenario['variant'];phase=1;ck(variant=='CONSENSUS','CONSENSUS_SCENARIO')
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 rc=sqlite3.connect(work/'C6R_DOWNSTREAM.sqlite');rc.row_factory=sqlite3.Row
 gc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');gc.row_factory=sqlite3.Row
 sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
 try:
   ck(all(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' for db in (c,rc,gc,sc)),'DB_INTEGRITY')
   eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
   ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'ALL_EPOCHS_OFF')
   ck(eps['JOINT']['source_sha']==sha((code/'JOIN_SERVICE_C6T.py').read_bytes()),'SOURCE_PIN_JOIN')
   ck(eps['GRAPH']['source_sha']==sha((code/'SERVICE_C5H.py').read_bytes()) and eps['SQL']['source_sha']==sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'SOURCE_PIN_PARENTS')
   graph=rows(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');g_records=rows(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');g_wire=rows(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
   sql=rows(work/'LIVE_SQL/SQL_RECORDS.jsonl');sqlwire=rows(work/'LIVE_SQL/SQL_HTTP.jsonl')
   join=rows(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');joinwire=rows(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
   skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
   info=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(info['expired_key_hex'])
   ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and info['final_phase']==phase,'PHYSICAL_SESSION_EPOCH_PHASE1')
   protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
   # Recompute all physical GRAPH results with a distinct maximum-flow algorithm.
   for idx,r in enumerate(graph,1):
    q={k:r['request'][k] for k in ('balance','credit','amount','vip')}
    g=graph_from_spec(spec,q);flow=dinic(g) if deep else r['max_flow']
    truth_g='ALLOW' if q['vip'] and flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
    ck(r['receipt']==idx and r['final_label']==truth_g and r['max_flow']==flow and r['graph_sha256']==dg(g),'GRAPH_PHYSICAL_DINIC')
   covered=[i for r in g_records for i in range(r['wire_start'],r['wire_end']+1)]
   ck(sorted(covered)==list(range(1,len(g_wire)+1)),'S_NO_UNATTRIBUTED_GRAPH_WIRE')
   for i,w in enumerate(g_wire,1):
    ck(w['seq']==i and w['request_sha']==dg(w['payload']) and w['response_sha']==dg(w['response']) and json.loads(base64.b64decode(w['response_wire_b64']))==w['response'],'S_GRAPH_WIRE_BIND')
   recG={r['id']:r for r in g_records};recS={r['id']:r for r in sql};recJ={r['id']:r for r in join}
   ck(len(recG)==len(g_records) and len(recS)==len(sql) and len(recJ)==len(join),'UNIQUE_ORIGIN_REQUESTS')
   sr={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')};jr={r['request_id']:r for r in gc.execute('SELECT * FROM physical')}
   ck(len(sr)==len(sql) and len(jr)==len(join),'BACKEND_ORIGIN_ROW_COUNT')
   for rec in g_records:
    o=rec['origin_receipt'];ck(graph[o['receipt']-1]==o and o['final_label']==rec['label'] and all(o['request'][k]==rec['coord'][k] for k in rec['coord']),'GRAPH_SOURCE_BIND')
    suffix=g_wire[rec['wire_start']-1:rec['wire_end']]
    expected=['opaque_origin'] if rec['cp_stage']==3 else ['prepare','opaque_origin'] if rec['cp_stage']==2 else ['context','prepare','opaque_origin'] if rec['cp_stage']==1 else ['normalize','context','prepare','opaque_origin']
    ck([w['service'] for w in suffix]==expected,'GRAPH_CHECKPOINT_SUFFIX')
   for rec in sql:
    q=rec['coord'];o=rec['origin_receipt'];row=sr.get(rec['id'])
    expected='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
    ck(row and rec['label']==o['label']==row['decision']==expected and o['sql_row_id']==row['id'] and valmac(skey,o),'SQL_PHYSICAL_HMAC')
    suffix=[w['endpoint'] for w in sqlwire if w['request']['id']==rec['id']]
    exp=['/origin'] if rec['cp_stage']==3 else ['/prepare','/origin'] if rec['cp_stage']==2 else ['/normalize','/prepare','/origin']
    ck(suffix==exp,'SQL_CHECKPOINT_SUFFIX')
   for rec in join:
    o=rec['join_receipt'];q=rec['coord'];row=jr.get(rec['id']);gr=rec['graph_receipt'];sq=rec['sql_receipt']
    ck(recG.get(gr['id'])==gr and recS.get(sq['id'])==sq and gr['coord']==q['graph'] and sq['coord']==q['sql'],'JOIN_PARENT_PHYSICAL')
    ck(rec['graph_receipt_sha']==dg(gr) and rec['sql_receipt_sha']==dg(sq) and o['graph_receipt_sha']==dg(gr) and o['sql_receipt_sha']==dg(sq),'JOIN_PARENT_HASHES')
    allowed=truth(q,phase,gr['label'],sq['label'])
    ck(row and row['label']==o['label']==rec['label']==allowed and o['phase']==row['phase']==phase and row['coord']==js(q) and valmac(jkey,o) and valmac(jkey,o['lease']),'JOIN_PHYSICAL_HMAC_AND_PHASE')
    t=[w for w in joinwire if w['op']=='/join' and w['request']['id']==rec['id']]
    ck(len(t)==1 and t[0]['response']==o,'JOIN_WIRE')
   controls=[i for i,w in enumerate(joinwire) if w['op']=='/control/advance'];first_join=next(i for i,w in enumerate(joinwire) if w['op']=='/join')
   ck(len(controls)==phase and max(controls)<first_join,'FIXED_CONTRACT_BEFORE_ALL_JOIN_CALLS')
   # Trust authority only if bound to real source records and an immutable event ledger.
   events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
   byop=collections.defaultdict(list)
   for i,e in enumerate(events,1):
    ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN')
    byop[e['op']].append(e);prev=e['digest']
   paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
   for id,r in paid.items():
    expect=recG if r['domain']=='GRAPH' else recS if r['domain']=='SQL' else recJ
    rec=json.loads(r['receipt'])
    ck(expect.get(id)==rec and r['coord']==js(rec['coord']) and r['label']==rec['label'] and r['receipt_sha']==dg(rec),'PAID_AUTHORITY_BIND')
    ev=[e for e in byop['PAID'] if json.loads(e['payload']).get('id')==id]
    ck(len(ev)==1 and json.loads(ev[0]['payload'])=={'id':id,'coord':json.loads(r['coord']),'label':r['label'],'mode':r['mode'],'receipt_sha':r['receipt_sha']},'PAID_EVENT_BIND')
   k1=c.execute('SELECT * FROM p1_k1').fetchall();used=c.execute('SELECT * FROM p1_y1_consumption').fetchall()
   ck(len(k1)==1 and len(used)==2 and k1[0]['status']=='OFF','K1_LIFECYCLE')
   src=k1[0];source_id=config['source_id'];e1=json.loads(src['e1_state'])
   ck(source_id==ids['source'] and src['e1_id']==source_id and source_id in paid,'SOURCE_ID_BIND')
   ck(json.loads(src['g1'])=={'parent_components_must_be_qualified':True,'bridge_difference':23,'vip':True,'source_trace_id':source_id,'requires_specific_parent_epoch':True},'G1_DESCRIPTION')
   ck(src['e1_receipt']==paid[source_id]['receipt_sha'] and src['e1_state']==paid[source_id]['coord'] and src['y1']==paid[source_id]['label'],'E1_PHYSICAL_BIND')
   bindings=list(c.execute('SELECT * FROM r_original_e1'));ck(len(bindings)==1,'ORIGINAL_BINDING_COUNT')
   bound=json.loads(bindings[0]['body']);bridge=bound['bridge'];original=bridge['src'];source_receipt=json.loads(paid[source_id]['receipt'])
   ck(dg(bound)==bindings[0]['digest'] and bound['source_id']==source_id and bound['coord']==e1 and bound['y1']==src['y1'] and bound['receipt_sha']==src['e1_receipt'],'ORIGINAL_BINDING')
   ck(original['point']==e1 and original['graph']==source_receipt['graph_receipt'] and original['sql']==source_receipt['sql_receipt'],'ORIGINAL_COMPONENTS')
   gs=original['graph_source'];ss=original['sql_source'];catalog=original['graph_catalog']
   ck(gs['request']==original['graph']['request'] and gs['source_id']==gs['request']['request_id'],'ORIGINAL_GRAPH_REQUEST')
   ck(ss['source_id']==original['sql']['id'] and ss['q']==e1['sql'] and ss['prepared']['prepared_sha']==original['sql']['prepared_sha'],'ORIGINAL_SQL_STATE')
   ck(len(catalog)==3 and {cp['stage_index'] for cp in catalog}=={1,2,3},'ORIGINAL_CP_CATALOG')
   for cp in catalog:
    original_state=gs['states'][cp['stage_index']-1][1] if cp['stage_index']<3 else gs['prepared']
    ck(cp['request_id']==gs['source_id'] and cp['state']==original_state and cp['state_sha256']==dg(original_state),'ORIGINAL_CP_BYTES')
   eE1=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==source_id)
   ck(bound['source_event']==eE1['seq'],'ORIGINAL_SOURCE_EVENT')
   seals=byop['R_ORIGINAL_E1_SEALED'];ck(len(seals)==1 and eE1['seq']<seals[0]['seq'] and json.loads(seals[0]['payload'])=={'source_id':source_id,'binding_sha':dg(bound),'source_event':eE1['seq']},'ORIGINAL_SEAL_ORDER')
   physical_sources=[p for p in paid.values() if p['domain']=='JOINT' and p['mode']=='C6L_SOURCE']
   ck(len(physical_sources)==1 and physical_sources[0]['id']==source_id,'NO_REBUILT_SOURCE')
   old=[{'kind':'OLD_INTERVAL','offset':o,'width':w,'id':f'OLD_{o}_{w}'} for o in range(20,28) for w in (0,1)]
   init_obs=[(json.loads(paid[source_id+':seed']['coord']),paid[source_id+':seed']['label']),(e1,src['y1'])]
   left=fit(old,init_obs);ck(len(left)==2,'ORIGINAL_TWO_MODELS')
   downstream={r['op_id']:r for r in rc.execute('SELECT * FROM effects')}
   ck(set(downstream)=={ids['match'],ids['mismatch']},'TWO_REAL_ORIGINAL_CONSUMPTIONS')
   matching=[];mismatching=[]
   for u in used:
    point=json.loads(u['coord']);p=paid.get(u['reference_id']);effect=downstream.get(u['id'])
    ck(p and effect and u['source']==source_id and u['y1']==src['y1'] and p['coord']==u['coord'] and u['y2']==p['label'],'REFERENCE_BIND')
    ck(point!=e1 and point['graph']['amount']-point['sql']['requested']==23 and all(pred(h,point)==src['y1'] for h in left),'G1_SATISFIED')
    content={'op_id':effect['op_id'],'source':effect['source'],'source_receipt':effect['source_receipt'],'request':json.loads(effect['request']),'reused_y1':effect['reused_y1'],'downstream_output':json.loads(effect['downstream_output'])}
    ck(content['source']==source_id and content['source_receipt']==src['e1_receipt'] and effect['request']==u['coord'] and effect['reused_y1']==u['y1'],'REAL_DOWNSTREAM_SOURCE')
    ck(effect['committed_sha']==u['consumer_sha']==dg(content) and json.loads(u['receipt'])['effect']==content and json.loads(u['receipt'])['sha256']==dg(content),'REAL_DOWNSTREAM_RECEIPT')
    ck(content['downstream_output']=={'status':'ACCEPTED' if u['y1']=='ALLOW' else 'DECLINED','from':'MEMORIZED_Y1','unverified_reference_at_consume':True},'REAL_DOWNSTREAM_CONTENT')
    consumed=next(e for e in byop['R_Y1_CONSUMED'] if json.loads(e['payload'])['id']==u['id']);reference=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==u['reference_id'])
    v=json.loads(consumed['payload'])
    ck(seals[0]['seq']<consumed['seq']<reference['seq'] and v['paid_before']==v['paid_after'] and v['binding_sha']==dg(bound) and v['consumer_sha']==u['consumer_sha'],'ORIGINAL_E1_Y1_Y2_ORDER')
    ck(json.loads(p['receipt'])['join_receipt']['phase']==source_receipt['join_receipt']['phase']==phase,'SAME_CONTRACT')
    if u['y1']==u['y2']:matching.append(u);ck(u['stage']=='MATCHED','MATCH_STAGE')
    else:mismatching.append(u);ck(u['stage']=='REPAIR_STARTED','MISMATCH_STAGE')
   ck(len(matching)==len(mismatching)==1 and matching[0]['id']==ids['match'] and mismatching[0]['id']==ids['mismatch'],'MATCH_MISMATCH_BY_ANSWER')
   matchrow=c.execute('SELECT state,result FROM l_inbox WHERE id=?',(ids['match'],)).fetchone()
   ck(matchrow['state']=='DONE' and json.loads(matchrow['result'])=={'mode':'ORIGINAL_Y1_MATCHED','label':src['y1'],'source':source_id},'MATCH_RESULT')
   match_event=next(e for e in byop['R_REFERENCE_MATCHED'] if json.loads(e['payload'])['id']==ids['match'])
   mismatch_event=next(e for e in byop['R_REFERENCE_MISMATCH'] if json.loads(e['payload'])['id']==ids['mismatch'])
   ck(match_event['seq']<mismatch_event['seq'],'MATCH_PRECEDES_REPAIR')
   u=mismatching[0];e2=json.loads(u['coord'])
   quarant=next(e for e in byop['C6L_LOCAL_QUARANTINE'] if json.loads(e['payload'])['physical_id']==u['reference_id'])
   ck(mismatch_event['seq']<quarant['seq'],'CONTRADICTION_QUARANTINE_ORDER')
   outside_initial=c.execute('SELECT state,result FROM l_inbox WHERE id=?',(ids['outside'],)).fetchone()
   ck(outside_initial['state']=='DONE' and json.loads(outside_initial['result'])['mode']=='PHYSICAL_FALLBACK' and ids['outside'] not in downstream,'INITIAL_G1_FALLBACK')
   policy=c.execute('SELECT mode FROM v_policy WHERE id=1').fetchone();ck(policy and policy[0]=='CONSENSUS' and config['hypothesis_mode']=='CONSENSUS','PERSISTENT_CONSENSUS_POLICY')
   ck(len(byop['V_QUERY_POLICY_BOUND'])==1 and json.loads(byop['V_QUERY_POLICY_BOUND'][0]['payload'])=={'mode':'CONSENSUS'},'POLICY_BOUND_ONCE')
   repairs=list(c.execute('SELECT * FROM l_repairs ORDER BY rowid'));ck(len(repairs)==2 and all(r['stage']=='DONE' for r in repairs),'TWO_COMPLETED_REPAIRS')
   first=json.loads(repairs[0]['data']);second=json.loads(repairs[1]['data']);data=first
   ck(first['old_revision']==1 and first['source']=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and first['source_trials']==0,'ORIGINAL_SOURCE_FOR_INITIAL_REPAIR')
   sub=list(c.execute('SELECT * FROM l_subsets ORDER BY rowid'));fields=['graph.amount','sql.locked','sql.requested']
   ck(first['delta_fields']==fields and first['total_nonempty']==7 and first['subset_budget_exhaustive'] and not first['remaining'] and len(sub)==7 and all(r['job']==repairs[0]['id'] for r in sub),'SEVEN_ORIGINAL_SUBSETS')
   ck({tuple(json.loads(r['mask'])) for r in sub}=={m for n in range(1,4) for m in itertools.combinations(fields,n)},'SUBSET_MASK_COVERAGE')
   trials={r['paid_id']:json.loads(r['record']) for r in sub}
   for r in sub:ck(r['coord']==js(mix(e1,first['e2'],json.loads(r['mask'])))==paid[r['paid_id']]['coord'] and trials[r['paid_id']]['coord']==json.loads(r['coord']),'ORIGINAL_COMPLEMENT')
   ck(c.execute('SELECT count(*) FROM t_queries').fetchone()[0]==0 and not byop['T_QUERY_PLANNED'],'CONSENSUS_NO_FORCED_ACTIVE_QUERY')
   stored=list(c.execute('SELECT * FROM s_checkpoint_store'));ck(len(stored)==1,'STORE_COUNT')
   ck(stored[0]['source_id']==source_id and stored[0]['binding_sha']==dg(bound) and stored[0]['body']==js(catalog) and stored[0]['digest']==dg(catalog),'RETAINED_CP_BYTES')
   created=byop['S_CHECKPOINT_STORE_CREATED'];ck(len(created)==1 and json.loads(created[0]['payload'])=={'source_id':source_id,'binding_sha':dg(bound),'catalog_sha':dg(catalog)},'CHECKPOINT_STORE_SEAL')
   attempts={r['id']:r for r in c.execute('SELECT * FROM s_checkpoint_attempts')}
   graph_trial_ids={ident for ident,t in trials.items() if t['coord']['graph']!=e1['graph']}
   ck(set(attempts)==graph_trial_ids,'CHECKPOINT_ATTEMPT_SET')
   ck(not byop['S_CHECKPOINT_REFUSED'] and not byop['S_STORAGE_FIXTURE'],'NO_STORAGE_FIXTURE_OR_REFUSAL')
   for ident,t in trials.items():
    q=t['coord'];pr=paid.get(ident);ck(pr and pr['mode']=='DELTA_SUBSET' and pr['coord']==js(q) and t['label']==pr['label'],'TRIAL_PAID_BIND')
    gd=sorted(k for k in ('balance','credit','amount') if q['graph'][k]!=e1['graph'][k]);sd=sorted(k for k in ('stock','reserved','locked','requested') if q['sql'][k]!=e1['sql'][k])
    gstage=3 if gd==['amount'] else 2 if gd else 0;sstage=3 if sd==['requested'] else 2 if sd else 0
    ck(t['id']==ident and t['origin_mode']=='DELTA_SUBSET' and t['graph_fields']==gd and t['sql_fields']==sd and t['graph_stage']==gstage and t['sql_stage']==sstage,'TRIAL_FIELDS_LATEST_STAGE')
    receipt=recJ[ident]
    ck(t['graph_source_id']==receipt['graph_receipt']['id'] and t['sql_source_id']==receipt['sql_receipt']['id'] and t['graph_receipt_sha']==dg(receipt['graph_receipt']) and t['sql_receipt_sha']==dg(receipt['sql_receipt']) and t['join_receipt_sha']==dg(receipt['join_receipt']),'TRIAL_PHYSICAL_COMPONENTS')
    if not sd:ck(receipt['sql_receipt']==original['sql'],'UNCHANGED_SQL')
    else:ck(t['sql_selected']['request_id']==ss['source_id'] and t['sql_selected']['epoch']==eps['SQL']['epoch'],'SQL_SOURCE_CHECKPOINT')
    if not gd:ck(receipt['graph_receipt']==original['graph'],'UNCHANGED_GRAPH');continue
    a=attempts[ident];body=json.loads(a['body']);selection=body['selection'];result=json.loads(a['result']);prep=result['prepared'];gr=receipt['graph_receipt']
    env={'node_version':protocol['version'],'tenant_id':gs['tenant'],'execution_context':'flow:'+dg(spec),'side_effect_signature':protocol['side_effect_signature'],'numeric_ranges':{f:[0,10000] for f in ('balance','credit','amount')},'vip_domain':[True,True]}
    ck(body['id']==ident and body['coord']==q and body['source_id']==source_id and body['binding_sha']==dg(bound) and body['fields']==gd and a['digest']==dg(body) and a['state']=='GRAPH_DONE','ATTEMPT_BIND')
    ck(selection==t['graph_selected'] and selection['catalog']==catalog and selection['source']==gs['source_id'] and selection['required_fields']==gd and selection['envelope']==env and selection['error'] is None and selection['selected']==catalog[gstage-1]['checkpoint_id'],'LATEST_ORIGINAL_CHECKPOINT')
    legal={cp['checkpoint_id'] for cp in catalog if set(gd)<=set(cp['mutable_fields'])};candidates=selection['candidates']
    ck(len(candidates)==3 and [x['stage'] for x in candidates]==[3,2,1],'ALL_CANDIDATES')
    for cp,v in zip(reversed(catalog),candidates):ck(v['checkpoint_id']==cp['checkpoint_id'] and v['state_hash']==dg(cp['state']) and v['safe'] is True and bool(v['reasons'])==(cp['checkpoint_id'] not in legal),'CANDIDATE_LEGALITY')
    ck(prep['request']=={**gs['request'],**q['graph']} and prep['opaque_payload']==q['graph'] and all(prep[k]==env[k] for k in ('node_version','tenant_id','execution_context')),'DUAL_REBOUND')
    ck(prep['flow_graph']==graph_from_spec(spec,q['graph']) and prep['graph_sha256']==dg(prep['flow_graph']),'DERIVED_GRAPH')
    ck(gr['cp_stage']==gstage and gr['prepared_sha']==dg(prep) and result['graph_record_sha']==dg(gr) and result['label']==gr['label'],'GRAPH_RESULT_BIND')
    suffix=g_wire[gr['wire_start']-1:gr['wire_end']]
    ck(suffix[-1]['payload']=={'request':prep['request'],'opaque_payload':prep['opaque_payload'],'prepared':prep} and result['seqs']==list(range(gr['wire_start'],gr['wire_end']+1)) and body['before']['graph_wire']==gr['wire_start']-1,'ACTUAL_REBOUND_WIRE')
    selected=[e for e in byop['S_CHECKPOINT_SELECTED'] if json.loads(e['payload'])['id']==ident];ck(len(selected)==1,'SELECTION_EVENT_COUNT')
    ck(json.loads(selected[0]['payload'])=={'id':ident,'body_sha':dg(body),'selected':selection['selected'],'before':body['before']},'SELECTION_EVENT_BIND')
    pe=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==ident);ck(selected[0]['seq']<pe['seq'],'SELECT_BEFORE_PAID')
   def observations(refs):
    ck(all(i in paid for i in refs),'EVIDENCE_EXISTS');return [(json.loads(paid[i]['coord']),paid[i]['label']) for i in refs]
   pe={json.loads(e['payload'])['id']:e['seq'] for e in byop['PAID']}
   first_h=fit(synth(observations(first['evidence'][:2])),observations(first['evidence']))
   families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
   ck([r['revision'] for r in families]==[1,2,3] and [r['parent'] for r in families]==[None,1,2] and [r['status'] for r in families]==['OFF','OFF','ACTIVE'],'FAMILY_CAS_HISTORY')
   ck(len(first_h)==2 and first_h==first['models']==json.loads(families[1]['models']) and json.loads(families[1]['evidence'])==first['evidence'],'TWO_REAL_REMAINING_H')
   chosen=byop['V_CONSENSUS_SELECTED'];ck(len(chosen)==1 and json.loads(chosen[0]['payload'])=={'job':repairs[0]['id'],'count':2,'h_sha':dg(first_h),'subset_count':7},'CONSENSUS_SELECTION_BIND')
   ck(max(pe[r['paid_id']] for r in sub)<chosen[0]['seq'],'CONSENSUS_AFTER_ALL_SUBSETS')
   clarified=list(c.execute('SELECT * FROM v_clarifications'));ck(len(clarified)==1,'ONE_PHYSICAL_CLARIFICATION');cl=clarified[0]
   dispute=paid.get(cl['paid_id']);ck(dispute and cl['request_id']=='C6V:DISPUTE' and cl['paid_id']=='C6V:DISPUTE:FALLBACK' and dispute['mode']=='PAID_FALLBACK','DISPUTE_ACTUAL_ORIGIN')
   plans=list(c.execute('SELECT * FROM v_disputes'));ck(len(plans)==1 and tuple(plans[0])==(cl['request_id'],cl['paid_id'],2,dg(first_h),'APPLIED'),'DISPUTE_PLAN_RECOVERY_STATE')
   planned=byop['V_DISPUTE_PLANNED'];ck(len(planned)==1 and planned[0]['seq']<pe[cl['paid_id']] and json.loads(planned[0]['payload'])=={'request_id':cl['request_id'],'paid_id':cl['paid_id'],'revision':2,'h_sha':dg(first_h)},'DISPUTE_PLANNED_BEFORE_IO')
   q=json.loads(dispute['coord']);ck({pred(h,q) for h in first_h}=={'ALLOW','DENY'} and q['graph']['amount']-q['sql']['requested']==23,'REAL_H_DISAGREEMENT')
   winner=fit(first_h,[(q,dispute['label'])]);ck(len(winner)==1 and json.loads(cl['before_h'])==first_h and json.loads(cl['after_h'])==winner and cl['old_revision']==2,'PAID_DISAGREEMENT_FILTER')
   ck(second['v_clarification'] is True and second['old_revision']==2 and second['source']==first['source'] and second['evidence'][:len(first['evidence'])+1]==first['evidence']+[cl['paid_id']],'CLARIFICATION_CONTINUES_EXISTING_EVIDENCE')
   ck(second['models']==winner==json.loads(families[2]['models']) and json.loads(families[2]['evidence'])==second['evidence'] and fit(winner,observations(second['evidence']))==winner,'NEW_REVISION_FROM_PHYSICAL_ANSWER')
   pubs={json.loads(e['payload'])['rev']:e['seq'] for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT'}
   revoke=byop['V_FAMILY_REVOKED'];ck(len(revoke)==1 and cl['event_seq']==revoke[0]['seq'],'ONE_ATOMIC_OLD_BRANCH_REVOCATION');revoked=json.loads(revoke[0]['payload'])
   ck(revoked=={'paid_id':cl['paid_id'],'old_revision':2,'revoked':['C6D:JOINT:2:ALLOW','C6D:JOINT:2:DENY'],'cancelled':['C6V:PENDING:ALLOW','C6V:PENDING:DENY']},'REVOCATION_EXACT_BIND')
   ck(pe[cl['paid_id']]<revoke[0]['seq']<pubs[3] and not any(revoke[0]['seq']<e['seq']<pubs[3] for e in byop['CROSS_PENDING']),'REVOKE_BEFORE_NEW_AUTHORITY')
   reduction=byop['V_PAID_DISAGREEMENT_REDUCED'];ck(len(reduction)==1 and json.loads(reduction[0]['payload'])=={'job':repairs[1]['id'],'paid_id':cl['paid_id'],'before_h_sha':dg(first_h),'after_h_sha':dg(winner),'before_count':2,'after_count':1},'CLARIFICATION_EVENT')
   parents={d:json.loads(c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{n}:2:ALLOW',)).fetchone()[0]) for d,n in [('graph','GRAPH'),('sql','SQL')]}
   for repair,models in [(first,first_h),(second,winner)]:
    reference=repair['source']['coord'];grid=[]
    for point in box_points(parents):
     if any(point[d][k]!=reference[d][k] for d,k in [('graph','balance'),('graph','amount'),('sql','stock'),('sql','requested')]):continue
     if point['graph']['amount']-point['sql']['requested']==23 and len({pred(h,point) for h in models})==1:grid.append(point)
    checks=list(c.execute('SELECT * FROM u_checks WHERE job=?',(repair['tag'],)))
    ck({r['coord'] for r in checks}=={js(p) for p in grid},'FULL_UNANIMOUS_GRID_VALIDATED')
    for check in checks:
     point=json.loads(check['coord']);ck(json.loads(check['before_h'])==json.loads(check['after_h'])==models and check['expected']==check['actual']==paid[check['id']]['label'] and {pred(h,point) for h in models}=={check['expected']} and check['coord']==paid[check['id']]['coord'],'GRID_PAID_UNANIMITY')
    ck(all(pe[i]<pubs[repair['revision']] for i in repair['evidence']),'VALIDATE_BEFORE_ACTIVATION')
   ck(not c.execute('SELECT 1 FROM m_languages').fetchone(),'NO_UNNEEDED_GRAMMAR_CHANGE')
   certs={r['id']:r for r in c.execute("SELECT * FROM certificates WHERE domain='JOINT'")};ck(len(certs)==4 and all(r['status']=='REVOKED' for r in certs.values()),'CERTIFICATE_HISTORY')
   scope_points=0
   for crt in certs.values():
    models=first_h if crt['revision']==2 else winner;proof=json.loads(crt['proof']);box=json.loads(crt['box']);points=list(box_points(box));anchor=paid.get(crt['source'])
    ck(points and anchor and json.loads(anchor['coord']) in points and anchor['label']==crt['label'],'CONCRETE_STORED_RESULT')
    ck(all(point['graph']['amount']-point['sql']['requested']==23 and {pred(h,point) for h in models}=={crt['label']} and truth(point,1)==crt['label'] for point in points),'G1_AND_ALL_H_AND_PHYSICAL_SCOPE')
    ck(proof['box']==box and proof['h_sha']==dg(models) and proof['phase']==1 and proof['revision']==crt['revision'] and proof['anchor_sha']==anchor['receipt_sha'] and proof['points']==len(points),'CONSENSUS_PROOF_BIND');scope_points+=len(points)
   cancelled={r['id']:r for r in c.execute('SELECT * FROM u_cancelled')};effects={r['id']:r for r in c.execute("SELECT * FROM receiver WHERE domain='JOINT'")};remote={r['id']:r for r in gc.execute('SELECT * FROM receiver')}
   expected_effects={'C6V:R2:ALLOW','C6V:R2:DENY','C6V:R3:ALLOW','C6V:R3:DENY'}
   ck(set(effects)==set(remote)==expected_effects and set(cancelled)=={'C6V:PENDING:ALLOW','C6V:PENDING:DENY'},'FOUR_EFFECTS_TWO_ACTUAL_CANCELLATIONS')
   boxes={r['id']:r for r in c.execute('SELECT * FROM l_outbox')};issues={r['id']:r for r in c.execute("SELECT * FROM issues WHERE domain='JOINT'")};dispatch={r['id']:r for r in c.execute('SELECT * FROM u_dispatch')}
   ck(set(boxes)==set(issues)==expected_effects|set(cancelled) and set(dispatch)==expected_effects and 'C6V:DISPUTE' not in issues,'NO_REUSE_WHEN_H_DISAGREE')
   for ident,b in boxes.items():
    i=issues[ident];crt=certs[i['certificate']];payload=json.loads(b['payload']);source=paid[crt['source']]
    ck(b['revision']==i['revision']==crt['revision'] and b['source_id']==source['id'] and payload['id']==ident and payload['coord']==json.loads(i['coord']) and payload['label']==i['label']==crt['label']==source['label'] and payload['source_sha']==source['receipt_sha'] and payload['cert_sha']==dg(json.loads(crt['proof'])) and source['coord']!=i['coord'],'EXACT_SAVED_YCHILD_BIND')
    ck(valmac(jkey,payload['lease']) and payload['lease']['phase']==1,'REAL_LEASE_SAME_CONTRACT')
    issued=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==ident)
    ck(pubs[b['revision']]<issued,'CURRENT_REVISION_AT_ISSUE')
    if ident in cancelled:
     r=cancelled[ident];ck(i['status']==b['state']=='CANCELLED' and r['payload_sha']==dg(payload) and r['physical_id']==cl['paid_id'] and r['event_seq']==revoke[0]['seq'] and issued<pe[cl['paid_id']],'ACTUAL_CANCELLED_INTENT')
     ck(not any(w['op']=='/effect/commit' and w['request']['id']==ident for w in joinwire),'CANCELLED_NO_REMOTE_ATTEMPT')
     inbox=c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();returned=json.loads(inbox['result'])
     ck(inbox['state']=='DONE' and returned['mode']=='PHYSICAL_FALLBACK' and returned['label']==paid[ident+':FALLBACK']['label'] and pe[ident+':FALLBACK']>revoke[0]['seq'],'CANCELLED_REQUEST_PHYSICAL_RESPONSE')
    else:
     r=remote[ident];reply=json.loads(r['receipt']);ack=json.loads(b['response']);d=dispatch[ident]
     ck(i['status']==b['state']=='ACKED' and d['payload_sha']==dg(payload) and d['revision']==b['revision'] and issued<d['event_seq'],'DURABLE_DISPATCH_AUTHORITY')
     if b['revision']==2:ck(d['event_seq']<revoke[0]['seq'],'NO_OLD_SEND_AFTER_REVOCATION')
     ck(r['coord']==i['coord'] and r['label']==i['label'] and r['phase']==1 and valmac(jkey,reply) and all(reply[k]==payload[k] for k in ('id','coord','label','source_sha','cert_sha')) and reply['lease_sha']==dg(payload['lease']),'PHYSICAL_REMOTE_EFFECT')
     ck({k:v for k,v in ack.items() if k!='reconciled'}==reply and bool(ack.get('reconciled'))==(ident=='C6V:R3:ALLOW'),'RECONCILED_RECEIPT')
     sent=[w for w in joinwire if w['op']=='/effect/commit' and w['request']['id']==ident]
     ck(len(sent)==(2 if ident=='C6V:R3:ALLOW' else 1) and all(w['request']==payload for w in sent),'IDEMPOTENT_SEND_COUNT')
     acknowledgement=dg({'id':ident,'domain':'JOINT','revision':i['revision'],'epoch':i['epoch'],'label':i['label'],'coord':json.loads(i['coord']),'cert':i['certificate']})
     ck(effects[ident]['label']==i['label'] and effects[ident]['receipt_sha']==acknowledgement,'LOCAL_ACK_BIND')
     ackseq=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==ident);post=paid[ident+':POST']
     ck(ackseq<pe[post['id']] and post['label']==i['label'] and post['coord']==i['coord'],'POST_EFFECT_CONFIRMED')
   for name in ('PENDING_BEFORE_DISPUTE.sqlite','ATOMIC_CLARIFICATION.sqlite'):
    s=sqlite3.connect(work/'SNAPSHOTS'/name);s.row_factory=sqlite3.Row
    try:
     before=name.startswith('PENDING');ck(json.loads(s.execute("SELECT value FROM l_state WHERE key='mode'").fetchone()[0])==('READY' if before else 'REPAIR'),'SNAPSHOT_MODE')
     for ident in cancelled:
      ob=s.execute('SELECT * FROM l_outbox WHERE id=?',(ident,)).fetchone();issue=s.execute('SELECT * FROM issues WHERE id=?',(ident,)).fetchone()
      ck(ob and ob['state']==('INTENT' if before else 'CANCELLED') and issue['status']==('PENDING' if before else 'CANCELLED') and ob['payload']==boxes[ident]['payload'] and not s.execute('SELECT 1 FROM u_dispatch WHERE id=?',(ident,)).fetchone(),'REAL_PENDING_THEN_ATOMIC_CANCELLATION')
     ck(s.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==(2 if before else 0) and not s.execute("SELECT 1 FROM family WHERE domain='JOINT' AND revision=3").fetchone(),'OLD_PROOFS_REVOKED_BEFORE_NEW_REVISION')
     ck(bool(s.execute('SELECT 1 FROM paid WHERE id=?',(cl['paid_id'],)).fetchone()) is (not before),'DISPUTE_NOT_PREPAID')
    finally:s.close()
   faults=json.loads((work/'FAULTS_C6V.json').read_text());ck([f['where'] for f in faults]==['PENDING_DISAGREEMENT','DISPUTE_PAID_DURABLE','CLARIFICATION_DURABLE','REMOTE_COMMIT'] and all(f['returncode']==-9 for f in faults),'FOUR_REAL_SIGKILLS')
   s=sqlite3.connect(work/'SNAPSHOTS/PAID_BEFORE_CLARIFICATION.sqlite')
   try:
    planned_rows=s.execute('SELECT * FROM v_disputes').fetchall();paid_row=s.execute('SELECT label FROM paid WHERE id=?',(cl['paid_id'],)).fetchone();inbox_row=s.execute('SELECT state FROM l_inbox WHERE id=?',(cl['request_id'],)).fetchone()
    ck(len(planned_rows)==1 and planned_rows[0]==(cl['request_id'],cl['paid_id'],2,dg(first_h),'PLANNED') and s.execute('SELECT count(*) FROM v_clarifications').fetchone()[0]==0 and paid_row and paid_row[0]==dispute['label'] and inbox_row and inbox_row[0]=='DONE' and s.execute("SELECT count(*) FROM l_outbox WHERE state='INTENT'").fetchone()[0]==2,'DURABLE_PAID_BEFORE_CLARIFICATION')
   finally:s.close()
   for f in faults:ck(dg([list(e) for e in events[:f['marker']['events_count']]])==f['marker']['events_digest'],'FAULT_PREFIX_CONTINUITY')
   ck(json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'OTHER_CLASSES_PRESERVED')
   report=json.loads((work/'RUN_REPORT_C6V.json').read_text());ck(report['family_sizes']==[2,2,1] and report['cancelled_actual_pending']==2 and report['real_sigkills']==4 and report['fixed_contract_phase']==1,'REPORT_BIND')
   result={'status':'PASS_INDEPENDENT_C6V_MULTIH_QUEUE','family_sizes':[2,2,1],'consensus_effects_rev2':2,'cancelled_actual_pending':2,'disagreement_paid':1,'effects_rev3':2,'reconciled_effects':1,'real_sigkills':4,'delta_subsets':7,'scope_points':scope_points,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},'fixed_contract_throughout':True,'new_e1_sources_after_e2':0,'scope':'SAME_CONTROLLER_MULTI_H_QUEUE_BOUNDED_NOT_FULL_P1'}
   (work/'AUDIT_RESULT_C6V.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result
 finally:c.close();rc.close();gc.close();sc.close()

def audit(work,code):
 from AUDIT_C6U import audit as audit_active
 work=Path(work);active=audit_active(work/'ACTIVE',code);consensus=audit_consensus(work/'CONSENSUS',code)
 c=sqlite3.connect(work/'ACTIVE/MACHINE.sqlite')
 try:ck(c.execute('SELECT mode FROM v_policy WHERE id=1').fetchone()[0]=='ACTIVE','ACTIVE_POLICY_EXECUTED_IN_NEW_CONTROLLER')
 finally:c.close()
 result={'status':'PASS_INDEPENDENT_C6V_BOTH_POLICIES','active':active,'consensus':consensus,'real_sigkills':8,'actual_pending_cancelled':4,'physical_ychild_effects':8,'terminal_empty_h_in_active':True,'same_controller_source':sha((Path(code)/'CONTROLLER_C6V.py').read_bytes()),'scope':'ONE_CONTROLLER_TWO_DECLARED_POLICIES_SEPARATE_SCENARIOS_NOT_FULL_P1'}
 (work/'AUDIT_SUITE_C6V.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--consensus-only',action='store_true');a=p.parse_args();(audit_consensus if a.consensus_only else audit)(a.work,a.code)
