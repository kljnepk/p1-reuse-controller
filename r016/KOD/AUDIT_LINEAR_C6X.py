"""Independent original-E1, physical checkpoint-query and three-coordinate audit. No C6T controller, generator or service import; independent signed-linear enumeration."""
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
 if not v:raise AssertionError('AUDIT_C6X_LINEAR_'+msg)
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

def audit_case(work,code,deep=True):
 work=Path(work);code=Path(code)
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids'];variant=scenario['variant'];phase=1 if variant=='ACTIVE' else 3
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
   # Complete physical Delta coverage with preserved original E1 complement.
   rs=list(c.execute('SELECT * FROM l_repairs'));ck(len(rs)==1 and rs[0]['stage']=='DONE','ONE_REPAIR_DONE')
   data=json.loads(rs[0]['data']);sub=list(c.execute('SELECT * FROM l_subsets ORDER BY rowid'))
   fields=[d+'.'+f for d,f in [('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved')] if e1[d][f]!=e2[d][f]]
   ck(fields==(['graph.amount','sql.locked','sql.requested'] if variant=='ACTIVE' else ['graph.credit','sql.locked','sql.stock']) and data['delta_fields']==fields and data['total_nonempty']==7 and data['subset_budget_exhaustive'] and len(sub)==7 and not data['remaining'],'SEVEN_SUBSETS')
   ck(data['source']=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and data['source_trials']==0,'ORIGINAL_REPAIR_SOURCE')
   be=byop['R_REPAIR_BOUND_TO_ORIGINAL_E1'];ck(len(be)==1 and json.loads(be[0]['payload'])=={'job':rs[0]['id'],'source_id':source_id,'binding_sha':dg(bound),'new_source_calls':0},'ORIGINAL_REPAIR_BIND_EVENT')
   masks={tuple(x) for n in range(1,4) for x in itertools.combinations(fields,n)}
   ck({tuple(json.loads(r['mask'])) for r in sub}==masks,'SUBSET_COVERAGE')
   queries=list(c.execute('SELECT * FROM t_queries ORDER BY rowid'))
   ck(len(queries)==(1 if variant=='ACTIVE' else 0),'ACTIVE_QUERY_COUNT')
   trials={r['paid_id']:json.loads(r['record']) for r in sub}
   for row in sub:ck(json.loads(row['coord'])==mix(e1,e2,json.loads(row['mask']))==trials[row['paid_id']]['coord'],'SUBSET_ORIGINAL_COMPLEMENT')
   trials.update({r['id']:json.loads(r['record']) for r in queries})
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
   # Reconstruct H from physical observations, without importing the learner.
   def observations(ids):return [(json.loads(paid[i]['coord']),paid[i]['label']) for i in ids]
   initial=data['evidence'][:2];ck(initial==[u['reference_id'],source_id],'FIRST_CONTRAST')
   synthesized=synth(observations(initial));ck(synthesized,'INITIAL_FINITE_SYNTHESIS')
   all_subset_ids=[r['paid_id'] for r in sub]
   if variant=='THREE_COORD':
    ck(data.get('expanded') is True and data['legacy_empty_evidence'] and not fit(synthesized,observations(data['legacy_empty_evidence'])),'LEGACY_FAMILY_FALSIFIED')
    rebuilt=extended(observations(data['legacy_empty_evidence']),fields)
    ck(rebuilt==data['expanded_initial_models'] and data['expanded_derivation']['fields']==sorted(fields) and data['expanded_derivation']['threshold_source']=='OPPOSITE_PAID_VALUES' and data['expanded_derivation']['coefficient_vocabulary']==[-2,-1,1,2],'INDEPENDENT_LINEAR_CONSTRUCTION')
    languages=list(c.execute('SELECT * FROM m_languages'));ck(len(languages)==1 and languages[0]['state']=='RECOVERED' and json.loads(languages[0]['models'])==rebuilt and json.loads(languages[0]['evidence'])==data['legacy_empty_evidence'],'LANGUAGE_RECORD')
    h=fit(rebuilt,observations(initial+all_subset_ids))
   else:
    ck(not data.get('expanded') and c.execute('SELECT count(*) FROM m_languages').fetchone()[0]==0,'NO_UNNEEDED_LANGUAGE_EXPANSION')
    h=fit(synthesized,observations(initial+all_subset_ids));ck(len(h)==2,'TWO_SURVIVORS_AFTER_SUBSETS')
   before_queries=list(h)
   expected_evidence=initial+all_subset_ids
   for query in queries:
    ident=query['id'];point=json.loads(query['coord']);before=json.loads(query['before_h']);after=json.loads(query['after_h'])
    ck(query['state']=='DONE' and query['job']==rs[0]['id'] and before==h and json.loads(query['evidence_before'])==expected_evidence,'ACTIVE_H_BEFORE')
    chosen=choose_independent(c,before,observations(expected_evidence));ck(chosen is not None and point==chosen,'ACTIVE_SELECTED_BY_DISAGREEMENT')
    ck(len({pred(x,point) for x in before})==2 and js(point) not in {paid[i]['coord'] for i in expected_evidence},'NOVEL_DISAGREEMENT_POINT')
    ck(query['label']==paid[ident]['label'] and after==fit(before,[(point,query['label'])]) and 0<len(after)<len(before),'ACTIVE_ELIMINATION_FROM_PAID_ANSWER')
    pl=[e for e in byop['T_QUERY_PLANNED'] if json.loads(e['payload'])['id']==ident];done=[e for e in byop['T_QUERY_RESOLVED'] if json.loads(e['payload'])['id']==ident];ck(len(pl)==len(done)==1,'ACTIVE_EVENT_COUNTS')
    ck(json.loads(pl[0]['payload'])=={'id':ident,'job':rs[0]['id'],'coord':point,'h_sha':dg(before),'evidence':expected_evidence,'predictions':[pred(x,point) for x in before],'subset_count':7},'ACTIVE_PLANNED_EVENT')
    ck(json.loads(done[0]['payload'])=={'id':ident,'answer':query['label'],'before_h_sha':dg(before),'after_h_sha':dg(after),'before_count':len(before),'after_count':len(after),'record_sha':dg(json.loads(query['record']))},'ACTIVE_RESOLVED_EVENT')
    payment=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==ident)
    last_subset=max(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id'] in all_subset_ids)
    ck(last_subset<pl[0]['seq']<payment['seq']<done[0]['seq'],'ACTIVE_AFTER_SUBSETS_BEFORE_FILTER')
    expected_evidence.append(ident);h=after
   family=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
   ck(len(family)==2 and [f['status'] for f in family]==['OFF','ACTIVE'] and [f['parent'] for f in family]==[None,1] and [f['revision'] for f in family]==[1,2],'LOCAL_FAMILY_REPLACEMENT')
   ck(len(h)==1 and h==data['models']==json.loads(family[1]['models']) and json.loads(family[1]['evidence'])==data['evidence'],'FINAL_LEARNED_FAMILY')
   checks=list(c.execute('SELECT * FROM u_checks ORDER BY rowid'))
   ck(len(checks)==8,'CURRENT_GRID_COUNT')
   for check in checks:
    ident=check['id'];point=json.loads(check['coord']);before=json.loads(check['before_h']);after=json.loads(check['after_h'])
    ck(before==h==after and {pred(m,point) for m in h}=={check['expected']} and paid[ident]['coord']==check['coord'] and paid[ident]['label']==check['actual']==check['expected'] and paid[ident]['mode']=='PROSPECTIVE_GRID_VALIDATION','CURRENT_GRID_BIND')
   expected_evidence += [x['id'] for x in checks]
   ck(data['evidence'][:len(expected_evidence)]==expected_evidence and len(data['evidence'])==len(expected_evidence)+2,'VALIDATION_AFTER_DISCOVERY')
   validation_ids=[]
   for label in ('ALLOW','DENY'):
    v=data['validations'][label];ident=v['id'];validation_ids.append(ident)
    ck(ident in paid and paid[ident]['mode']=='PROSPECTIVE_VALIDATION' and paid[ident]['coord']==js(v['coord']) and paid[ident]['label']==label and all(pred(x,v['coord'])==label for x in h),'ADDITIONAL_PAID_VALIDATION')
   ck(set(data['evidence'][-2:])==set(validation_ids),'VALIDATION_EVIDENCE')
   published=[e for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==2];ck(len(published)==1,'NEW_REVISION_ONCE');pub=published[0]
   ck(json.loads(pub['payload'])=={'rev':2,'parent':1,'models_sha':dg(h),'count':1,'evidence':data['evidence']},'PUBLISHED_MODEL_BIND')
   vp=[e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id'] in validation_ids]
   ck(len(vp)==2 and max(vp)<pub['seq'],'VALIDATION_BEFORE_ACTIVATION')
   for e in byop['CROSS_PENDING']:ck(e['seq']>pub['seq'],'NO_REUSE_DURING_REPAIR')
   if variant=='THREE_COORD':
    model=h[0];ck(model['kind']=='LINEAR_RELATION' and len(model['terms'])==3 and {t['field'] for t in model['terms']}==set(fields),'THREE_DISTINCT_COORDINATES')
    # For every learned coordinate, two physically paid trials differing ONLY
    # in that coordinate have opposite labels: no unused decorative feature.
    ck(model['threshold']==0 and any(abs(t['coefficient'])==1 for t in model['terms']),'LINEAR_TWO_COORDINATES_VERSUS_THIRD_WITHOUT_CONSTANT')
    physical_points=observations(initial+all_subset_ids)
    for field in fields:
     witnesses=[(a,b) for a,ay in physical_points for b,by in physical_points if ay!=by and [d+'.'+k for d in ('graph','sql') for k in a[d] if a[d][k]!=b[d][k]]==[field]]
     ck(witnesses,'ESSENTIAL_COORDINATE_'+field)
   certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY label"));ck(len(certs)==2 and all(x['revision']==2 and x['status']=='REVOKED' for x in certs),'CERTIFICATE_LIFECYCLE')
   certified=0
   for crt in certs:
    box=json.loads(crt['box']);proof=json.loads(crt['proof']);points=list(box_points(box));ck(points,'NONEMPTY_SCOPE')
    for point in points:ck(truth(point,phase)==crt['label'] and all(pred(x,point)==crt['label'] for x in h) and point['graph']['amount']-point['sql']['requested']==23,'SCOPED_PREDICATE_AND_G1')
    ck(proof['points']==len(points) and proof['box']==box and proof['phase']==phase and proof['revision']==2 and proof['h_sha']==dg(h) and proof['label']==crt['label'],'SCOPE_PROOF')
    source=paid.get(crt['source']);ck(source and source['label']==crt['label'] and json.loads(source['coord']) in points and proof['anchor_sha']==source['receipt_sha'],'CERT_CONCRETE_SOURCE')
    certified+=len(points)
   effects=list(c.execute("SELECT * FROM receiver WHERE domain='JOINT'"));ck(len(effects)==2 and {x['id'] for x in effects}=={'C6T:R2:ALLOW','C6T:R2:DENY'},'TWO_LATER_EFFECTS')
   for effect in effects:
    ident=effect['id'];issue=c.execute('SELECT * FROM issues WHERE id=?',(ident,)).fetchone();outbox=c.execute('SELECT * FROM l_outbox WHERE id=?',(ident,)).fetchone();crt=next(x for x in certs if x['id']==issue['certificate'])
    ck(issue['revision']==outbox['revision']==crt['revision']==2 and issue['status']==outbox['state']=='ACKED' and outbox['source_id']==crt['source'],'EFFECT_CURRENT_AUTHORITY')
    point=json.loads(issue['coord']);payload=json.loads(outbox['payload']);source=paid[crt['source']];post=paid.get(ident+':POST')
    ck(payload['source_sha']==source['receipt_sha'] and payload['cert_sha']==dg(json.loads(crt['proof'])) and payload['label']==source['label']==issue['label']==effect['label'] and source['coord']!=issue['coord'],'NONEXACT_SAVED_YCHILD')
    remote=gc.execute('SELECT * FROM receiver WHERE id=?',(ident,)).fetchone();ck(remote and remote['coord']==issue['coord'] and remote['label']==effect['label'] and remote['phase']==phase and valmac(jkey,json.loads(remote['receipt'])),'REAL_REMOTE_EFFECT')
    acknowledgement=json.loads(outbox['response']);reply=json.loads(remote['receipt']);dispatch=c.execute('SELECT * FROM u_dispatch WHERE id=?',(ident,)).fetchone()
    ck({k:v for k,v in acknowledgement.items() if k!='reconciled'}==reply and not acknowledgement.get('reconciled') and reply['lease_sha']==dg(payload['lease']) and all(reply[k]==payload[k] for k in ('id','coord','label','source_sha','cert_sha')),'CURRENT_ACK_PAYLOAD_BIND')
    ck(dispatch and dispatch['revision']==2 and dispatch['payload_sha']==dg(payload),'CURRENT_DISPATCH_BIND')
    commits=[w for w in joinwire if w['op']=='/effect/commit' and w['request']['id']==ident];ck(len(commits)==1 and commits[0]['request']==payload,'CURRENT_ONE_PHYSICAL_COMMIT')
    ck(post and post['coord']==issue['coord'] and post['label']==effect['label']==truth(point,phase),'POST_EFFECT_PHYSICAL_CHECK')
    issued=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==ident);ack=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==ident);posted=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==ident+':POST')
    ck(pub['seq']<issued<ack<posted and not any(e['seq']<issued and e['domain']=='JOINT' and e['op']=='PAID' and json.loads(e['payload'])['coord']==point for e in events),'NEW_REUSE_BEFORE_OWN_REFERENCE')
   outside=c.execute("SELECT state,result FROM l_inbox WHERE id='C6T:OUTSIDE'").fetchone();ck(outside['state']=='DONE' and json.loads(outside['result'])['mode']=='PHYSICAL_FALLBACK' and 'C6T:OUTSIDE:FALLBACK' in paid,'OUTSIDE_PHYSICAL_FALLBACK')
   for domain in ('GRAPH','SQL'):ck([(r['revision'],r['status']) for r in c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision',(domain,))]==[(1,'OFF'),(2,'ACTIVE')],'OTHER_CLASSES_UNCHANGED')
   ck(json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'OTHER_CLASS_FULL_CONDITIONS_UNCHANGED')
   fault=json.loads((work/'FAULT_EVIDENCE.json').read_text());ck(len(fault)==1 and fault[0]['returncode']==-9 and fault[0]['where']==('ACTIVE_QUERY_DURABLE' if variant=='ACTIVE' else 'LANGUAGE_EXPANDED_DURABLE'),'REAL_RESTART')
   report=json.loads((work/'RUN_REPORT_C6T.json').read_text());ck(report=={'status':'PASS_LOCAL_C6T_ORIGINAL_E1_ACTIVE_AND_THREE_COORD','variant':variant,'delta_subsets':7,'active_queries':len(queries),'learned':h,'later_ychild_effects':2,'real_sigkills':[-9],'new_source_calls_after_e2':0,'final_revision':2},'REPORT_EVIDENCE')
   result={'status':'PASS_INDEPENDENT_C6T_ACTIVE_AND_THREE_COORD','variant':variant,'active_checkpoint_queries':len(queries),'active_graph_stages':[json.loads(q['record'])['graph_stage'] for q in queries],'delta_subsets':7,'later_ychild_effects':2,'learned':h,'certified_points':certified,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},'new_source_calls_after_e2':0,'real_sigkills':1,'limits':['TWO_SEPARATE_SCENARIOS_SAME_CONTROLLER','BOUNDED_FINITE_OPERATOR_VOCABULARY','TRUSTED_PRIVATE_POLICY_CERTIFIER','SINGLE_HOST','NOT_FULL_P1']}
   (work/'AUDIT_RESULT_C6T.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True);return result
 finally:c.close();rc.close();gc.close();sc.close()

def audit(work,code,deep=True):
 work=Path(work);reports={v:audit_case(work/v,code,deep) for v in ('ACTIVE','THREE_COORD')}
 result={'status':'PASS_INDEPENDENT_C6T_TWO_SCENARIOS','scenarios':2,'original_e1_bindings':2,'delta_subsets':14,'active_checkpoint_queries':sum(r['active_checkpoint_queries'] for r in reports.values()),'three_coordinate_models':1,'later_ychild_effects':4,'real_sigkills':2,'new_source_calls_after_e2':0,'physical_origins':{d:sum(r['physical_origins'][d] for r in reports.values()) for d in ('GRAPH','SQL','JOINT')},'scope':'ORIGINAL_E1_ACTIVE_CP_DISCRIMINATION_AND_THREE_COORD_BOUNDED_NOT_FULL_P1'}
 (work/'AUDIT_SUITE_C6T.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True);return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();audit(a.work,a.code)
