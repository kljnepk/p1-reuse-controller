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
 if not v:raise AssertionError('AUDIT_C6W_'+msg)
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

VARIANTS={'NORMAL':'ACTIVE','CP3_VERSION':'ACTIVE','CP3_CONTEXT_CP2_VERSION':'CONSENSUS','DUAL':'CONSENSUS','ALL_CONTEXT':'CONSENSUS','ALL_VERSION':'ACTIVE'}

def audit_checkpoints(c,work,protocol,bound,events,byop,paid,recG,g_wire):
 original=bound['bridge']['src'];catalog=original['graph_catalog'];source=original['graph_source']
 stored=list(c.execute('SELECT * FROM s_checkpoint_store'));ck(len(stored)==1,'S_STORE_COUNT');st=stored[0];copies=json.loads(st['body'])
 ck(st['source_id']==bound['source_id'] and st['binding_sha']==dg(bound) and st['digest']==dg(copies),'S_STORE_BINDING')
 ck(len(copies)==3 and [x['checkpoint_id'] for x in copies]==[x['checkpoint_id'] for x in catalog],'S_STORE_ORIGINAL_IDS')
 created=byop['S_CHECKPOINT_STORE_CREATED'];fixtures=byop['W_STORAGE_FIXTURE']
 ck(len(created)==len(fixtures)==1,'S_STORE_AND_FIXTURE_COUNT')
 ck(json.loads(created[0]['payload'])=={'source_id':bound['source_id'],'binding_sha':dg(bound),'catalog_sha':dg(catalog)},'S_STORE_CREATED_BIND')
 fx=json.loads(fixtures[0]['payload']);variant=json.loads((work/'SCENARIO.json').read_text())['variant']
 ck(fx=={'variant':variant,'before_sha':dg(catalog),'after_sha':dg(copies),'binding_sha':dg(bound),'service_contract_changed':False},'S_FIXTURE_BIND')
 # Independently reconstruct the declared storage faults, including refreshed hashes.
 expected=json.loads(js(catalog))
 for cp in expected:
  stage=cp['stage_index'];req=cp['state']['request']
  if variant=='CP3_VERSION' and stage==3:req['node_version']='STORED_OLD_VERSION'
  if variant=='CP3_CONTEXT_CP2_VERSION':
   if stage==3:req['execution_context']='STORED_OTHER_CONTEXT'
   if stage==2:req['node_version']='STORED_OLD_VERSION'
  if variant=='DUAL' and stage==3:cp['state']['opaque_payload']['amount']+=1
  if variant=='ALL_CONTEXT':req['execution_context']='STORED_OTHER_CONTEXT'
  if variant=='ALL_VERSION':req['node_version']='STORED_OLD_VERSION'
  cp['state_sha256']=dg(cp['state'])
 ck(copies==expected,'S_ACTUAL_STORED_FAULT_BYTES')
 ck(created[0]['seq']<fixtures[0]['seq']<byop['R_REFERENCE_MISMATCH'][0]['seq'],'S_FAULT_BEFORE_REPAIR')
 env={'node_version':protocol['version'],'tenant_id':source['tenant'],
  'execution_context':'flow:'+dg(protocol['profile_definitions'][protocol['tenants'][source['tenant']]]),
  'side_effect_signature':protocol['side_effect_signature'],
  'numeric_ranges':{k:[0,10000] for k in ('balance','credit','amount')},'vip_domain':[True,True]}
 attempts=list(c.execute('SELECT * FROM s_checkpoint_attempts ORDER BY rowid'))
 ck(attempts,'S_ATTEMPTS_REQUIRED')
 expected_stage={'NORMAL':3,'CP3_VERSION':2,'CP3_CONTEXT_CP2_VERSION':1,'DUAL':2,'ALL_CONTEXT':None,'ALL_VERSION':None}[variant]
 mapping={}
 for row in attempts:
  body=json.loads(row['body']);sel=body['selection'];ident=row['id'];q=body['coord']
  fields=sorted(k for k in ('balance','credit','amount') if q['graph'][k]!=bound['coord']['graph'][k])
  ck(body['id']==ident and body['source_id']==bound['source_id'] and body['binding_sha']==dg(bound) and row['digest']==dg(body),'S_ATTEMPT_SEAL')
  ck(body['fields']==fields==sel['required_fields'] and fields and sel['catalog']==copies and sel['source']==source['source_id'] and sel['envelope']==env,'S_SELECTION_INPUT')
  legal=[p for p,o in zip(copies,catalog) if p==o and p['safe'] and p['state_sha256']==dg(p['state']) and set(fields)<=set(p['mutable_fields']) and p['state']['request']['node_version']==env['node_version'] and p['state']['request']['execution_context']==env['execution_context']]
  winner=max(legal,key=lambda p:p['stage_index']) if legal else None
  if fields==['amount']:ck((winner['stage_index'] if winner else None)==expected_stage,'S_INDEPENDENT_LATEST_STAGE')
  ck(sel['selected']==(winner['checkpoint_id'] if winner else None) and sel['error']==(None if winner else 'NO_LEGAL_E1_CHECKPOINT'),'S_LATEST_LEGAL_SELECTED')
  candidates=sel['candidates'];ck(len(candidates)==3 and [x['stage'] for x in candidates]==[3,2,1],'S_ALL_CANDIDATES_CHECKED')
  for cp,candidate in zip(reversed(copies),candidates):
   islegal=cp in legal
   ck(candidate['checkpoint_id']==cp['checkpoint_id'] and candidate['state_hash']==dg(cp['state']) and candidate['safe']==cp['safe'] and bool(candidate['reasons'])!=islegal,'S_CANDIDATE_REASONS')
   if cp['state']['request']['node_version']!=env['node_version']:ck('CURRENT_VERSION_MISMATCH' in candidate['reasons'],'S_VERSION_REASON')
   if cp['state']['request']['execution_context']!=env['execution_context']:ck('CURRENT_CONTEXT_MISMATCH' in candidate['reasons'],'S_CONTEXT_REASON')
   if variant=='DUAL' and cp['stage_index']==3:ck(any('FLOW_DUAL_MISMATCH' in x for x in candidate['reasons']),'S_DUAL_REASON')
  matches=[e for e in byop['S_CHECKPOINT_SELECTED' if winner else 'S_CHECKPOINT_REFUSED'] if json.loads(e['payload'])['id']==ident]
  ck(len(matches)==1,'S_SELECTION_EVENT_COUNT');ev=matches[0]
  ck(json.loads(ev['payload'])=={'id':ident,'body_sha':dg(body),'selected':sel['selected'],'before':body['before']} and fixtures[0]['seq']<ev['seq'],'S_SELECTION_EVENT_BIND')
  if winner:
   ck(row['state']=='GRAPH_DONE' and ident in paid and 'C6H:G:'+ident in recG,'S_SELECTED_PHYSICAL_EXECUTION')
   result=json.loads(row['result']);prep=result['prepared'];gr=recG['C6H:G:'+ident]
   request={**source['request'],**q['graph']}
   ck(prep['request']==request and prep['opaque_payload']==q['graph'] and all(prep[k]==env[k] for k in ('node_version','execution_context','tenant_id')),'S_DUAL_AFTER_RESUME')
   ck(prep['flow_graph']==graph_from_spec(protocol['profile_definitions'][protocol['tenants'][source['tenant']]],q['graph']) and prep['graph_sha256']==dg(prep['flow_graph']),'S_DERIVED_GRAPH_AFTER_RESUME')
   ck(gr['cp_stage']==winner['stage_index'] and gr['prepared_sha']==dg(prep) and result['graph_record_sha']==dg(gr) and result['label']==gr['label'],'S_RESULT_PHYSICAL_BIND')
   ck(result['seqs']==list(range(gr['wire_start'],gr['wire_end']+1)) and body['before']['graph_wire']==gr['wire_start']-1,'S_SUFFIX_SEQUENCES')
   suffix=g_wire[gr['wire_start']-1:gr['wire_end']]
   ck([w['service'] for w in suffix]==['context','prepare','opaque_origin'][winner['stage_index']-1:],'S_EXACT_REPLAY_SUFFIX')
   ck(suffix[-1]['payload']=={'request':prep['request'],'opaque_payload':prep['opaque_payload'],'prepared':prep},'S_ACTUAL_PREPARED_WIRE')
   pe=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==ident)
   ck(ev['seq']<pe['seq'],'S_SELECTION_BEFORE_PAYMENT')
  else:
   ck(row['state']=='REFUSED' and row['result'] is None and ident not in paid and 'C6H:G:'+ident not in recG and not c.execute('SELECT 1 FROM l_io WHERE id=?',(ident,)).fetchone(),'S_REFUSAL_NO_PHYSICAL_IO')
  mapping[ident]=(sel,winner)
 return mapping,expected_stage

def audit_case(work,code,deep=True):
 work=Path(work);code=Path(code)
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids'];variant=scenario['variant'];phase=1;ck(variant in VARIANTS,'CHECKPOINT_SCENARIO')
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
   policy=c.execute('SELECT mode FROM v_policy WHERE id=1').fetchone();ck(policy and policy[0]==config['hypothesis_mode']==VARIANTS[variant],'CURRENT_POLICY')
   guards=audit_guards(c,work,code,byop,paid,recG,protocol,bound)
   mapping,stage=audit_checkpoints(c,work,protocol,bound,events,byop,paid,recG,g_wire)
   repairs=list(c.execute('SELECT * FROM l_repairs'));ck(len(repairs)==1,'ONE_CURRENT_REPAIR');repair=repairs[0];data=json.loads(repair['data'])
   ck(data['old_revision']==1 and data['source']=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and data['source_trials']==0,'ORIGINAL_REPAIR_SOURCE')
   pe={json.loads(e['payload'])['id']:e['seq'] for e in byop['PAID']};sub=list(c.execute('SELECT * FROM l_subsets'));queries=list(c.execute('SELECT * FROM t_queries'))
   stopped=variant in ('ALL_CONTEXT','ALL_VERSION')
   if stopped:
    ck(repair['stage']=='OFF_FINAL' and data['off_reason']=='NO_LEGAL_ORIGINAL_E1_CHECKPOINT' and not sub and not queries and not guards,'NO_TRIAL_OR_QUERY_AFTER_REFUSAL')
    ck(len(mapping)==1 and data['refused_trial'] in mapping and mapping[data['refused_trial']][1] is None,'STOP_REFUSED_TRIAL')
    ck(c.execute("SELECT count(*) FROM family WHERE domain='JOINT'").fetchone()[0]==1 and not c.execute("SELECT 1 FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone() and not c.execute("SELECT 1 FROM certificates WHERE domain='JOINT'").fetchone(),'STOP_NO_AUTHORITY')
    ck(not c.execute('SELECT 1 FROM l_outbox').fetchone() and not c.execute("SELECT 1 FROM receiver WHERE domain='JOINT'").fetchone() and not gc.execute('SELECT 1 FROM receiver').fetchone(),'STOP_NO_CHILD_EFFECT')
    ck(not c.execute("SELECT 1 FROM l_io WHERE state!='RECORDED'").fetchone(),'STOP_NO_UNCERTAIN_IO')
    stop=byop['S_REPAIR_STOPPED_NO_CHECKPOINT'];refusal=byop['S_CHECKPOINT_REFUSED'];durable=list(c.execute('SELECT * FROM w_checkpoint_stops'));ck(len(stop)==len(refusal)==len(durable)==1,'ONE_DURABLE_CHECKPOINT_STOP')
    a=c.execute('SELECT * FROM s_checkpoint_attempts').fetchone();attempt=json.loads(a['body']);payload=json.loads(stop[0]['payload'])
    ck(payload=={'job':repair['id'],'trial':a['id'],'before':attempt['before'],'after':attempt['before'],'mode':'SAFE_FALLBACK','reason':data['off_reason']},'NO_IO_DURING_STOP')
    expected={'job':repair['id'],'trial':a['id'],'source_id':source_id,'binding_sha':dg(bound),'attempt_sha':a['digest'],'before':attempt['before'],'after':attempt['before'],'mode':'SAFE_FALLBACK','reason':data['off_reason']}
    d=durable[0];ev=byop['W_CHECKPOINT_STOP_DURABLE'];ck(len(ev)==1 and json.loads(d['body'])==expected and d['digest']==dg(expected) and d['event_seq']==ev[0]['seq'] and json.loads(ev[0]['payload'])==expected and refusal[0]['seq']<stop[0]['seq']<ev[0]['seq'],'STOP_DURABLE_BIND_ORDER')
    for ident in (ids['mismatch'],'C6W:AFTER_STOP:0','C6W:AFTER_STOP:1'):
     row=c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();physical=paid.get(ident+':FALLBACK');ck(row and row['state']=='DONE' and physical and physical['coord']==row['coord'] and json.loads(row['result'])=={'mode':'PHYSICAL_FALLBACK','label':physical['label'],'physical_id':physical['id']} and ev[0]['seq']<pe[physical['id']],'STOP_LATER_PHYSICAL_FALLBACK')
    if variant=='ALL_CONTEXT':
     snap=sqlite3.connect(work/'SNAPSHOTS/CHECKPOINT_STOP.sqlite');snap.row_factory=sqlite3.Row
     try:
      ck(json.loads(snap.execute("SELECT value FROM l_state WHERE key='mode'").fetchone()[0])=='SAFE_FALLBACK' and [tuple(x) for x in snap.execute('SELECT * FROM w_checkpoint_stops')]==[tuple(d)] and not snap.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone() and not snap.execute("SELECT 1 FROM paid WHERE id LIKE 'C6W:AFTER_STOP:%'").fetchone(),'STOP_SNAPSHOT_BEFORE_RESTART_FALLBACK')
     finally:snap.close()
    models=[];scope_points=0
   else:
    ck(repair['stage']=='DONE' and data['revision']==2 and data['delta_fields']==list(FIELDS) and data['total_nonempty']==7 and data['subset_budget_exhaustive'] and not data['remaining'],'SEVEN_DECLARED_DELTA_FIELDS')
    ck(len(sub)==7 and {tuple(json.loads(r['mask'])) for r in sub}=={m for n in range(1,4) for m in itertools.combinations(FIELDS,n)},'SEVEN_ORIGINAL_SUBSETS')
    expected_attempts=set()
    def check_trial(ident,q,t):
     ck(paid[ident]['coord']==js(q) and paid[ident]['mode']=='DELTA_SUBSET' and t['id']==ident and t['coord']==q and t['label']==paid[ident]['label'],'TRIAL_PAID_BIND')
     gd=sorted(f for f in ('balance','credit','amount') if q['graph'][f]!=e1['graph'][f]);sd=sorted(f for f in ('stock','reserved','locked','requested') if q['sql'][f]!=e1['sql'][f]);receipt=recJ[ident]
     ck(t['graph_fields']==gd and t['sql_fields']==sd and t['graph_source_id']==receipt['graph_receipt']['id'] and t['sql_source_id']==receipt['sql_receipt']['id'],'TRIAL_COMPONENT_LINEAGE')
     ck(t['graph_receipt_sha']==dg(receipt['graph_receipt']) and t['sql_receipt_sha']==dg(receipt['sql_receipt']) and t['join_receipt_sha']==dg(receipt['join_receipt']),'TRIAL_COMPONENT_HASHES')
     if gd:
      expected_attempts.add(ident);ck(ident in mapping and mapping[ident][1] is not None and t['graph_selected']==mapping[ident][0] and t['graph_stage']==mapping[ident][1]['stage_index'],'TRIAL_SELECTED_CHECKPOINT')
     else:ck(t['graph_stage']==0 and receipt['graph_receipt']==original['graph'],'UNCHANGED_GRAPH_REUSED')
     if sd:ck(t['sql_stage']==(3 if sd==['requested'] else 2) and t['sql_selected']['request_id']==ss['source_id'] and t['sql_selected']['epoch']==eps['SQL']['epoch'],'ORIGINAL_SQL_CHECKPOINT')
     else:ck(t['sql_stage']==0 and receipt['sql_receipt']==original['sql'],'UNCHANGED_SQL_REUSED')
    for r in sub:
     q=mix(e1,data['e2'],json.loads(r['mask']));ck(r['job']==repair['id'] and r['coord']==js(q),'ORIGINAL_COMPLEMENT');check_trial(r['paid_id'],q,json.loads(r['record']))
    def obs(refs):
     ck(all(i in paid for i in refs),'PAID_EVIDENCE_EXISTS');return [(json.loads(paid[i]['coord']),paid[i]['label']) for i in refs]
    initial=synth(obs(data['evidence'][:2]));models=fit(initial,obs(data['evidence']));ck(models==data['models'] and len(models)==(1 if policy[0]=='ACTIVE' else 2),'CURRENT_MODEL_FROM_PHYSICAL_OBSERVATIONS')
    ck(len(queries)==(1 if policy[0]=='ACTIVE' else 0),'POLICY_QUERY_COUNT')
    for query in queries:
     before=fit(initial,obs(json.loads(query['evidence_before'])));q=json.loads(query['coord']);ck(json.loads(query['before_h'])==before and q==choose_independent(c,before,obs(json.loads(query['evidence_before']))) and {pred(h,q) for h in before}=={'ALLOW','DENY'},'ACTIVE_DISCRIMINATING_CHECKPOINT')
     ck(query['state']=='DONE' and query['label']==paid[query['id']]['label'] and json.loads(query['after_h'])==fit(before,[(q,query['label'])]),'ACTIVE_PAID_ELIMINATION');check_trial(query['id'],q,json.loads(query['record']))
     ev=[e for e in byop['T_QUERY_PLANNED'] if json.loads(e['payload'])['id']==query['id']];ck(len(ev)==1 and max(pe[r['paid_id']] for r in sub)<ev[0]['seq']<pe[query['id']],'ACTIVE_AFTER_ALL_SUBSETS')
    ck(set(mapping)==expected_attempts==set(guards),'EXACT_CURRENT_CHECKPOINT_REPLAYS')
    families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"));ck([r['status'] for r in families]==['OFF','ACTIVE'] and families[1]['parent']==1 and json.loads(families[1]['models'])==models and json.loads(families[1]['evidence'])==data['evidence'],'CURRENT_FAMILY_PUBLICATION')
    pub=[e for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==2];ck(len(pub)==1 and all(pe[i]<pub[0]['seq'] for i in data['evidence']),'ALL_VALIDATION_BEFORE_PUBLICATION')
    parents={d:json.loads(c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{n}:2:ALLOW',)).fetchone()[0]) for d,n in [('graph','GRAPH'),('sql','SQL')]}
    grid=[q for q in box_points(parents) if all(q[d][f]==e1[d][f] for d,f in [('graph','balance'),('graph','amount'),('sql','stock'),('sql','requested')]) and len({pred(h,q) for h in models})==1]
    checks=list(c.execute('SELECT * FROM u_checks'));ck({r['coord'] for r in checks}=={js(q) for q in grid},'CURRENT_QUEUE_FULL_UNANIMOUS_GRID')
    for r in checks:ck(r['actual']==r['expected']==paid[r['id']]['label'] and r['coord']==paid[r['id']]['coord'] and json.loads(r['before_h'])==json.loads(r['after_h'])==models,'GRID_PHYSICAL_BIND')
    certs={r['id']:r for r in c.execute("SELECT * FROM certificates WHERE domain='JOINT'")};ck(len(certs)==2 and all(r['revision']==2 and r['status']=='REVOKED' for r in certs.values()),'TWO_CURRENT_CERTIFICATES');scope_points=0
    for crt in certs.values():
     proof=json.loads(crt['proof']);box=json.loads(crt['box']);points=list(box_points(box));anchor=paid.get(crt['source']);ck(points and anchor and json.loads(anchor['coord']) in points and anchor['label']==crt['label'],'CONCRETE_SAVED_RESULT')
     ck(all(q['graph']['amount']-q['sql']['requested']==23 and {pred(h,q) for h in models}=={crt['label']} and truth(q,1)==crt['label'] for q in points),'G1_ALL_H_PHYSICAL_SCOPE')
     ck(proof['box']==box and proof['h_sha']==dg(models) and proof['phase']==1 and proof['revision']==2 and proof['anchor_sha']==anchor['receipt_sha'] and proof['points']==len(points),'PROOF_SCOPE_BIND');scope_points+=len(points)
    effects={r['id']:r for r in c.execute("SELECT * FROM receiver WHERE domain='JOINT'")};remote={r['id']:r for r in gc.execute('SELECT * FROM receiver')};boxes={r['id']:r for r in c.execute('SELECT * FROM l_outbox')};issues={r['id']:r for r in c.execute("SELECT * FROM issues WHERE domain='JOINT'")};dispatch={r['id']:r for r in c.execute('SELECT * FROM u_dispatch')};expected={'C6W:R2:ALLOW','C6W:R2:DENY'}
    ck(set(effects)==set(remote)==set(boxes)==set(issues)==set(dispatch)==expected and not c.execute('SELECT 1 FROM u_cancelled').fetchone(),'TWO_REAL_CURRENT_QUEUE_EFFECTS')
    for ident in expected:
     box=boxes[ident];issue=issues[ident];crt=certs[issue['certificate']];payload=json.loads(box['payload']);anchor=paid[crt['source']];ack=json.loads(box['response']);reply=json.loads(remote[ident]['receipt']);point=json.loads(issue['coord'])
     ck(box['state']==issue['status']=='ACKED' and box['revision']==issue['revision']==2 and box['source_id']==anchor['id'] and issue['coord']!=anchor['coord'],'NONEXACT_REUSED_RESULT')
     ck(payload['id']==ident and payload['coord']==point and payload['label']==issue['label']==crt['label']==anchor['label'] and payload['source_sha']==anchor['receipt_sha'] and payload['cert_sha']==dg(json.loads(crt['proof'])),'OUTBOX_SAVED_RESULT_BIND')
     ck(valmac(jkey,payload['lease']) and payload['lease']['phase']==1 and valmac(jkey,reply) and reply['lease_sha']==dg(payload['lease']) and all(reply[f]==payload[f] for f in ('id','coord','label','source_sha','cert_sha')),'REMOTE_PHYSICAL_COMMIT')
     ck({k:v for k,v in ack.items() if k!='reconciled'}==reply and not ack.get('reconciled') and dispatch[ident]['payload_sha']==dg(payload) and dispatch[ident]['revision']==2,'ACK_DISPATCH_BIND')
     wire=[w for w in joinwire if w['op']=='/effect/commit' and w['request']['id']==ident];ck(len(wire)==1 and wire[0]['request']==payload,'ONE_COMMIT_PER_ID')
     receipt=dg({'id':ident,'domain':'JOINT','revision':2,'epoch':issue['epoch'],'label':issue['label'],'coord':point,'cert':issue['certificate']});ck(effects[ident]['receipt_sha']==receipt and effects[ident]['label']==issue['label'],'LOCAL_ACK_BIND')
     issued=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==ident);ackseq=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==ident)
     ck(pub[0]['seq']<issued<dispatch[ident]['event_seq']<ackseq<pe[ident+':POST'] and paid[ident+':POST']['label']==issue['label'],'CURRENT_AUTHORITY_AND_POSTCHECK_ORDER')
    row=c.execute("SELECT * FROM l_inbox WHERE id='C6W:OUTSIDE'").fetchone();paid_out=paid.get('C6W:OUTSIDE:FALLBACK');ck(row and paid_out and row['state']=='DONE' and json.loads(row['result'])=={'mode':'PHYSICAL_FALLBACK','label':paid_out['label'],'physical_id':paid_out['id']} and row['coord']==paid_out['coord'],'OUTSIDE_CURRENT_SCOPE_FALLBACK')
   expected_fault={'CP3_VERSION':'SUBSET_DURABLE','ALL_CONTEXT':'CHECKPOINT_STOP_DURABLE'}.get(variant);faults=json.loads((work/'FAULTS_C6W.json').read_text()) if (work/'FAULTS_C6W.json').exists() else []
   ck(len(faults)==int(expected_fault is not None) and all(f['where']==expected_fault and f['returncode']==-9 and dg([list(e) for e in events[:f['marker']['events_count']]])==f['marker']['events_digest'] for f in faults),'REAL_SIGKILL_AND_PREFIX')
   ck(json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'PARENT_CLASSES_UNCHANGED')
   report=json.loads((work/'RUN_REPORT_C6W.json').read_text());ck(report=={'status':'PASS_LOCAL_C6W_CHECKPOINT_PATH','variant':variant,'policy':VARIANTS[variant],'selected_stage':stage,'checkpoint_attempts':len(mapping),'stopped':stopped,'delta_subsets':len(sub),'effects':0 if stopped else 2,'replay_guards':len(guards),'real_sigkills':len(faults),'mode_before_shutdown':'SAFE_FALLBACK' if stopped else 'READY','original_e1_unchanged':True},'REPORT_EXACT_BIND')
   result={'status':'PASS_INDEPENDENT_C6W_CURRENT_CHECKPOINT_PATH','variant':variant,'policy':VARIANTS[variant],'selected_stage':stage,'stopped':stopped,'delta_subsets':len(sub),'later_ychild_effects':0 if stopped else 2,'replay_guards':len(guards),'active_checkpoint_queries':len(queries),'real_sigkills':len(faults),'scope_points':scope_points,'new_e1_sources_after_e2':0,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)}}
   (work/'AUDIT_RESULT_C6W.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result
 finally:c.close();rc.close();gc.close();sc.close()

def audit_guards(c,work,code,byop,paid,recG,protocol,bound):
 build=list(c.execute('SELECT * FROM w_implementation'));source=sha((Path(code)/'CONTROLLER_C6W.py').read_bytes());ev=byop['W_IMPLEMENTATION_BOUND']
 ck(len(build)==len(ev)==1 and tuple(build[0])==(1,source) and json.loads(ev[0]['payload'])=={'source_sha':source},'CURRENT_CONTROLLER_BUILD')
 guards={r['id']:r for r in c.execute('SELECT * FROM w_replay_guards')};attempts={r['id']:r for r in c.execute("SELECT * FROM s_checkpoint_attempts WHERE state='GRAPH_DONE'")}
 ck(set(guards)==set(attempts),'GUARD_EVERY_SUCCESSFUL_REPLAY')
 for ident,r in guards.items():
  a=json.loads(attempts[ident]['body']);sel=a['selection'];selected=next((cp for cp in sel['catalog'] if cp['checkpoint_id']==sel['selected']),None);ck(selected,'GUARD_SELECTED_EXISTS')
  expected={'id':ident,'source_id':bound['source_id'],'binding_sha':dg(bound),'catalog_sha':dg(sel['catalog']),'selected':sel['selected'],'selected_sha':dg(selected),'envelope_sha':dg(sel['envelope']),'protocol_sha':dg(protocol),'coord':a['coord'],'fields':a['fields'],'before':a['before']}
  records=[e for e in byop['W_CHECKPOINT_EXECUTION_BOUND'] if json.loads(e['payload'])['id']==ident];selection=[e for e in byop['S_CHECKPOINT_SELECTED'] if json.loads(e['payload'])['id']==ident];paid_event=[e for e in byop['PAID'] if json.loads(e['payload'])['id']==ident]
  ck(len(records)==len(selection)==len(paid_event)==1 and json.loads(r['body'])==expected and r['digest']==dg(expected) and r['event_seq']==records[0]['seq'] and json.loads(records[0]['payload'])==expected and selection[0]['seq']<records[0]['seq']<paid_event[0]['seq'],'GUARD_LAST_BOUNDARY_BIND')
 ck(len(byop['W_CHECKPOINT_EXECUTION_BOUND'])==len(guards),'GUARD_EVENT_EXACT_COUNT');return guards

def audit(work,code):
 from AUDIT_C6V import audit as inherited
 work=Path(work);code=Path(code);prior=inherited(work/'REGRESSION',code);reports={v:audit_case(work/'CHECKPOINTS'/v,code) for v in VARIANTS}
 for mode in ('ACTIVE','CONSENSUS'):
  w=work/'REGRESSION'/mode;c=sqlite3.connect(w/'MACHINE.sqlite');c.row_factory=sqlite3.Row
  try:
   events=collections.defaultdict(list)
   for r in c.execute('SELECT * FROM events'):events[r['op']].append(r)
   audit_guards(c,w,code,events,None,None,json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text()),json.loads(c.execute('SELECT body FROM r_original_e1').fetchone()[0]))
  finally:c.close()
 result={'status':'PASS_INDEPENDENT_C6W_CHECKPOINTS_AND_CURRENT_POLICY_REGRESSION','checkpoint_scenarios':6,'current_policy_regression_scenarios':2,'selected_stages':{k:r['selected_stage'] for k,r in reports.items()},'checkpoint_stops':2,'checkpoint_delta_subsets':sum(r['delta_subsets'] for r in reports.values()),'checkpoint_ychild_effects':sum(r['later_ychild_effects'] for r in reports.values()),'checkpoint_replay_guards':sum(r['replay_guards'] for r in reports.values()),'real_sigkills':prior['real_sigkills']+sum(r['real_sigkills'] for r in reports.values()),'current_controller_source_sha256':sha((code/'CONTROLLER_C6W.py').read_bytes()),'checkpoint_reports':reports,'regression':prior,'limits':['STORED_COPY_VERSION_CONTEXT_FAULTS_NOT_LIVE_SERVICE_MIGRATION','KNOWN_PRIVATE_CONTRACT_CERTIFIER','SINGLE_HOST','LINEAR3_AND_COMBINED_CONSENSUS_EMPTY_STILL_OPEN','NOT_FULL_P1']}
 (work/'AUDIT_SUITE_C6W.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k not in ('checkpoint_reports','regression')}));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--case-only',action='store_true');a=p.parse_args();(audit_case if a.case_only else audit)(a.work,a.code)
