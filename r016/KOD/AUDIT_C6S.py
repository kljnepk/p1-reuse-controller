"""Independent physical evidence, original-E1 and checkpoint audit for C6S.
No imports of controller, source-binding gate, producer, generator or adapter.
Historical audit math verifies the bounded physical GRAPH/SQL/JOIN results.
"""
from __future__ import annotations
import argparse,hashlib,hmac,itertools,json,sqlite3,collections,base64,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6M import truth,pred,fit
from AUDIT_C6K import models_old, synth

FIELDS=('graph.amount','sql.locked','sql.requested')

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6S_'+msg)
def rows(path):return [json.loads(x) for x in Path(path).read_text().splitlines()]
def valmac(key,rec):
 return hmac.compare_digest(hmac.new(key,js({k:v for k,v in rec.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),rec['mac'])
def mix(e1,e2,mask):
 x=json.loads(js(e1))
 for f in mask:
  d,k=f.split('.');x[d][k]=e2[d][k]
 return x

def audit_checkpoints(c,work,protocol,bound,events,byop,paid,recG,g_wire):
 original=bound['bridge']['src'];catalog=original['graph_catalog'];source=original['graph_source']
 stored=list(c.execute('SELECT * FROM s_checkpoint_store'));ck(len(stored)==1,'S_STORE_COUNT');st=stored[0];copies=json.loads(st['body'])
 ck(st['source_id']==bound['source_id'] and st['binding_sha']==dg(bound) and st['digest']==dg(copies),'S_STORE_BINDING')
 ck(len(copies)==3 and [x['checkpoint_id'] for x in copies]==[x['checkpoint_id'] for x in catalog],'S_STORE_ORIGINAL_IDS')
 created=byop['S_CHECKPOINT_STORE_CREATED'];fixtures=byop['S_STORAGE_FIXTURE']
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
  cp['state_sha256']=dg(cp['state'])
 ck(copies==expected,'S_ACTUAL_STORED_FAULT_BYTES')
 ck(created[0]['seq']<fixtures[0]['seq']<byop['R_REFERENCE_MISMATCH'][0]['seq'],'S_FAULT_BEFORE_REPAIR')
 env={'node_version':protocol['version'],'tenant_id':source['tenant'],
  'execution_context':'flow:'+dg(protocol['profile_definitions'][protocol['tenants'][source['tenant']]]),
  'side_effect_signature':protocol['side_effect_signature'],
  'numeric_ranges':{k:[0,10000] for k in ('balance','credit','amount')},'vip_domain':[True,True]}
 attempts=list(c.execute('SELECT * FROM s_checkpoint_attempts ORDER BY rowid'))
 ck(len(attempts)==(1 if variant=='ALL_CONTEXT' else 4),'S_ATTEMPT_COUNT')
 expected_stage={'NORMAL':3,'CP3_VERSION':2,'CP3_CONTEXT_CP2_VERSION':1,'DUAL':2,'ALL_CONTEXT':None}[variant]
 mapping={}
 for row in attempts:
  body=json.loads(row['body']);sel=body['selection'];ident=row['id'];q=body['coord']
  fields=sorted(k for k in ('balance','credit','amount') if q['graph'][k]!=bound['coord']['graph'][k])
  ck(body['id']==ident and body['source_id']==bound['source_id'] and body['binding_sha']==dg(bound) and row['digest']==dg(body),'S_ATTEMPT_SEAL')
  ck(body['fields']==fields==sel['required_fields'] and fields and sel['catalog']==copies and sel['source']==source['source_id'] and sel['envelope']==env,'S_SELECTION_INPUT')
  legal=[p for p,o in zip(copies,catalog) if p==o and p['safe'] and p['state_sha256']==dg(p['state']) and set(fields)<=set(p['mutable_fields']) and p['state']['request']['node_version']==env['node_version'] and p['state']['request']['execution_context']==env['execution_context']]
  winner=max(legal,key=lambda p:p['stage_index']) if legal else None
  ck((winner['stage_index'] if winner else None)==expected_stage,'S_INDEPENDENT_LATEST_STAGE')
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
   ck(suffix[-1]['payload']=={'request':prep['request'],'opaque_payload':prep['opaque_payload'],'prepared':prep},'S_ACTUAL_PREPARED_WIRE')
   pe=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==ident)
   ck(ev['seq']<pe['seq'],'S_SELECTION_BEFORE_PAYMENT')
  else:
   ck(row['state']=='REFUSED' and row['result'] is None and ident not in paid and 'C6H:G:'+ident not in recG and not c.execute('SELECT 1 FROM l_io WHERE id=?',(ident,)).fetchone(),'S_REFUSAL_NO_PHYSICAL_IO')
  mapping[ident]=(sel,winner)
 return mapping,expected_stage

def audit_stopped(c,work,ids,rs,bound,byop,paid,mapping,graph,sql,join):
 ck(len(rs)==1 and rs[0]['stage']=='OFF_FINAL','S_STOPPED_REPAIR')
 data=json.loads(rs[0]['data']);trial=data['refused_trial']
 ck(trial in mapping and mapping[trial][1] is None and data['off_reason']=='NO_LEGAL_ORIGINAL_E1_CHECKPOINT','S_STOP_REASON')
 ck(data['source']=={'id':bound['source_id'],'coord':bound['coord'],'label':bound['y1'],'bridge':bound['bridge']} and data['source_trials']==0,'S_STOP_ORIGINAL_SOURCE')
 ck(c.execute('SELECT count(*) FROM l_subsets').fetchone()[0]==0 and c.execute("SELECT count(*) FROM family WHERE domain='JOINT'").fetchone()[0]==1,'S_NO_PARTIAL_REPAIR_PUBLISHED')
 ck(not c.execute("SELECT 1 FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone() and not c.execute("SELECT 1 FROM certificates WHERE domain='JOINT'").fetchone(),'S_NO_AUTHORITY_AFTER_STOP')
 ck(not c.execute("SELECT 1 FROM l_io WHERE state!='RECORDED'").fetchone() and not c.execute("SELECT 1 FROM l_outbox").fetchone() and not c.execute("SELECT 1 FROM receiver WHERE domain='JOINT'").fetchone(),'S_NO_PENDING_OR_CHILD_EFFECT')
 stop=byop['S_REPAIR_STOPPED_NO_CHECKPOINT'];refused=byop['S_CHECKPOINT_REFUSED'];ck(len(stop)==len(refused)==1 and refused[0]['seq']<stop[0]['seq'],'S_REFUSE_STOP_ORDER')
 payload=json.loads(stop[0]['payload']);a=json.loads(c.execute('SELECT body FROM s_checkpoint_attempts').fetchone()[0])
 ck(payload=={'job':rs[0]['id'],'trial':trial,'before':a['before'],'after':a['before'],'mode':'SAFE_FALLBACK','reason':data['off_reason']},'S_NO_IO_DURING_REFUSAL')
 for ident in (ids['mismatch'],'C6S:AFTER_STOP'):
  row=c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();pid=ident+':FALLBACK'
  ck(row and row['state']=='DONE' and json.loads(row['result'])['mode']=='PHYSICAL_FALLBACK' and pid in paid and paid[pid]['coord']==row['coord'],'S_PHYSICAL_FALLBACK_AFTER_STOP')
  e=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==pid);ck(stop[0]['seq']<e['seq'],'S_LATER_FALLBACK_ORDER')
 for domain in ('GRAPH','SQL'):
  ck([(r['revision'],r['status']) for r in c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision',(domain,))]==[(1,'OFF'),(2,'ACTIVE')],'S_OTHER_CLASSES_UNMODIFIED')
 report=json.loads((work/'RUN_REPORT_C6S.json').read_text());ck(report=={'status':'PASS_C6S_NO_LEGAL_STOP_AND_PHYSICAL_FALLBACK','variant':'ALL_CONTEXT','delta_subsets':0,'later_ychild_effects':0,'mode_before_shutdown':'SAFE_FALLBACK'},'S_STOP_REPORT')
 result={'status':'PASS_C6S_INDEPENDENT_STOP','selected_stage':None,'delta_subsets':0,'actual_new_nonexact_ychild_effects':0,'matching_original_reuses':1,'mismatching_original_reuses':1,'new_source_calls_after_e2':0,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)}}
 (work/'AUDIT_RESULT_C6S.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True);return result

def audit_case(work,code,deep=True):
 work=Path(work);code=Path(code)
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids']
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 rc=sqlite3.connect(work/'C6R_DOWNSTREAM.sqlite');rc.row_factory=sqlite3.Row
 gc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');gc.row_factory=sqlite3.Row
 sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
 try:
   ck(all(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' for db in (c,rc,gc,sc)),'DB_INTEGRITY')
   eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
   ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'ALL_EPOCHS_OFF')
   ck(eps['JOINT']['source_sha']==sha((code/'JOIN_SERVICE_C6M.py').read_bytes()),'SOURCE_PIN_JOIN')
   ck(eps['GRAPH']['source_sha']==sha((code/'SERVICE_C5H.py').read_bytes()) and eps['SQL']['source_sha']==sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'SOURCE_PIN_PARENTS')
   graph=rows(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');g_records=rows(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');g_wire=rows(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
   sql=rows(work/'LIVE_SQL/SQL_RECORDS.jsonl');sqlwire=rows(work/'LIVE_SQL/SQL_HTTP.jsonl')
   join=rows(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');joinwire=rows(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
   skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
   info=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(info['expired_key_hex'])
   ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and info['final_phase']==1,'PHYSICAL_SESSION_EPOCH_PHASE1')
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
    allowed=truth(q,1,gr['label'],sq['label'])
    ck(row and row['label']==o['label']==rec['label']==allowed and o['phase']==row['phase']==1 and row['coord']==js(q) and valmac(jkey,o) and valmac(jkey,o['lease']),'JOIN_PHYSICAL_HMAC_AND_PHASE')
    t=[w for w in joinwire if w['op']=='/join' and w['request']['id']==rec['id']]
    ck(len(t)==1 and t[0]['response']==o,'JOIN_WIRE')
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
    ck(json.loads(p['receipt'])['join_receipt']['phase']==source_receipt['join_receipt']['phase']==1,'SAME_CONTRACT')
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
   # Every nonempty Delta subset was actually paid through frozen E1 checkpoint bridges.
   rs=list(c.execute('SELECT * FROM l_repairs'))
   cp_mapping,cp_stage=audit_checkpoints(c,work,protocol,bound,events,byop,paid,recG,g_wire)
   if cp_stage is None:return audit_stopped(c,work,ids,rs,bound,byop,paid,cp_mapping,graph,sql,join)
   ck(len(rs)==2 and all(r['stage']=='DONE' for r in rs),'TWO_REPAIRS_DONE')
   data=json.loads(rs[0]['data']);sub=list(c.execute('SELECT * FROM l_subsets WHERE job=? ORDER BY rowid',(rs[0]['id'],)))
   fields=[d+'.'+k for d,k in [('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved')] if e1[d][k]!=e2[d][k]]
   ck(data['delta_fields']==list(FIELDS)==fields and data['total_nonempty']==7 and data['subset_budget_exhaustive'] and len(sub)==7,'ALL_NONEMPTY_DELTA_MASKS')
   ck(data['source']=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and data['source_trials']==0,'REPAIR_ORIGINAL_ID_AND_BYTES')
   bound_events=byop['R_REPAIR_BOUND_TO_ORIGINAL_E1'];ck(len(bound_events)==1 and json.loads(bound_events[0]['payload'])=={'job':rs[0]['id'],'source_id':source_id,'binding_sha':dg(bound),'new_source_calls':0},'REPAIR_ORIGINAL_EVENT')
   expected={tuple(p) for i in range(1,len(fields)+1) for p in itertools.combinations(fields,i)}
   ck({tuple(json.loads(r['mask'])) for r in sub}==expected,'DELTA_SUBSET_COVERAGE')
   for r in sub:
    mask=json.loads(r['mask']);q=mix(e1,e2,mask);rec=json.loads(r['record']);ck(r['paid_id'] in paid,'PAID_SUBSET_EXISTS');pr=paid[r['paid_id']]
    ck(json.loads(r['coord'])==q==rec['coord']==json.loads(pr['coord']) and rec['label']==pr['label'] and pr['mode']=='DELTA_SUBSET','E1_ORIGINAL_STATE_COMPLEMENT')
    ck(rec['origin_mode']=='DELTA_SUBSET' and rec['id']==r['paid_id'] and
       rec['graph_source_id']==('C6H:G:'+r['paid_id'] if 'graph.amount' in mask else original['graph']['id']) and
       rec['sql_source_id']==('C6H:S:'+r['paid_id'] if any(x.startswith('sql.') for x in mask) else original['sql']['id']),
       'E1_CP_SOURCE_LINEAGE')
    ck(rec['graph_fields']==[x.split('.')[1] for x in mask if x.startswith('graph.')] and rec['sql_fields']==[x.split('.')[1] for x in mask if x.startswith('sql.')],'CHECKPOINT_FIELD_SELECTION')
    ck(rec['graph_stage']==(cp_stage if 'graph.amount' in mask else 0),'GRAPH_SELECTED_LATEST_LEGAL')
    if 'graph.amount' in mask:
     ck(r['paid_id'] in cp_mapping and rec['graph_selected']==cp_mapping[r['paid_id']][0] and rec['graph_selected']['selected']==catalog[cp_stage-1]['checkpoint_id'] and rec['graph_selected']['source']==gs['source_id'],'SELECTED_CATALOG_ORIGINAL')
    else:ck(recJ[r['paid_id']]['graph_receipt']==original['graph'],'UNCHANGED_ORIGINAL_GRAPH_RECEIPT')
    if not any(f.startswith('sql.') for f in mask):ck(recJ[r['paid_id']]['sql_receipt']==original['sql'],'UNCHANGED_ORIGINAL_SQL_RECEIPT')
    expected_sql=2 if 'sql.locked' in mask else 3 if 'sql.requested' in mask else 0
    ck(rec['sql_stage']==expected_sql,'SQL_SELECTED_LATEST_CP')
    ck(r['paid_id'] in recJ and recJ[r['paid_id']]['label']==pr['label'],'DELTA_PHYSICAL_JOIN_PROOF')
   # Claim 11: two live hypotheses produce class conditions by unanimity.
   family=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
   ck(len(family)==3 and [r['revision'] for r in family]==[1,2,3] and
     [r['status'] for r in family]==['OFF','OFF','ACTIVE'] and
     [r['parent'] for r in family]==[None,1,2], 'CLAIM12_FAMILY_LINEAGE_AND_ROTATION')
   models2=json.loads(family[1]['models']);models3=json.loads(family[2]['models'])
   ck(len(models2)==2 and len(models3)==1,'CLAIM11_MULTIH_AND_CLAIM12_UNIQUE_H')
   obs2=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in json.loads(family[1]['evidence'])]
   obs3=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in json.loads(family[2]['evidence'])]
   ck(synth(obs2[:2]) and fit(synth(obs2[:2]),obs2)==models2 and
     fit(synth(obs3[:2]),obs3)==models3,'PHYSICAL_H_FAMILY_RECONSTRUCTION')
   ck(data['models']==models2 and rs[0]['stage']=='DONE' and
      json.loads(rs[1]['data'])['models']==models3,'REPAIR_LIFECYCLE_MODELS')
   chosen=[e for e in byop['C6Q_MULTIH_CONSENSUS_SELECTED']]
   ck(len(chosen)==1 and json.loads(chosen[0]['payload'])['paid_subsets']==7 and
     len(json.loads(family[1]['evidence']))>=9,'MULTIH_AFTER_ALL_REAL_DELTA')
   pub2=next(e for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==2)
   pub3=next(e for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==3)
   ck(chosen[0]['seq']<pub2['seq']<pub3['seq'],'CONSTRUCT_BEFORE_REVISION')
   for pub,f in ((pub2,family[1]),(pub3,family[2])):
    v=json.loads(pub['payload'])
    ck(v=={'rev':f['revision'],'parent':f['parent'],'models_sha':dg(json.loads(f['models'])),
             'count':len(json.loads(f['models'])),'evidence':json.loads(f['evidence'])},'PUBLISHED_H_EVENT_BIND')
   dispute=c.execute("SELECT * FROM l_inbox WHERE id='C6R:DISPUTE'").fetchone()
   source=paid.get('C6R:DISPUTE:FALLBACK')
   ck(dispute and dispute['state']=='DONE' and json.loads(dispute['result'])['mode']=='PHYSICAL_FALLBACK' and source,'PAID_DISAGREEMENT_FALLBACK')
   q=json.loads(dispute['coord'])
   ck(source['coord']==js(q) and len({pred(h,q) for h in models2})==2 and
     models3==fit(models2,[(q,source['label'])]),'PHYSICAL_DISAGREEMENT_REDUCED_H')
   ck('C6R:DISPUTE:FALLBACK' in json.loads(family[2]['evidence']),'DISPUTE_IN_NEW_FAMILY_EVIDENCE')
   started=[e for e in byop['C6Q_MULTIH_FALLBACK_DISCRIMINATED']]
   ck(len(started)==1,'DISPUTE_START_UNIQUE')
   payload=json.loads(started[0]['payload'])
   ack_dispute=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload']).get('id')=='C6R:DISPUTE:FALLBACK')
   ck(pub2['seq']<ack_dispute<started[0]['seq']<pub3['seq'] and payload['paid_id']=='C6R:DISPUTE:FALLBACK' and
     payload['old_certificates_revoked']==2 and payload['survivors']==1 and
     payload['old_revision']==2,'CLAIM12_REVOKE_BEFORE_ACTIVATE')
   ck(payload['pending_cancelled']==0,'NO_PENDING_SPECIFIC_SCENARIO_NOT_CLAIMED')
   # Independently enumerate all finite certificate points, and require
   # every currently stored source result to agree with both H and true origin.
   cert=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY revision,label"))
   ck(len(cert)==4 and all(r['status']=='REVOKED' for r in cert) and
     {r['revision'] for r in cert}=={2,3},'TWO_SCOPE_CERTS_PER_REV_FINALLY_REVOKED')
   certified=0
   from itertools import product
   for crt in cert:
    box=json.loads(crt['box']);pf=json.loads(crt['proof']);models=models2 if crt['revision']==2 else models3
    gs={k:range(v[0],v[1]+1) for k,v in box['graph'].items() if k!='vip'}
    ss={k:range(v[0],v[1]+1) for k,v in box['sql'].items()}
    points=[]
    for gv in product(*(gs[k] for k in gs)):
     for sv in product(*(ss[k] for k in ss)):
      item={'graph':dict(zip(gs,gv),vip=True),'sql':dict(zip(ss,sv))};points.append(item)
      ck(truth(item,1)==crt['label'] and all(pred(h,item)==crt['label'] for h in models),'CLAIM11_CONSENSUS_AND_PHYSICAL_SCOPE')
    ck(points and pf['points']==len(points) and pf['box']==box and
       pf['label']==crt['label'] and pf['phase']==1 and
       pf['revision']==crt['revision'] and pf['h_sha']==dg(models),'CERT_PROOF_RECOMPUTED')
    src=paid.get(crt['source'])
    ck(src and src['label']==crt['label'] and json.loads(src['coord']) in points and
       pf['anchor_sha']==src['receipt_sha'],'CERT_CONCRETE_SOURCE_YCHILD_BIND')
    certified+=len(points)
   effects=[r for r in c.execute('SELECT * FROM receiver WHERE domain=? AND id LIKE ?',('JOINT','C6R:R%:%'))]
   ck(len(effects)==4 and {r['id'] for r in effects}=={'C6R:R2:ALLOW','C6R:R2:DENY','C6R:R3:ALLOW','C6R:R3:DENY'},'FOUR_NEW_NONEXACT_CHILD_EFFECTS')
   for effect in effects:
    id=effect['id'];issue=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();outbox=c.execute('SELECT * FROM l_outbox WHERE id=?',(id,)).fetchone()
    expected_revision=2 if ':R2:' in id else 3
    crt=next((v for v in cert if v['id']==issue['certificate']),None)
    ck(issue and outbox and crt and issue['revision']==outbox['revision']==crt['revision']==expected_revision and
      issue['status']=='ACKED' and outbox['state']=='ACKED' and outbox['source_id']==crt['source'],'REVISION_CERT_AND_REAL_ACK_BIND')
    p=json.loads(outbox['payload']);point=json.loads(issue['coord']);original=paid.get(crt['source']);post=paid.get(id+':POST')
    ck(original and p['source_sha']==original['receipt_sha'] and p['cert_sha']==dg(json.loads(crt['proof'])) and
      p['label']==original['label']==issue['label']==effect['label'] and js(point)!=original['coord'],'CONCRETE_REUSE_SOURCE_AND_LABEL')
    ck(post and post['label']==effect['label']==truth(point,1) and json.loads(post['coord'])==point,'POST_PAID_PHYSICAL_MATCH')
    issued=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload']).get('id')==id)
    ack=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload']).get('id')==id)
    posted=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload']).get('id')==id+':POST')
    ck(issued<ack<posted and ((pub2['seq']<issued<ack_dispute) if expected_revision==2 else (pub3['seq']<issued)),'REVISION_ISSUE_ACK_POST_CHRONOLOGY')
    ck(not any(e['seq']<issued and e['domain']=='JOINT' and e['op']=='PAID' and json.loads(e['payload'])['coord']==point for e in events),'NONEXACT_NOT_PREPAID')
   outside=c.execute("SELECT state,result FROM l_inbox WHERE id='C6R:OUTSIDE'").fetchone()
   ck(outside and outside['state']=='DONE' and json.loads(outside['result'])['mode']=='PHYSICAL_FALLBACK' and
       'C6R:OUTSIDE:FALLBACK' in paid,'CLAIM10_OUTSIDE_PAID_FALLBACK')
   for domain in ('GRAPH','SQL'):
    others=list(c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision',(domain,)))
    ck([(r['revision'],r['status']) for r in others]==[(1,'OFF'),(2,'ACTIVE')], 'OTHER_CLASSES_UNMODIFIED_'+domain)
   ck(c.execute("SELECT count(*) FROM family WHERE domain IN ('GRAPH','SQL')").fetchone()[0]==4,'UNRELATED_CLASS_COUNT')
   report=json.loads((work/'RUN_REPORT_C6R.json').read_text())
   ck(report['status']=='PASS_LOCAL_C6R_SOURCE_CLAIM1_PLUS_LIVE_MULTIH_11_12' and report['delta_subsets']==7 and
     report['family_sizes']==[2,2,1] and report['rev2_consensus_ychild_effects']==report['rev3_ychild_effects']==2,'REPORT_MATCH_REAL_EVIDENCE')
   result={'status':'PASS_C6S_INDEPENDENT_CHECKPOINT_AND_MULTIH','selected_stage':cp_stage,'original_e1_identity_and_checkpoint_bytes':True,'matching_original_reuses':len(matching),'mismatching_original_reuses':len(mismatching),'new_source_calls_after_e2':0,
      'claim11_two_h_consensus_routed':True,'claim12_old_cert_revoked_before_rev3':True,
      'family_sizes':[2,2,1],'paid_disagreement':'C6R:DISPUTE:FALLBACK','delta_subsets':len(sub),
      'actual_new_nonexact_ychild_effects':len(effects),'paid_fallbacks':2,
      'certified_scope_points':certified,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},
      'event_chain':len(events),
      'limits':['BOUNDED_REFERENCE_PROFILE_NOT_FULL_P1','TWO_H_REDUCED_BY_ONE_PAID_DISPUTE','NO_ACTUAL_PENDING_CANCELLED_IN_THIS_RUN',
       'EMPTY_H_BRANCH_PREVIOUSLY_PROVEN_NOT_TRIGGERED','KNOWN_TRUSTED_PRIVATE_POLICY_CERTIFIER',
       'SINGLE_LOCAL_HOST','NOT_ALL_2_TO_15_VARIANTS_IN_ONE_RUN','NOT_FULL_P1']}
   (work/'AUDIT_RESULT_C6S.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
   print(js(result),flush=True);return result
 finally:
  c.close();rc.close();gc.close();sc.close()

def audit(work,code,deep=True):
 work=Path(work);variants=('NORMAL','CP3_VERSION','CP3_CONTEXT_CP2_VERSION','DUAL','ALL_CONTEXT')
 reports={v:audit_case(work/v,code,deep) for v in variants}
 fault=json.loads((work/'CP3_VERSION/FAULT_EVIDENCE.json').read_text());ck(len(fault)==1 and fault[0]['returncode']==-9 and fault[0]['where']=='SUBSET_DURABLE','REAL_SIGKILL')
 summary={'status':'PASS_INDEPENDENT_C6S_FIVE_CHECKPOINT_SCENARIOS','scenarios':5,'original_e1_bindings':5,'matching_original_reuses':5,'mismatching_original_reuses':5,'delta_subsets':sum(r['delta_subsets'] for r in reports.values()),'later_ychild_effects':sum(r['actual_new_nonexact_ychild_effects'] for r in reports.values()),'selected_stages':{v:r['selected_stage'] for v,r in reports.items()},'real_sigkills':1,'new_source_calls_after_e2':0,'stopped_no_checkpoint':1,'physical_origins':{d:sum(r['physical_origins'][d] for r in reports.values()) for d in ('GRAPH','SQL','JOINT')},'scope':'RETRIEVED_ORIGINAL_E1_CHECKPOINTS_BOUNDED_NOT_LIVE_SERVICE_MIGRATION_NOT_FULL_P1'}
 (work/'AUDIT_SUITE_C6S.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(js(summary),flush=True);return summary

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();audit(a.work,a.code)
