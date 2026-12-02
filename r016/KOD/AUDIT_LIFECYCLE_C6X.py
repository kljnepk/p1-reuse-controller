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
 if not v:raise AssertionError('AUDIT_C6X_LIFECYCLE_'+msg)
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

def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids'];variant=scenario['variant'];phase=1;ck(variant=='CONSENSUS_LIFECYCLE','SCENARIO')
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
   ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and info['final_phase']==4,'PHYSICAL_SESSION_EPOCH_PHASE1')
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
    allowed=truth(q,o['phase'],gr['label'],sq['label'])
    ck(row and row['label']==o['label']==rec['label']==allowed and o['phase']==row['phase'] and o['phase'] in (1,2,4) and row['coord']==js(q) and valmac(jkey,o) and valmac(jkey,o['lease']),'JOIN_PHYSICAL_HMAC_AND_PHASE')
    t=[w for w in joinwire if w['op']=='/join' and w['request']['id']==rec['id']]
    ck(len(t)==1 and t[0]['response']==o,'JOIN_WIRE')
   controls=[i for i,w in enumerate(joinwire) if w['op']=='/control/advance'];first_join=next(i for i,w in enumerate(joinwire) if w['op']=='/join')
   ck(len(controls)==4 and controls[0]<first_join<controls[1],'INITIAL_FIXED_LATER_EXTERNAL_CHANGES')
   live_phase=0
   for w in joinwire:
    if w['op']=='/control/advance':
     live_phase+=1;ck(w['response']['phase']==live_phase and valmac(jkey,w['response']),'CONTROL_RECEIPT')
    elif w['op']=='/join':ck(w['response']['phase']==live_phase,'JOIN_EXACT_GENERATION_ORDER')
    elif w['op']=='/effect/commit' and not w['response'].get('reconciled'):ck(w['response']['phase']==live_phase,'COMMIT_CURRENT_GENERATION')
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
   ck(physical_sources[0]['id']==source_id and all(p['id'].startswith(('REPAIR:2:SOURCE:','REPAIR:3:SOURCE:')) for p in physical_sources[1:]),'ORIGINAL_NOT_REBUILT_LATER_SOURCES_DISTINCT')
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
   # Reconstruct all candidate sets from paid observations, independently of learner.
   repairs=list(c.execute('SELECT * FROM l_repairs ORDER BY rowid'))
   ck([r['id'] for r in repairs]==['REPAIR:1','REPAIR:2','REPAIR:3'] and [r['stage'] for r in repairs]==['DONE','DONE','OFF_FINAL'],'THREE_REPAIR_STAGES')
   families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
   ck([r['revision'] for r in families]==[1,2,3] and [r['parent'] for r in families]==[None,1,2] and all(r['status']=='OFF' for r in families),'FAMILY_HISTORY_FINAL_OFF')
   paid_event={json.loads(e['payload'])['id']:e['seq'] for e in byop['PAID']}
   def observations(refs):
    ck(all(i in paid for i in refs),'OBSERVATION_EXISTS')
    return [(json.loads(paid[i]['coord']),paid[i]['label']) for i in refs]
   total_subsets=0;trials={};jobs={}
   for index,r in enumerate(repairs,1):
    data=json.loads(r['data']);jobs[r['id']]=data;srcdata=data['source'];source=paid.get(srcdata['id']);ref=paid.get(data['e2_id']);current_phase={1:1,2:2,3:4}[index]
    ck(data['old_revision']==index and source and ref and source['coord']==js(srcdata['coord']) and source['label']==srcdata['label'] and ref['coord']==js(data['e2']) and ref['label']==data['e2_label']!=source['label'],'REPAIR_PHYSICAL_CONTRAST')
    source_receipt=json.loads(source['receipt']);source_state=srcdata['bridge']['src']
    ck(source_state['point']==srcdata['coord'] and source_state['graph']==source_receipt['graph_receipt'] and source_state['sql']==source_receipt['sql_receipt'],'LATER_SOURCE_STATE_BIND')
    ck(len(data['evidence'])==len(set(data['evidence'])) and all(json.loads(paid[i]['receipt'])['join_receipt']['phase']==current_phase for i in data['evidence']),'REPAIR_SINGLE_GENERATION')
    if index==1:ck(srcdata=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and data['source_trials']==0,'FIRST_REPAIR_ORIGINAL_SOURCE')
    fields=[d+'.'+f for d,f in [('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved')] if srcdata['coord'][d][f]!=data['e2'][d][f]]
    ck(data['delta_fields']==fields and data['total_nonempty']==2**len(fields)-1 and data['subset_budget_exhaustive'],'REPAIR_DELTA')
    sub=list(c.execute('SELECT * FROM l_subsets WHERE job=? ORDER BY rowid',(r['id'],)));total_subsets+=len(sub)
    ck(len(sub)==data['total_nonempty'] and not data['remaining'],'COMPLETE_SUBSETS_EACH_CYCLE')
    ck({tuple(json.loads(x['mask'])) for x in sub}=={t for n in range(1,len(fields)+1) for t in itertools.combinations(fields,n)},'SUBSET_MASKS')
    for x in sub:
     point=mix(srcdata['coord'],data['e2'],json.loads(x['mask']));trial=json.loads(x['record']);ident=x['paid_id']
     ck(x['coord']==js(point)==paid[ident]['coord'] and trial['coord']==point and trial['label']==paid[ident]['label'],'SUBSET_COMPLEMENT_PHYSICAL')
     trials[ident]=(trial,srcdata)
    source_obs=data['evidence'][:2] if index==1 else data['evidence'][:data['evidence'].index(srcdata['id'])+1]
    oldfamily=[{'kind':'OLD_INTERVAL','offset':o,'width':w,'id':f'OLD_{o}_{w}'} for o in range(20,28) for w in (0,1)]
    initial_models=fit(oldfamily,observations(source_obs)) or synth(observations(source_obs))
    if data.get('expanded'):
     ck(not fit(initial_models,observations(data['legacy_empty_evidence'])),'OLD_LANGUAGE_FALSIFIED')
     deriv=data['expanded_derivation'];rebuilt=extended(observations(data['legacy_empty_evidence']),deriv['fields'])
     prior=json.loads(families[index-1]['models']);declared=set(fields)
     fmap={'g.credit':'graph.credit','s.locked':'sql.locked','s.reserved':'sql.reserved','g.amount':'graph.amount','s.requested':'sql.requested','g.balance':'graph.balance','s.stock':'sql.stock'}
     for h in prior:
      if h.get('kind')=='LINEAR_RELATION':declared.update(t['field'] for t in h['terms'])
      if h.get('kind')=='NEW_COMPOSED':declared.update(v for k,v in fmap.items() if k in h['feature'])
     ck(deriv['fields']==sorted(declared),'FULL_DECLARED_DEPENDENCY_VOCABULARY')
     ck(rebuilt==data['expanded_initial_models'] and deriv['coefficient_vocabulary']==[-2,-1,1,2] and deriv['max_terms']==3 and deriv['candidate_count']==len(rebuilt),'INDEPENDENT_EXPANDED_LANGUAGE')
     language=c.execute('SELECT * FROM m_languages WHERE job=?',(r['id'],)).fetchone()
     ck(language and json.loads(language['models'])==rebuilt and json.loads(language['evidence'])==data['legacy_empty_evidence'] and language['state']=='EXHAUSTED','EMPTY_LANGUAGE_RECORD')
     ck(not fit(rebuilt,observations(data['evidence'])) and not extended(observations(data['evidence']),deriv['fields']),'ENTIRE_DECLARED_LANGUAGE_EMPTY')
     candidate=rebuilt
    else:candidate=initial_models
    survivors=fit(candidate,observations(data['evidence']))
    ck(survivors==data['models'] and len(survivors)==(2 if index<3 else 0),'EXACT_SURVIVORS')
    for query in c.execute('SELECT * FROM t_queries WHERE job=? ORDER BY rowid',(r['id'],)):
     before=json.loads(query['before_h']);after=json.loads(query['after_h']);q=json.loads(query['coord']);refs=json.loads(query['evidence_before'])
     ck(query['state']=='DONE' and before==fit(candidate,observations(refs)) and q==choose_independent(c,before,observations(refs)),'ACTIVE_QUERY_INDEPENDENT_SELECTION')
     ck(query['label']==paid[query['id']]['label'] and after==fit(before,[(q,query['label'])]) and len(after)<len(before),'ACTIVE_QUERY_FILTER')
     trials[query['id']]=(json.loads(query['record']),srcdata)
    checks=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(r['id'],)))
    for check in checks:
     before=json.loads(check['before_h']);after=json.loads(check['after_h']);q=json.loads(check['coord']);ident=check['id']
     ck(before and {pred(h,q) for h in before}=={check['expected']} and check['actual']==paid[ident]['label'] and check['coord']==paid[ident]['coord'] and paid[ident]['mode']=='PROSPECTIVE_GRID_VALIDATION','GRID_PAID_EXPECTATION')
     ck(after==fit(before,[(q,check['actual'])]),'GRID_FILTER')
     earlier=[i for i in data['evidence'] if paid_event[i]<paid_event[ident]]
     # Grid checks before extension belong to the old language.
     pool=candidate
     if data.get('expanded') and ident in data['legacy_empty_evidence']:pool=initial_models
     ck(before==fit(pool,observations(earlier)),'GRID_H_FROM_PRIOR_EVIDENCE')
    if index<3:
     box={d:json.loads(c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{parent}:2:ALLOW',)).fetchone()[0]) for d,parent in [('graph','GRAPH'),('sql','SQL')]}
     representative=[q for q in box_points(box) if all(q[d][f]==srcdata['coord'][d][f] for d,f in [('graph','balance'),('graph','amount'),('sql','stock'),('sql','requested')]) and q['graph']['amount']-q['sql']['requested']==23 and q['sql']['reserved']+q['sql']['locked']<=q['sql']['stock']]
     unanimous={js(q) for q in representative if len({pred(h,q) for h in survivors})==1}
     ck(len(checks)==6 and {x['coord'] for x in checks}==unanimous and all(x['expected']==x['actual'] for x in checks),'COMPLETE_UNANIMOUS_REPRESENTATIVE_VALIDATION')
     fam=families[index];ck(json.loads(fam['models'])==survivors and json.loads(fam['evidence'])==data['evidence'],'FAMILY_FROM_VALIDATED_MODELS')
     pub=next(e for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==index+1)
     ck(all(paid_event[i]<pub['seq'] for i in data['evidence']),'VALIDATION_PRECEDES_PUBLICATION')
     revoked=next(e['seq'] for e in byop['U_BRANCH_REVOKED'] if json.loads(e['payload'])['physical_id']==data['e2_id'])
     ck(paid_event[data['e2_id']]<revoked<pub['seq'] and not any(revoked<e['seq']<pub['seq'] for e in byop['CROSS_PENDING']),'NO_REUSE_IN_REPAIR_INTERVAL')
     for lab,v in data['validations'].items():ck(paid[v['id']]['label']==lab and paid[v['id']]['coord']==js(v['coord']),'EXTRA_ANCHOR_VALIDATION')
   ck(total_subsets==13,'TOTAL_THIRTEEN_SUBSETS')
   # Every intervention resumes the correct source and preserves its complement.
   store=c.execute('SELECT * FROM s_checkpoint_store').fetchone()
   ck(store and store['source_id']==source_id and store['binding_sha']==dg(bound) and store['body']==js(catalog) and store['digest']==dg(catalog),'ORIGINAL_CHECKPOINT_STORE_PRESERVED')
   for ident,(trial,source) in trials.items():
    q=trial['coord'];old=source['bridge']['src'];receipt=recJ[ident]
    gd=sorted(k for k in ('balance','credit','amount') if q['graph'][k]!=source['coord']['graph'][k]);sd=sorted(k for k in ('stock','reserved','locked','requested') if q['sql'][k]!=source['coord']['sql'][k])
    gst=3 if gd==['amount'] else 2 if gd else 0;sst=3 if sd==['requested'] else 2 if sd else 0
    ck(trial['graph_fields']==gd and trial['sql_fields']==sd and trial['graph_stage']==gst and trial['sql_stage']==sst,'LATEST_COMPATIBLE_TRIAL_CHECKPOINT')
    ck(trial['label']==paid[ident]['label'] and trial['graph_source_id']==receipt['graph_receipt']['id'] and trial['sql_source_id']==receipt['sql_receipt']['id'] and trial['graph_receipt_sha']==dg(receipt['graph_receipt']) and trial['sql_receipt_sha']==dg(receipt['sql_receipt']) and trial['join_receipt_sha']==dg(receipt['join_receipt']),'TRIAL_RECEIPTS')
    if not gd:ck(receipt['graph_receipt']==old['graph'],'UNCHANGED_GRAPH_COMPLEMENT')
    else:
     ck(trial['graph_selected']['source']==old['graph_source']['source_id'],'GRAPH_TRIAL_SOURCE_ID')
     if source['id']==source_id:
      attempt=c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(ident,)).fetchone();body=json.loads(attempt['body']);result=json.loads(attempt['result']);prep=result['prepared']
      ck(attempt['state']=='GRAPH_DONE' and attempt['digest']==dg(body) and body['binding_sha']==dg(bound) and trial['graph_selected']==body['selection'] and body['selection']['catalog']==catalog and body['selection']['selected']==catalog[gst-1]['checkpoint_id'],'ORIGINAL_RETAINED_SELECTION')
      ck(prep['request']=={**gs['request'],**q['graph']} and prep['opaque_payload']==q['graph'],'DUAL_ORIGINAL_FIELDS')
     gr=receipt['graph_receipt'];suffix=g_wire[gr['wire_start']-1:gr['wire_end']];payload=suffix[-1]['payload']
     ck(payload['opaque_payload']==q['graph'] and all(payload['request'][k]==v for k,v in q['graph'].items()),'DUAL_PHYSICAL_FIELDS')
    if not sd:ck(receipt['sql_receipt']==old['sql'],'UNCHANGED_SQL_COMPLEMENT')
    else:ck(trial['sql_selected']['request_id']==old['sql_source']['source_id'],'SQL_TRIAL_SOURCE_ID')
   # Certificate intervals and dispatch history are checked independently.
   certs={r['id']:r for r in c.execute("SELECT * FROM certificates WHERE domain='JOINT'")}
   ck(len(certs)==4 and all(r['status']=='REVOKED' for r in certs.values()),'ALL_BRANCH_CERTIFICATES_REVOKED')
   for crt in certs.values():
    proof=json.loads(crt['proof']);box=json.loads(crt['box']);h=json.loads(families[crt['revision']-1]['models']);pts=list(box_points(box));phase=crt['revision']-1
    ck(crt['source'] in paid,'CERTIFICATE_PAID_SOURCE');anchor=paid[crt['source']]
    ck(pts and all(truth(q,phase)==crt['label'] and {pred(m,q) for m in h}=={crt['label']} for q in pts),'CERTIFIED_PHYSICAL_SCOPE')
    ck(proof['phase']==phase and proof['h_sha']==dg(h) and proof['box']==box and proof['points']==len(pts) and proof['anchor_sha']==anchor['receipt_sha'] and json.loads(anchor['coord']) in pts,'CERTIFICATE_PROOF_BIND')
   cancelled={r['id']:r for r in c.execute('SELECT * FROM u_cancelled')}
   ck(set(cancelled)=={'C6X:PENDING:ONE','C6X:PENDING:TWO'},'TWO_ACTUAL_CANCELLATIONS')
   remote={r['id']:r for r in gc.execute('SELECT * FROM receiver')};local={r['id']:r for r in c.execute("SELECT * FROM receiver WHERE domain='JOINT'")}
   effect_ids={'C6X:LATE:ONE','C6X:R3:ALLOW','C6X:R3:DENY','C6X:LATE:TWO'}
   ck(set(remote)==set(local)==effect_ids,'EXACT_FOUR_EFFECTS_NO_CANCELLED_EFFECT')
   issues={r['id']:r for r in c.execute("SELECT * FROM issues WHERE domain='JOINT'")};outboxes={r['id']:r for r in c.execute('SELECT * FROM l_outbox')};dispatch={r['id']:r for r in c.execute('SELECT * FROM u_dispatch')}
   ck(set(issues)==set(outboxes)==effect_ids|set(cancelled) and set(dispatch)==effect_ids,'ISSUE_OUTBOX_DISPATCH_COVERAGE')
   revoke_events={e['seq']:json.loads(e['payload']) for e in byop['U_BRANCH_REVOKED']}
   for ident,box in outboxes.items():
    issue=issues[ident];payload=json.loads(box['payload']);crt=certs[issue['certificate']];anchor=paid[crt['source']]
    ck(box['revision']==issue['revision']==crt['revision'] and payload['coord']==json.loads(issue['coord']) and payload['id']==ident and payload['label']==issue['label']==crt['label']==anchor['label'] and box['source_id']==anchor['id'] and payload['source_sha']==anchor['receipt_sha'] and payload['cert_sha']==dg(json.loads(crt['proof'])),'OUTBOX_AUTHORITY_BIND')
    ck(anchor['coord']!=issue['coord'] and valmac(jkey,payload['lease']) and payload['lease']['phase']==crt['revision']-1,'NONEXACT_REUSE_LEASE')
    issued=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==ident)
    crtev=next(e['seq'] for e in byop['CERTIFIED'] if json.loads(e['payload'])['id']==crt['id'])
    ck(crtev<issued,'CERTIFY_BEFORE_ISSUE')
    revocations=[seq for seq,v in revoke_events.items() if crt['id'] in v['revoked']];ck(len(revocations)==1 and issued<revocations[0],'ISSUE_DURING_AUTHORITY')
    if ident in cancelled:
     rec=cancelled[ident];event_body=revoke_events.get(rec['event_seq'])
     ck(box['state']==issue['status']=='CANCELLED' and rec['payload_sha']==dg(payload) and rec['revision']==box['revision'] and rec['request_id']==box['request_id'],'CANCELLED_BIND')
     ck(event_body and ident in event_body['cancelled'] and rec['physical_id']==event_body['physical_id'] and paid_event[rec['physical_id']]<rec['event_seq'],'CANCEL_AFTER_PHYSICAL_CONTRADICTION')
     ck(not any(w['op']=='/effect/commit' and w['request']['id']==ident for w in joinwire),'CANCELLED_NEVER_SENT')
     inbox=c.execute('SELECT * FROM l_inbox WHERE id=?',(box['request_id'],)).fetchone();result=json.loads(inbox['result'])
     ck(inbox['state']=='DONE' and result['mode']=='PHYSICAL_FALLBACK' and result['physical_id'] in paid and paid_event[result['physical_id']]>rec['event_seq'],'CANCELLED_REQUEST_PAID_FALLBACK')
    else:
     rec=remote[ident];reply=json.loads(rec['receipt']);ack=json.loads(box['response']);d=dispatch[ident]
     ck(box['state']==issue['status']=='ACKED' and d['payload_sha']==dg(payload) and d['revision']==box['revision'] and issued<d['event_seq']<revocations[0],'DISPATCH_BEFORE_REVOCATION')
     start=next(e for e in byop['U_SEND_STARTED'] if e['seq']==d['event_seq']);ck(json.loads(start['payload'])=={'id':ident,'payload_sha':dg(payload),'revision':box['revision']},'DISPATCH_JOURNAL')
     ck(rec['coord']==issue['coord'] and rec['label']==issue['label'] and reply['phase']==rec['phase']==payload['lease']['phase'] and valmac(jkey,reply),'REMOTE_EFFECT_RECEIPT')
     ck(all(reply[k]==payload[k] for k in ('id','coord','label','cert_sha','source_sha')) and reply['lease_sha']==dg(payload['lease']),'REMOTE_EFFECT_PAYLOAD')
     ck({k:v for k,v in ack.items() if k!='reconciled'}==reply,'ACK_MATCHES_PHYSICAL_EFFECT')
     ck(bool(ack.get('reconciled'))==(ident=='C6X:LATE:TWO'),'ACK_RECONCILIATION_FLAG')
     requests=[w for w in joinwire if w['op']=='/effect/commit' and w['request']['id']==ident]
     ck(len(requests)==(2 if ident=='C6X:LATE:TWO' else 1) and all(w['request']==payload for w in requests),'EXACT_IDEMPOTENT_DISPATCH')
     ck(sum(w['response'].get('reconciled') is True for w in requests)==(1 if ident=='C6X:LATE:TWO' else 0),'PHYSICAL_RECONCILIATION')
     ackseq=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==ident)
     expected_ack=dg({'id':ident,'domain':'JOINT','revision':issue['revision'],'epoch':issue['epoch'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate']})
     ck(local[ident]['label']==issue['label'] and local[ident]['receipt_sha']==expected_ack and json.loads(next(e['payload'] for e in byop['DURABLE_ACK'] if e['seq']==ackseq))=={'id':ident,'receipt_sha':expected_ack},'LOCAL_ACK_HISTORY_BIND')
     post=paid[ident+':POST'];ck(post['coord']==issue['coord'] and ackseq<paid_event[post['id']],'LATE_REFERENCE_AFTER_ACK')
     if ident.startswith('C6X:LATE:'):
      ck(post['label']!=issue['label'],'ACTUAL_LATE_CONTRADICTION')
      revoke=next((seq for seq,v in revoke_events.items() if v['physical_id']==post['id']),None)
      ck(revoke and paid_event[post['id']]<revoke,'LATE_CONTRADICTION_REVOKES')
     else:ck(post['label']==issue['label'],'RECOVERED_REUSE_CONFIRMED')
   ck(len(byop['U_RECONCILE_STARTED'])==1 and json.loads(byop['U_RECONCILE_STARTED'][0]['payload'])['id']=='C6X:LATE:TWO','ONE_UNCERTAIN_RECONCILIATION')
   # Check actual pre-crash persisted states, not only final cancellation counters.
   for name,pending,committed,state in [('ACK_WITH_PENDING.sqlite','C6X:PENDING:ONE','C6X:LATE:ONE','ACKED'),('REMOTE_WITH_PENDING.sqlite','C6X:PENDING:TWO','C6X:LATE:TWO','SENDING')]:
    snap=sqlite3.connect(work/'SNAPSHOTS'/name);snap.row_factory=sqlite3.Row
    try:
     ck(snap.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SNAPSHOT_INTEGRITY')
     old=snap.execute('SELECT * FROM l_outbox WHERE id=?',(pending,)).fetchone();i=snap.execute('SELECT * FROM issues WHERE id=?',(pending,)).fetchone()
     ck(old and old['state']=='INTENT' and i['status']=='PENDING' and not snap.execute('SELECT 1 FROM u_dispatch WHERE id=?',(pending,)).fetchone(),'ACTUAL_UNSENT_PRECRASH_PENDING')
     ck(old['payload']==outboxes[pending]['payload'] and old['revision']==outboxes[pending]['revision'],'PRECRASH_PENDING_PAYLOAD_BIND')
     ck(snap.execute('SELECT state FROM l_outbox WHERE id=?',(committed,)).fetchone()[0]==state,'ACTUAL_COMMITTED_OR_UNCERTAIN_SNAPSHOT')
    finally:snap.close()
   terminal=list(c.execute('SELECT * FROM u_terminal'));ck(len(terminal)==1 and terminal[0]['job']=='REPAIR:3','ONE_TERMINAL_EMPTY')
   body=json.loads(terminal[0]['body']);ck(body==json.loads(byop['U_TERMINAL_EMPTY'][0]['payload']) and terminal[0]['event_seq']==byop['U_TERMINAL_EMPTY'][0]['seq'] and body['models']==[] and body['mode']=='SAFE_FALLBACK' and body['evidence']==jobs['REPAIR:3']['evidence'],'TERMINAL_EMPTY_BIND')
   snap=sqlite3.connect(work/'SNAPSHOTS/TERMINAL_EMPTY.sqlite')
   try:
    ck(json.loads(snap.execute("SELECT value FROM l_state WHERE key='mode'").fetchone()[0])=='SAFE_FALLBACK' and not snap.execute("SELECT 1 FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone() and not snap.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING')").fetchone(),'EMPTY_DURABLE_SNAPSHOT')
   finally:snap.close()
   ck(not any(e['seq']>terminal[0]['event_seq'] for op in ('FAMILY_PUBLISHED','CERTIFIED','CROSS_PENDING','U_SEND_STARTED') for e in byop[op] if e['domain']=='JOINT'),'NO_AUTHORITY_AFTER_EMPTY')
   for ident in ('C6X:EMPTY:FALLBACK:0','C6X:EMPTY:FALLBACK:1'):
    row=c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();result=json.loads(row['result']);p=paid[result['physical_id']]
    ck(row['state']=='DONE' and result['mode']=='PHYSICAL_FALLBACK' and result['label']==p['label'] and row['coord']==p['coord'] and paid_event[p['id']]>terminal[0]['event_seq'] and ident not in issues,'POST_EMPTY_REAL_FALLBACK')
   ck(json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'UNRELATED_CLASSES_UNCHANGED')
   faults=json.loads((work/'FAULTS_C6X.json').read_text());wanted=['ACK_BEFORE_POST','QUARANTINE_DURABLE','REMOTE_COMMIT','EMPTY_DURABLE']
   ck(len(faults)==4 and [f['where'] for f in faults]==wanted and all(f['returncode']==-9 for f in faults),'FOUR_REAL_SIGKILLS')
   boots=[r['pid'] for r in c.execute('SELECT pid FROM l_boots')]
   for f in faults:
    ck(f['pid'] in boots and f['marker']['pid']==f['pid'],'FAULT_CONTROLLER_PID')
    prefix=[list(e) for e in events[:f['marker']['events_count']]];ck(dg(prefix)==f['marker']['events_digest'],'FAULT_EVENT_PREFIX')
   report=json.loads((work/'RUN_REPORT_C6X.json').read_text());ck(report['cancelled_pending']==2 and report['remote_effects']==4 and report['final_mode']=='SAFE_FALLBACK' and report['final_revision']==3 and report['real_sigkills']==4,'REPORT_BIND')
   result={'status':'PASS_INDEPENDENT_C6X_LIFECYCLE_CONTINUOUS_LIFECYCLE','cancelled_actual_pending':2,'retained_physical_effects':4,'late_contradictions':2,'recovered_revision':3,'terminal_empty_h':True,'post_empty_physical_fallbacks':2,'reconciled_remote_effects':1,'real_sigkills':4,'delta_subsets':total_subsets,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},'scope':'ONE_CONTINUOUS_CONTROLLER_BRANCH_BOUNDED_NOT_FULL_P1','limits':['KNOWN_PRIVATE_CONTRACT_CERTIFIER','SINGLE_HOST','LIVE_SERVICES_REMAIN_RUNNING','FINITE_DECLARED_LINEAR_LANGUAGE','NO_FULL_P1_COMPLETENESS_OR_SOTA_CLAIM']}
   (work/'AUDIT_RESULT_C6X_LIFECYCLE.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True);return result
 finally:c.close();rc.close();gc.close();sc.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();audit(a.work,a.code)
