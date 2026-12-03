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
 if not v:raise AssertionError('AUDIT_C6X_CONTEXT_'+msg)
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
 config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());scenario=json.loads((work/'SCENARIO.json').read_text());ids=scenario['ids'];variant=scenario['variant'];phase=1;ck(variant=='CONTEXT','SCENARIO')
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
   ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and info['final_phase']==3,'PHYSICAL_SESSION_EPOCH_PHASE1')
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
    ck(row and row['label']==o['label']==rec['label']==allowed and o['phase']==row['phase'] and o['phase'] in (1,3) and row['coord']==js(q) and valmac(jkey,o) and valmac(jkey,o['lease']),'JOIN_PHYSICAL_HMAC_AND_PHASE')
    t=[w for w in joinwire if w['op']=='/join' and w['request']['id']==rec['id']]
    ck(len(t)==1 and t[0]['response']==o,'JOIN_WIRE')
   controls=[i for i,w in enumerate(joinwire) if w['op']=='/control/advance'];first_join=next(i for i,w in enumerate(joinwire) if w['op']=='/join')
   ck(len(controls)==3 and controls[0]<first_join<controls[1],'INITIAL_FIXED_LATER_EXTERNAL_CHANGES')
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
   repairs=list(c.execute('SELECT * FROM l_repairs'));ck(len(repairs)==1 and repairs[0]['stage']=='DONE','ONE_REPAIR_ONLY');data=json.loads(repairs[0]['data'])
   ck(data['source']=={'id':source_id,'coord':e1,'label':src['y1'],'bridge':bridge} and data['source_trials']==0,'ORIGINAL_REPAIR_ONLY')
   sub=list(c.execute('SELECT * FROM l_subsets ORDER BY rowid'));fields=['graph.amount','sql.locked','sql.requested']
   ck(data['delta_fields']==fields and len(sub)==7 and not data['remaining'] and {tuple(json.loads(r['mask'])) for r in sub}=={t for n in range(1,4) for t in itertools.combinations(fields,n)},'COMPLETE_SUBSETS')
   for r in sub:
    q=mix(e1,e2,json.loads(r['mask']));p=paid[r['paid_id']];trial=json.loads(r['record']);ck(r['coord']==p['coord']==js(q) and trial['coord']==q and trial['label']==p['label'],'SUBSET_COMPLEMENT')
   observed=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in data['evidence']]
   candidate=synth(observed[:2]);h=fit(candidate,observed)
   ck(len(h)==2 and h==data['models'] and all(json.loads(paid[i]['receipt'])['join_receipt']['phase']==1 for i in data['evidence']),'INITIAL_CONSENSUS_FROM_PAID')
   families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"));ck(len(families)==2 and all(r['status']=='OFF' for r in families) and json.loads(families[1]['models'])==h,'NONEMPTY_FAMILY_OFF')
   certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY id"));ck(len(certs)==2 and all(r['revision']==2 and r['status']=='REVOKED' for r in certs),'OLD_CERTIFICATES_REVOKED')
   for crt in certs:
    proof=json.loads(crt['proof']);box=json.loads(crt['box']);points=list(box_points(box));anchor=paid[crt['source']]
    ck(points and all(truth(q,1)==crt['label'] and {pred(m,q) for m in h}=={crt['label']} for q in points),'OLD_CERT_VALID_SCOPE')
    ck(proof['phase']==1 and proof['h_sha']==dg(h) and proof['box']==box and proof['points']==len(points) and proof['anchor_sha']==anchor['receipt_sha'],'OLD_CERT_PROOF_BIND')
   fs=list(c.execute('SELECT * FROM x_context_fences'));ck(len(fs)==1,'ONE_CONTEXT_FENCE');f=fs[0];b=json.loads(f['body']);ev=byop['X_CONTEXT_FENCED'];ck(len(ev)==1 and f['event_seq']==ev[0]['seq'] and json.loads(ev[0]['payload'])==b and f['digest']==dg(b),'FENCE_EVENT_BIND')
   pending='C6X:CTX:PENDING';incoming='C6X:CTX:NEW';monitor=c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(b['ticket'],)).fetchone();p=paid[b['physical_id']];o=json.loads(p['receipt'])['join_receipt']
   expected={'request_id':incoming,'ticket':incoming+':MON:1','physical_id':p['id'],'physical_sha':p['receipt_sha'],'old_revision':2,'old_phase':1,'new_phase':3,'same_label':p['label'],'revoked':[r['id'] for r in certs],'cancelled':[pending],'mode':'SAFE_FALLBACK','reason':'PHYSICAL_CONTEXT_OUTSIDE_CERTIFICATE'}
   ck(b==expected and f['request_id']==incoming,'EXACT_CONTEXT_CAUSE')
   ck(monitor and monitor['state']=='PASS' and monitor['domain']=='JOINT' and monitor['revision']==2 and monitor['expected']==monitor['actual']==p['label'] and monitor['physical_id']==p['id'] and monitor['receipt_sha']==p['receipt_sha'] and p['mode']=='GUARD_CANARY' and o['phase']==o['lease']['phase']==3,'SAME_LABEL_PHYSICAL_NEW_GENERATION')
   observed_event=events[monitor['observation_event']-1];ck(observed_event['op']=='PAID' and json.loads(observed_event['payload'])['id']==p['id'] and monitor['armed_event']<observed_event['seq']<f['event_seq'],'OBSERVED_BEFORE_FENCE')
   cancelled=list(c.execute('SELECT * FROM u_cancelled'));ck(len(cancelled)==1,'ONE_ACTUAL_CANCELLATION');cancel=cancelled[0]
   out=c.execute('SELECT * FROM l_outbox WHERE id=?',(pending,)).fetchone();issue=c.execute('SELECT * FROM issues WHERE id=?',(pending,)).fetchone()
   ck(out and issue and out['state']==issue['status']=='CANCELLED' and out['revision']==issue['revision']==2 and cancel['id']==pending and cancel['physical_id']==p['id'] and cancel['event_seq']==f['event_seq'] and cancel['payload_sha']==dg(json.loads(out['payload'])),'CANCELLED_UNSENT_BIND')
   ck(not list(c.execute('SELECT * FROM u_dispatch')) and not list(c.execute("SELECT * FROM receiver WHERE domain='JOINT'")) and not list(gc.execute('SELECT * FROM receiver')) and not any(w['op']=='/effect/commit' for w in joinwire),'NO_CANCELLED_PHYSICAL_EFFECT')
   for name,fenced in [('CONTEXT_PENDING.sqlite',False),('CONTEXT_BEFORE_FENCE.sqlite',False),('CONTEXT_FENCED.sqlite',True)]:
    snap=sqlite3.connect(work/'SNAPSHOTS'/name);snap.row_factory=sqlite3.Row
    try:
     ck(snap.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SNAPSHOT_INTEGRITY')
     old=snap.execute('SELECT * FROM l_outbox WHERE id=?',(pending,)).fetchone();ck(old and old['payload']==out['payload'] and old['state']==('CANCELLED' if fenced else 'INTENT') and not list(snap.execute('SELECT * FROM u_dispatch')),'ACTUAL_UNSENT_SNAPSHOTS')
     ck(json.loads(snap.execute("SELECT value FROM l_state WHERE key='mode'").fetchone()[0])==('SAFE_FALLBACK' if fenced else 'READY'),'SNAPSHOT_MODE')
     ck(snap.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==(0 if fenced else 2),'SNAPSHOT_CERT_AUTHORITY')
     ck(snap.execute('SELECT body FROM r_original_e1').fetchone()[0]==js(bound),'SNAPSHOT_ORIGINAL_UNCHANGED')
     if name=='CONTEXT_BEFORE_FENCE.sqlite':ck(json.loads(snap.execute("SELECT value FROM l_state WHERE key='latest_lease'").fetchone()[0])==o['lease'],'SNAPSHOT_LIVE_LEASE')
    finally:snap.close()
   for ident in (pending,incoming):
    r=c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();result=json.loads(r['result']);ck(isinstance(result,dict) and result.get('physical_id') in paid,'FALLBACK_PHYSICAL_RECORD_REQUIRED');phys=paid[result['physical_id']]
    ck(r['state']=='DONE' and result=={'mode':'PHYSICAL_FALLBACK','physical_id':phys['id'],'label':phys['label']} and r['coord']==phys['coord'] and json.loads(phys['receipt'])['join_receipt']['phase']==3,'CONTEXT_PHYSICAL_FALLBACK')
    ck(next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==phys['id'])>f['event_seq'],'FALLBACK_AFTER_FENCE')
   ck(not any(e['seq']>f['event_seq'] for op in ('FAMILY_PUBLISHED','CERTIFIED','CROSS_PENDING','U_SEND_STARTED') for e in byop[op] if e['domain']=='JOINT'),'NO_STALE_AUTHORITY_AFTER_FENCE')
   ck(not list(c.execute('SELECT * FROM u_terminal')),'CONTEXT_IS_NOT_EMPTY_H')
   ck(json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'OTHER_CLASSES_PRESERVED')
   faults=json.loads((work/'FAULTS_C6X.json').read_text());ck([r['where'] for r in faults]==['INTENT_DURABLE','CONTEXT_BEFORE_FENCE','CONTEXT_FENCE_DURABLE'] and all(r['returncode']==-9 for r in faults),'THREE_REAL_SIGKILLS')
   for fault in faults:ck(dg([list(e) for e in events[:fault['marker']['events_count']]])==fault['marker']['events_digest'],'FAULT_EVENT_PREFIX')
   result={'status':'PASS_INDEPENDENT_C6X_SAME_LABEL_CONTEXT','cancelled_actual_pending':1,'physical_fallbacks':2,'same_canary_label':p['label'],'old_phase':1,'new_phase':3,'family_nonempty_but_off':True,'real_sigkills':3,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)}}
   (work/'AUDIT_RESULT_C6X_CONTEXT.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result
 finally:c.close();rc.close();gc.close();sc.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();audit(a.work,a.code)
