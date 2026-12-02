"""Independent executable AS_FILED claim 1(a-i) + live 11-12 audit.
No imports of controller, producer, generator, adapter, local consumer.
Uses independent math verifiers from historical frozen AUDIT modules.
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
 if not v:raise AssertionError('AUDIT_C6Q_'+msg)
def rows(path):return [json.loads(x) for x in Path(path).read_text().splitlines()]
def valmac(key,rec):
 return hmac.compare_digest(hmac.new(key,js({k:v for k,v in rec.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),rec['mac'])
def mix(e1,e2,mask):
 x=json.loads(js(e1))
 for f in mask:
  d,k=f.split('.');x[d][k]=e2[d][k]
 return x

def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 rc=sqlite3.connect(work/'C6P_DOWNSTREAM.sqlite');rc.row_factory=sqlite3.Row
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
  recG={r['id']:r for r in g_records};recS={r['id']:r for r in sql};recJ={r['id']:r for r in join}
  ck(len(recG)==len(g_records) and len(recS)==len(sql) and len(recJ)==len(join),'UNIQUE_ORIGIN_REQUESTS')
  sr={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')};jr={r['request_id']:r for r in gc.execute('SELECT * FROM physical')}
  ck(len(sr)==len(sql) and len(jr)==len(join),'BACKEND_ORIGIN_ROW_COUNT')
  for rec in g_records:
   o=rec['origin_receipt'];ck(graph[o['receipt']-1]==o and o['final_label']==rec['label'] and all(o['request'][k]==rec['coord'][k] for k in rec['coord']),'GRAPH_SOURCE_BIND')
   suffix=g_wire[rec['wire_start']-1:rec['wire_end']]
   expected=['opaque_origin'] if rec['cp_stage']==3 else ['prepare','opaque_origin'] if rec['cp_stage']==2 else ['normalize','context','prepare','opaque_origin']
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
  ck(len(k1)==len(used)==1 and k1[0]['id']=='K1:SOURCE' and k1[0]['status']=='OFF' and used[0]['stage']=='REPAIR_STARTED','K1_LIFECYCLE')
  ck(json.loads(k1[0]['g1'])=={'parent_components_must_be_qualified':True,'bridge_difference':23,
    'vip':True,'source_trace_id':'C6L:INITIAL:E1','requires_specific_parent_epoch':True},'ORIGINAL_G1_EXECUTABLE_DESCRIPTION')
  src=k1[0];u=used[0];e1=json.loads(src['e1_state']);e2=json.loads(u['coord'])
  ck(src['e1_id'] in paid and 'C6L:INITIAL:NEG' in paid,'SOURCE_E1_EXISTS')
  ck(src['e1_id']=='C6L:INITIAL:E1' and src['e1_receipt']==paid[src['e1_id']]['receipt_sha'] and e1==json.loads(paid[src['e1_id']]['coord']) and src['y1']==paid[src['e1_id']]['label']=='ALLOW','E1_SOURCE_ASSOCIATION')
  ck(u['reference_id'] in paid,'SOURCE_E2_REFERENCE_EXISTS')
  ck(u['source']==src['e1_id'] and u['y1']==src['y1'] and u['id']=='C6P:E2' and u['y2']=='DENY' and paid[u['reference_id']]['label']=='DENY' and json.loads(paid[u['reference_id']]['coord'])==e2,'E2_PHYSICAL_CONTRAST')
  ck(e1!=e2 and e1['graph']['amount']-e1['sql']['requested']==e2['graph']['amount']-e2['sql']['requested']==23,'G1_OLD_SIGNATURE')
  ck(len({p['join_receipt']['phase'] for p in (json.loads(paid[src['e1_id']]['receipt']),json.loads(paid[u['reference_id']]['receipt']))})==1,'SAME_PHYSICAL_CONTEXT_E1_E2')
  ck(all(recJ[id]['graph_label']=='ALLOW' and recJ[id]['sql_label']=='ALLOW' for id in (src['e1_id'],u['reference_id'])),'PARENTS_BOTH_ALLOWED')
  initial=[{'kind':'OLD_INTERVAL','offset':o,'width':w,'id':f'OLD_{o}_{w}'} for o in range(20,28) for w in (0,1)]
  init_obs=[(json.loads(paid['C6L:INITIAL:NEG']['coord']),paid['C6L:INITIAL:NEG']['label']),(e1,'ALLOW')]
  left=fit(initial,init_obs)
  ck(len(left)==2 and all(pred(h,e2)=='ALLOW' for h in left),'ORIGINAL_G1_FALSE_POSITIVE')
  # True physical downstream effect, committed before physical Y2.
  effects=rc.execute('SELECT * FROM effects').fetchall();ck(len(effects)==1,'EXACT_DOWNSTREAM_EFFECT')
  item=effects[0];content={'op_id':item['op_id'],'source':item['source'],'source_receipt':item['source_receipt'],
   'request':json.loads(item['request']),'reused_y1':item['reused_y1'],'downstream_output':json.loads(item['downstream_output'])}
  ck(item['op_id']==u['id'] and item['source']==u['source'] and item['source_receipt']==src['e1_receipt'] and item['request']==u['coord'] and item['reused_y1']==u['y1'] and item['committed_sha']==u['consumer_sha']==dg(content),'REAL_DOWNSTREAM_Y1_BIND')
  ck(json.loads(u['receipt'])['sha256']==item['committed_sha'] and json.loads(u['receipt'])['effect']==content and content['downstream_output']['from']=='MEMORIZED_Y1' and content['downstream_output']['status']=='ACCEPTED','REAL_DOWNSTREAM_OUTPUT')
  eY1=[e for e in byop['C6P_REAL_DOWNSTREAM_Y1_CONSUMED'] if json.loads(e['payload']).get('id')=='C6P:E2'];eY2=[e for e in byop['PAID'] if json.loads(e['payload']).get('id')==u['reference_id']]
  eE1=[e for e in byop['PAID'] if json.loads(e['payload']).get('id')==src['e1_id']]
  ck(len(eY1)==len(eY2)==len(eE1)==1 and eE1[0]['seq']<eY1[0]['seq']<eY2[0]['seq'],'CLAIM_1A_B_C_EXECUTION_ORDER')
  body_y1=json.loads(eY1[0]['payload'])
  ck(body_y1.get('paid_join_before')==body_y1.get('paid_join_after')==2 and
     body_y1.get('consumer_sha')==item['committed_sha'] and body_y1.get('y1')=='ALLOW' and body_y1.get('source')==src['e1_id'],
     'NO_JOIN_ORIGIN_DURING_REUSE')
  quarant=next((e for e in byop['C6L_LOCAL_QUARANTINE'] if json.loads(e['payload'])['physical_id']==u['reference_id']),None)
  ck(quarant and eY2[0]['seq']<quarant['seq'] and json.loads(quarant['payload'])['reason']=='OBSERVED_CONTRADICTION_NO_ADMIN_INPUT','REAL_CONTRADICTION_CAUSES_SCOPED_QUARANTINE')
  # Every nonempty Delta subset was actually paid through frozen E1 checkpoint bridges.
  rs=list(c.execute('SELECT * FROM l_repairs'))
  ck(len(rs)==2 and all(r['stage']=='DONE' for r in rs),'TWO_REPAIRS_DONE')
  data=json.loads(rs[0]['data']);sub=list(c.execute('SELECT * FROM l_subsets WHERE job=? ORDER BY rowid',(rs[0]['id'],)))
  fields=[d+'.'+k for d,k in [('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved')] if e1[d][k]!=e2[d][k]]
  ck(data['delta_fields']==list(FIELDS)==fields and data['total_nonempty']==7 and data['subset_budget_exhaustive'] and len(sub)==7,'ALL_NONEMPTY_DELTA_MASKS')
  expected={tuple(p) for i in range(1,len(fields)+1) for p in itertools.combinations(fields,i)}
  ck({tuple(json.loads(r['mask'])) for r in sub}==expected,'DELTA_SUBSET_COVERAGE')
  for r in sub:
   mask=json.loads(r['mask']);q=mix(e1,e2,mask);rec=json.loads(r['record']);ck(r['paid_id'] in paid,'PAID_SUBSET_EXISTS');pr=paid[r['paid_id']]
   ck(json.loads(r['coord'])==q==rec['coord']==json.loads(pr['coord']) and rec['label']==pr['label'] and pr['mode']=='DELTA_SUBSET','E1_ORIGINAL_STATE_COMPLEMENT')
   ck(rec['origin_mode']=='DELTA_SUBSET' and rec['id']==r['paid_id'] and
      rec['graph_source_id']==('C6H:G:'+r['paid_id'] if 'graph.amount' in mask else 'REPAIR:1:SRC:0:G:E1') and
      rec['sql_source_id']==('C6H:S:'+r['paid_id'] if any(x.startswith('sql.') for x in mask) else 'REPAIR:1:SRC:0:S:E1'),
      'E1_CP_SOURCE_LINEAGE')
   ck(rec['graph_fields']==[x.split('.')[1] for x in mask if x.startswith('graph.')] and rec['sql_fields']==[x.split('.')[1] for x in mask if x.startswith('sql.')],'CHECKPOINT_FIELD_SELECTION')
   ck(rec['graph_stage']==(3 if 'graph.amount' in mask else 0),'GRAPH_SELECTED_LATEST_CP3')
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
  dispute=c.execute("SELECT * FROM l_inbox WHERE id='C6Q:DISPUTE'").fetchone()
  source=paid.get('C6Q:DISPUTE:FALLBACK')
  ck(dispute and dispute['state']=='DONE' and json.loads(dispute['result'])['mode']=='PHYSICAL_FALLBACK' and source,'PAID_DISAGREEMENT_FALLBACK')
  q=json.loads(dispute['coord'])
  ck(source['coord']==js(q) and len({pred(h,q) for h in models2})==2 and
    models3==fit(models2,[(q,source['label'])]),'PHYSICAL_DISAGREEMENT_REDUCED_H')
  ck('C6Q:DISPUTE:FALLBACK' in json.loads(family[2]['evidence']),'DISPUTE_IN_NEW_FAMILY_EVIDENCE')
  started=[e for e in byop['C6Q_MULTIH_FALLBACK_DISCRIMINATED']]
  ck(len(started)==1,'DISPUTE_START_UNIQUE')
  payload=json.loads(started[0]['payload'])
  ack_dispute=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload']).get('id')=='C6Q:DISPUTE:FALLBACK')
  ck(pub2['seq']<ack_dispute<started[0]['seq']<pub3['seq'] and payload['paid_id']=='C6Q:DISPUTE:FALLBACK' and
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
  effects=[r for r in c.execute('SELECT * FROM receiver WHERE domain=? AND id LIKE ?',('JOINT','C6Q:R%:%'))]
  ck(len(effects)==4 and {r['id'] for r in effects}=={'C6Q:R2:ALLOW','C6Q:R2:DENY','C6Q:R3:ALLOW','C6Q:R3:DENY'},'FOUR_NEW_NONEXACT_CHILD_EFFECTS')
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
  outside=c.execute("SELECT state,result FROM l_inbox WHERE id='C6Q:OUTSIDE'").fetchone()
  ck(outside and outside['state']=='DONE' and json.loads(outside['result'])['mode']=='PHYSICAL_FALLBACK' and
      'C6Q:OUTSIDE:FALLBACK' in paid,'CLAIM10_OUTSIDE_PAID_FALLBACK')
  for domain in ('GRAPH','SQL'):
   others=list(c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision',(domain,)))
   ck([(r['revision'],r['status']) for r in others]==[(1,'OFF'),(2,'ACTIVE')], 'OTHER_CLASSES_UNMODIFIED_'+domain)
  ck(c.execute("SELECT count(*) FROM family WHERE domain IN ('GRAPH','SQL')").fetchone()[0]==4,'UNRELATED_CLASS_COUNT')
  report=json.loads((work/'RUN_REPORT_C6Q.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6Q_SOURCE_CLAIM1_PLUS_LIVE_MULTIH_11_12' and report['delta_subsets']==7 and
    report['family_sizes']==[2,2,1] and report['rev2_consensus_ychild_effects']==report['rev3_ychild_effects']==2,'REPORT_MATCH_REAL_EVIDENCE')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6Q_SOURCE_AND_MULTIH','claim1_a_to_i_live':True,
     'claim11_two_h_consensus_routed':True,'claim12_old_cert_revoked_before_rev3':True,
     'family_sizes':[2,2,1],'paid_disagreement':'C6Q:DISPUTE:FALLBACK','delta_subsets':len(sub),
     'actual_new_nonexact_ychild_effects':len(effects),'paid_fallbacks':2,
     'certified_scope_points':certified,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},
     'event_chain':len(events),
     'limits':['TWO_H_REDUCED_BY_ONE_PAID_DISPUTE','NO_ACTUAL_PENDING_CANCELLED_IN_THIS_RUN',
      'EMPTY_H_BRANCH_PREVIOUSLY_PROVEN_NOT_TRIGGERED','KNOWN_TRUSTED_PRIVATE_POLICY_CERTIFIER',
      'SINGLE_LOCAL_HOST','NOT_ALL_2_TO_15_VARIANTS_IN_ONE_RUN','NOT_FULL_P1']}
  (work/'AUDIT_RESULT_C6Q.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
  print(js(result),flush=True);return result
 finally:
  c.close();rc.close();gc.close();sc.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--deep',action='store_false')
 a=p.parse_args();audit(a.work,a.code,deep=a.deep)
