"""Independent executable AS_FILED claim 1(a-i) audit.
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
 if not v:raise AssertionError('AUDIT_C6P_'+msg)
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
  ck(len(rs)==1 and rs[0]['stage']=='DONE','ONE_REPAIR_CYCLE_DONE')
  data=json.loads(rs[0]['data']);sub=list(c.execute('SELECT * FROM l_subsets ORDER BY rowid'))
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
  # Verify two H -> one H, update only affected JOIN family, not graph or SQL.
  family=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
  ck(len(family)==2 and [r['revision'] for r in family]==[1,2] and [r['status'] for r in family]==['OFF','ACTIVE'],'ONE_K1_TO_KCHILD_REPAIR')
  models=json.loads(family[1]['models']);ob=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in json.loads(family[1]['evidence'])]
  ck(len(models)==1 and models[0].get('kind')=='NEW_COMPOSED' and len(fit(models,ob))==1,'REPAIRED_H_INDEPENDENT_REPLAY')
  ck(models[0]['feature']=='g.credit-s.locked' and models[0]['op']=='>=' and models[0]['threshold']==28,'NEW_RELATION_NOT_OLD_G1')
  ck(family[1]['parent']==1 and data['revision']==2,'FAMILY_REVISION_PARENT')
  cert=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"));ck(len(cert)==2 and all(x['status']=='REVOKED' for x in cert),'TWO_SCOPED_CHILD_CERTS_FINAL_OFF')
  certified=0
  for crt in cert:
   box=json.loads(crt['box']);proof=json.loads(crt['proof'])
   ranges={d:{k:range(v[0],v[1]+1) for k,v in box[d].items() if k!='vip'} for d in ('graph','sql')}
   pts=[]
   from itertools import product
   fields_g=list(ranges['graph']);fields_s=list(ranges['sql'])
   for a in product(*[ranges['graph'][k] for k in fields_g]):
    for b in product(*[ranges['sql'][k] for k in fields_s]):
     q={'graph':dict(zip(fields_g,a),vip=True),'sql':dict(zip(fields_s,b))}
     ck(truth(q,1)==crt['label'] and all(pred(h,q)==crt['label'] for h in models),'CHILD_SCOPE_KNOWN_TRUTH')
     pts.append(q)
   ck(pts and len(pts)==proof['points'] and proof['phase']==1 and proof['revision']==2 and proof['box']==box and proof['label']==crt['label'],'CHILD_PROOF_BOUND')
   ck(crt['source'] in paid,'CHILD_SOURCE_EXISTS');source=paid[crt['source']]
   ck(source['label']==crt['label'] and json.loads(source['coord']) in pts and proof['anchor_sha']==source['receipt_sha'],'CHILD_ANCHORED_TO_REAL_YCHILD')
   certified+=len(pts)
  effects=list(c.execute('SELECT * FROM receiver WHERE domain=? AND id LIKE ?',('JOINT','C6P:LATER:%')))
  ck(len(effects)==2 and {r['label'] for r in effects}=={'ALLOW','DENY'},'REAL_CHILD_DELIVERIES')
  for r in effects:
   id=r['id'];issue=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();ck(issue and id+':POST' in paid,'ISSUE_AND_POST_EXIST');q=json.loads(issue['coord']);post=paid[id+':POST']
   outbox=c.execute('SELECT * FROM l_outbox WHERE id=?',(id,)).fetchone();
   certificate=next((v for v in cert if v['id']==issue['certificate']),None)
   ck(outbox and certificate and outbox['state']=='ACKED' and outbox['revision']==2 and
      outbox['source_id']==certificate['source'] and issue['label']==r['label'] and
      outbox['source_id'] in paid and json.loads(outbox['payload'])['source_sha']==paid[outbox['source_id']]['receipt_sha'] and
      json.loads(outbox['payload'])['cert_sha']==dg(json.loads(certificate['proof'])),
      'ISSUE_REUSE_FROM_CERTIFIED_YCHILD')
   ck(post['label']==r['label']==truth(q,1) and json.loads(post['coord'])==q,'CHILD_PAID_POST_MATCH')
   pissue=next(e['seq'] for e in events if e['op']=='CROSS_PENDING' and json.loads(e['payload'])['id']==id)
   ack=next(e['seq'] for e in events if e['op']=='DURABLE_ACK' and json.loads(e['payload'])['id']==id)
   ck(pissue<ack<next(e['seq'] for e in events if e['op']=='PAID' and json.loads(e['payload']).get('id')==id+':POST'),'ISSUE_ACK_POST_CHRONOLOGY')
   ck(not any(e['seq']<pissue and e['op']=='PAID' and e['domain']=='JOINT' and json.loads(e['payload'])['coord']==q for e in events),'NEW_CHILD_NOT_PREPAID')
  routed=c.execute('SELECT state,result FROM l_inbox WHERE id=?',('C6P:FALLBACK',)).fetchone()
  ck(routed and routed['state']=='DONE' and json.loads(routed['result'])['mode']=='PHYSICAL_FALLBACK' and 'C6P:FALLBACK:FALLBACK' in paid,'REAL_PAID_OUTSIDE_CLASS')
  for domain in ('GRAPH','SQL'):
   others=list(c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision',(domain,)))
   ck([(r['revision'],r['status']) for r in others]==[(1,'OFF'),(2,'ACTIVE')],'OTHER_CLASS_PRESERVED_'+domain)
  ck(c.execute("SELECT count(*) FROM family WHERE domain IN ('GRAPH','SQL')").fetchone()[0]==4,'OTHER_CLASSES_UNMODIFIED')
  report=json.loads((work/'RUN_REPORT_C6P.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6P_ONE_REAL_ASFILED_1A_TO_1I_CYCLE' and report['subset_count']==7 and report['new_real_ychild_effects']==2,'REPORT_BOUND')
  result={'status':'PASS_INDEPENDENT_OFFLINE_ASFILED_1A_TO_1I_C6P','source_e1_before_e2':True,
   'real_downstream_wrong_y1_before_physical_y2':True,'same_physical_contract_E1_E2':True,
   'physical_delta_subsets':len(sub),'actual_late_nonexact_ychild':2,'fallback_paid':1,
   'certified_points':certified,'physical_origins':{'GRAPH':len(graph),'SQL':len(sql),'JOINT':len(join)},
   'event_chain_count':len(events),'scope':'ONE_TRUSTED_SINGLE_HOST_UNVERIFIED_ORIGINAL_K1_SANDBOX_NOT_FULL_ALL_CLAIMS'}
  (work/'AUDIT_RESULT_C6P.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
  print(js(result),flush=True);return result
 finally:
  c.close();rc.close();gc.close();sc.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();audit(a.work,a.code)
