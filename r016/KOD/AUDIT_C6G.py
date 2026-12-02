"""Independent offline verifier for C6G. Does not import RUN, JOIN adapter,
JOIN service, shared issuer or the H learner. Reconstructs evidence from signed
origin records, SQL, frozen challenge, revocation and finite proof scopes.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(x,msg):
 if not x:raise AssertionError('AUDIT_C6G_'+msg)
def readlines(p):return [json.loads(s) for s in Path(p).read_text().splitlines()]
def predicate(h,q):
 d=q['graph']['amount']-q['sql']['requested']
 if h['kind']=='OLD_INTERVAL':return 'ALLOW' if h['offset']<=d<=h['offset']+h['width'] else 'DENY'
 if d!=23:return 'DENY'
 feats={'g.credit':q['graph']['credit'],'s.locked':q['sql']['locked'],'g.credit-s.locked':q['graph']['credit']-q['sql']['locked']}
 v=feats[h['feature']]
 return 'ALLOW' if (v>=h['threshold'] if h['op']=='>=' else v<=h['threshold']) else 'DENY'
def expected(q,phase,graph_y='ALLOW',sql_y='ALLOW'):
 if graph_y!='ALLOW' or sql_y!='ALLOW':return 'DENY'
 g,s=q['graph'],q['sql']
 if g['amount']-s['requested']!=23:return 'DENY'
 return 'ALLOW' if phase==0 or g['credit']-s['locked']>=28 else 'DENY'
def new_family(pos,neg):
 pp,py=pos;nn,ny=neg
 ck((py,ny)==('ALLOW','DENY'),'PAIR_LABELS')
 fa={'g.credit':pp['graph']['credit'],'s.locked':pp['sql']['locked'],'g.credit-s.locked':pp['graph']['credit']-pp['sql']['locked']}
 fb={'g.credit':nn['graph']['credit'],'s.locked':nn['sql']['locked'],'g.credit-s.locked':nn['graph']['credit']-nn['sql']['locked']}
 models=[]
 for feature in sorted(fa):
  v,other=fa[feature],fb[feature]
  if v==other:continue
  sign='>=' if v>other else '<='
  cuts=range(other+1,v+1) if sign=='>=' else range(v,other)
  for cut in cuts:
   h={'kind':'NEW_COMPOSED','feature':feature,'op':sign,'threshold':cut,'id':f'{feature}_{sign}_{cut}'}
   if predicate(h,pp)==py and predicate(h,nn)==ny:models.append(h)
 return sorted(models,key=lambda h:h['id'])
def region(box):
 g,s=box['graph'],box['sql']
 for b,c,a,st,r,l,v in itertools.product(*(range(g[k][0],g[k][1]+1) for k in ('balance','credit','amount')),
                                        *(range(s[k][0],s[k][1]+1) for k in ('stock','reserved','locked','requested'))):
  yield {'graph':{'balance':b,'credit':c,'amount':a,'vip':True},'sql':{'stock':st,'reserved':r,'locked':l,'requested':v}}
def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'UNIFIED_C6G.sqlite');c.row_factory=sqlite3.Row
 sg=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sg.row_factory=sqlite3.Row
 jdb=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jdb.row_factory=sqlite3.Row
 wrong=sqlite3.connect(work/'WRONG_REUSE.sqlite')
 try:
  for x in (c,sg,jdb,wrong):ck(x.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'EPOCH_SCOPE')
  ck(eps['JOINT']['source_sha']==sha((code/'JOIN_SERVICE_C6G.py').read_bytes()) and
    eps['GRAPH']['source_sha']==sha((code/'SERVICE_C5H.py').read_bytes()) and
    eps['SQL']['source_sha']==sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'SERVICE_SHA_PIN')
  seq=list(c.execute('SELECT * FROM events ORDER BY seq'));prior='0'*64
  for idx,r in enumerate(seq,1):
   ck(r['seq']==idx and r['prev']==prior,'EVENT_SEQUENCE')
   digest=dg({'domain':r['domain'],'op':r['op'],'payload':json.loads(r['payload']),'prev':prior})
   ck(r['digest']==digest,'EVENT_DIGEST');prior=digest
  sqlkey=json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text());key=bytes.fromhex(sqlkey['expired_key_hex'])
  ck(sha(key)==eps['SQL']['epoch'],'SQL_KEY_EPOCH')
  joinkey=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(joinkey['expired_key_hex'])
  ck(sha(jkey)==eps['JOINT']['epoch'] and joinkey['final_phase']==1,'JOIN_KEY_EPOCH')
  proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=proto['profile_definitions'][proto['tenants']['MESH_2']]
  graph_wire=readlines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sql_wire=readlines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  graph_records=readlines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl')
  graph_proofs=readlines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl')
  sql_records=readlines(work/'LIVE_SQL/SQL_RECORDS.jsonl')
  join_records=readlines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl')
  raw_join=readlines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  original_sql={r['request_id']:r for r in sg.execute('SELECT * FROM origin_calls')}
  original_join={r['request_id']:r for r in jdb.execute('SELECT * FROM physical')}
  ck(len(graph_records)==len(graph_proofs) and len(sql_records)==len(original_sql) and len(join_records)==len(original_join), 'PHYSICAL_RECORD_COUNTS')
  graph_by={};sql_by={};join_by={}
  for r in graph_records:
   q=r['coord'];o=r['origin_receipt'];graph_by[r['id']]=r
   ck(r['epoch']==eps['GRAPH']['epoch'] and r['source_sha']==eps['GRAPH']['source_sha'],'GRAPH_SOURCE')
   ck(o['request']['tenant_id']=='MESH_2' and all(o['request'][k]==q[k] for k in ('balance','credit','amount','vip')),'GRAPH_COORD_REQUEST')
   graph=graph_from_spec(spec,q)
   flow=dinic(graph) if deep else o['max_flow']
   ck(o['graph_sha256']==dg(graph) and flow==o['max_flow'],'GRAPH_INDEPENDENT_FLOW')
   true='ALLOW' if (flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61) else 'DENY'
   ck(o['final_label']==r['label']==true and graph_proofs[o['receipt']-1]==o,'GRAPH_AUTHENTIC_WITNESS')
   # Independent primal witness check, not only reported optimum.
   capacities=collections.Counter();loads=collections.Counter();balances=[0]*graph['n']
   for u,v,cap in graph['edges']:capacities[u,v]+=cap
   for u,v,f in o['edge_flows']:
    ck(f>=0,'GRAPH_NEGATIVE_FLOW');loads[u,v]+=f;balances[u]+=f;balances[v]-=f
   ck(all(loads[edge]<=cap for edge,cap in capacities.items()) and all(edge in capacities for edge in loads),'GRAPH_FLOW_CAPACITY')
   ck(all(v==(flow if i==graph['source'] else -flow if i==graph['sink'] else 0) for i,v in enumerate(balances)),'GRAPH_FLOW_CONSERVATION')
   span=graph_wire[r['wire_start']-1:r['wire_end']]
   kinds=[x['service'] for x in span]
   expected_kinds=(['opaque_origin'] if r['mode']=='CP3' else ['prepare','opaque_origin'] if r['mode']=='CP2' else ['normalize','context','prepare','opaque_origin'])
   ck(kinds==expected_kinds and span[-1]['response']['result']==r['label'],'GRAPH_REAL_HTTP_SUFFIX')
  for r in sql_records:
   sql_by[r['id']]=r;q=r['coord'];o=r['origin_receipt'];z=original_sql.get(r['id'])
   ck(z and z['stock']==q['stock'] and z['reserved']==q['reserved'] and z['locked']==q['locked'] and z['requested']==q['requested'],'SQL_DB_COORD')
   y='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   ck(o['label']==r['label']==z['decision']==y and o['sql_row_id']==z['id'] and o['epoch']==eps['SQL']['epoch'],'SQL_PHYSICAL_LABEL')
   body={k:v for k,v in o.items() if k!='mac'}
   ck(hmac.compare_digest(hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest(),o['mac']),'SQL_MAC')
   wires=[v for v in sql_wire if v['endpoint']=='/origin' and v['request']['id']==r['id']]
   ck(len(wires)==1 and wires[0]['response']==o and wires[0]['request']['q']==q,'SQL_PHYSICAL_HTTP_TRACE')
  join_phases=[]
  for r in join_records:
   join_by[r['id']]=r;q=r['coord'];o=r['join_receipt'];z=original_join.get(r['id']);phase=o['phase']
   gr=graph_by.get('JOIN-G:'+r['id']);sr=sql_by.get('JOIN-S:'+r['id'])
   ck(gr==r['graph_receipt'] and sr==r['sql_receipt'] and dg(gr)==r['graph_receipt_sha'] and dg(sr)==r['sql_receipt_sha'],'PHYSICAL_COMPONENT_BIND')
   ck(gr['coord']==q['graph'] and sr['coord']==q['sql'] and gr['label']==r['graph_label'] and sr['label']==r['sql_label'],'PARENT_LABEL_BIND')
   ck(z and z['id']==o['seq'] and z['phase']==phase and z['coord']==js(q) and z['receipt_sha']==dg(o) and
      z['source_graph_sha']==r['graph_receipt_sha'] and z['source_sql_sha']==r['sql_receipt_sha'],'JOIN_SQL_PHYSICAL_BIND')
   ck(o['id']==r['id'] and o['coord']==q and o['epoch']==eps['JOINT']['epoch'] and phase in (0,1),'JOIN_RECEIPT_FIELDS')
   body={k:v for k,v in o.items() if k!='mac'}
   ck(hmac.compare_digest(hmac.new(jkey,js(body).encode(),hashlib.sha256).hexdigest(),o['mac']),'JOIN_MAC_AUTHENTIC')
   ck(r['label']==o['label']==z['label']==expected(q,phase,gr['label'],sr['label']),'JOIN_INDEPENDENT_STRUCTURE')
   join_phases.append(phase)
  ck(join_phases==sorted(join_phases) and join_phases.count(0)>=3 and join_phases.count(1)>=1000,'PHASE_CHANGE_SINGLE')
  joins=[r for r in raw_join if r['op']=='/join'];flips=[r for r in raw_join if r['op']=='/control/flip']
  ck(len(flips)==1 and len(joins)==len(join_records),'PHYSICAL_FLIP_ONCE')
  ctl=flips[0]['response'];payload={k:v for k,v in ctl.items() if k!='mac'}
  ck(ctl['phase']==1 and ctl['epoch']==eps['JOINT']['epoch'] and ctl['mac']==hmac.new(jkey,js(payload).encode(),hashlib.sha256).hexdigest(),'SIGNED_ADMIN_CHANGE')
  ck(all(t['response']==join_by[t['request']['id']]['join_receipt'] and t['request']['graph_receipt_sha']==join_by[t['request']['id']]['graph_receipt_sha'] for t in joins),'JOIN_HTTP_TRACE')
  paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
  for r in list(paid.values()):
   rc=json.loads(r['receipt']);ck(r['receipt_sha']==dg(rc) and r['domain'] in eps and rc['epoch']==r['epoch']==eps[r['domain']]['epoch'] and rc['id']==r['id'] and rc['label']==r['label'] and r['coord']==js(rc['coord']),'AUTHORITY_PAID_BIND')
   if r['domain']=='JOINT':ck(join_by[r['id']]==rc,'PAID_RAW_JOIN_BIND')
  fam=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
  ck(len(fam)==3 and [r['revision'] for r in fam]==[1,2,3] and [r['parent'] for r in fam]==[None,1,2] and [r['status'] for r in fam]==['OFF','OFF','ACTIVE'],'FAMILY_THREE_REVISIONS')
  h0=[{'kind':'OLD_INTERVAL','offset':off,'width':w,'id':f'OLD_{off}_{w}'} for off in range(20,28) for w in (0,1)]
  oldobs=[(json.loads(paid[x]['coord']),paid[x]['label']) for x in ('JOINT:NEG22','JOINT:E1')]
  m0=[h for h in h0 if all(predicate(h,q)==y for q,y in oldobs)]
  ck(len(m0)==2 and json.loads(fam[0]['models'])==m0,'RECONSTRUCT_OLD_H')
  ids=['JOINT:PH1:E1','JOINT:E2'];seed=[(json.loads(paid[x]['coord']),paid[x]['label']) for x in ids]
  allnew=new_family(seed[0],seed[1]);ck(len(allnew)==4,'NEW_STRUCTURAL_FAMILY_4')
  k1=json.loads(paid['JOINT:GRAPH_ONLY']['coord']);lab1=paid['JOINT:GRAPH_ONLY']['label']
  m1=[h for h in allnew if predicate(h,k1)==lab1];ck(len(m1)==2 and json.loads(fam[1]['models'])==m1,'TARGETED_DELTA_REDUCES_TO_2')
  k2=json.loads(paid['JOINT:SQL_ONLY']['coord']);lab2=paid['JOINT:SQL_ONLY']['label']
  m2=[h for h in m1 if predicate(h,k2)==lab2]
  ck(len(m2)==1 and m2[0]['feature']=='g.credit-s.locked' and m2[0]['threshold']==28 and json.loads(fam[2]['models'])==m2,'CROSS_DOMAIN_OPERATOR_1')
  required_evidence=[['JOINT:NEG22','JOINT:E1'],
    ['JOINT:PH1:E1','JOINT:E2','JOINT:GRAPH_ONLY'],
    ['JOINT:PH1:E1','JOINT:E2','JOINT:GRAPH_ONLY','JOINT:SQL_ONLY','JOINT:CROSS_VALIDATE']]
  for i,r in enumerate(fam):
   ids=json.loads(r['evidence'])
   ck(ids==required_evidence[i],'EXACT_FAMILY_PAID_LINEAGE');obs=[(json.loads(paid[x]['coord']),paid[x]['label']) for x in ids]
   ck(all(paid[x]['domain']=='JOINT' for x in ids) and all(predicate(h,q)==y for h in json.loads(r['models']) for q,y in obs),'FAMILY_SOURCE_PAID')
  evs={}
  for r in seq:evs.setdefault((r['domain'],r['op']),[]).append(r)
  flip=evs[('JOINT','C6G_ADMIN_FLIP')][0]['seq']
  reused=evs[('JOINT','C6G_REUSED_Y1_DIAGNOSTIC')][0]['seq']
  wrong_event=evs[('JOINT','DIAGNOSTIC_WRONG_CONSUMED')][0]['seq']
  e2=next(r['seq'] for r in evs[('JOINT','PAID')] if json.loads(r['payload'])['id']=='JOINT:E2')
  quarantine=evs[('JOINT','C6G_SCOPED_QUARANTINE')][0]['seq']
  published2=next(r['seq'] for r in evs[('JOINT','FAMILY_PUBLISHED')] if json.loads(r['payload'])['rev']==2)
  published3=next(r['seq'] for r in evs[('JOINT','FAMILY_PUBLISHED')] if json.loads(r['payload'])['rev']==3)
  ck(flip<reused<wrong_event<e2<quarantine<published2<published3,'CAUSAL_CHRONOLOGY')
  quarantine_payload=json.loads(evs[('JOINT','C6G_SCOPED_QUARANTINE')][0]['payload'])
  ck(quarantine_payload=={'source':'JOINT:E2','reason':'PAID_REFERENCE_MISMATCH','revoked':1,'pending_cancelled':1},'SCOPED_QUARANTINE_RECONSTRUCTED')
  ck(not any(r['domain']=='JOINT' and r['op'] in ('CROSS_PENDING','DURABLE_ACK') and flip<r['seq']<quarantine for r in seq),'NO_ISSUE_DURING_STALE_WINDOW')
  d=wrong.execute('SELECT * FROM effects').fetchall();ck(d==[('JOINT:REAL_WRONG','JOINT:PH0:SAFE','K1_DIFF23_PARENT_ALLOW','ALLOW',0,'DENY')],'PHYSICAL_REUSED_Y1_DIAGNOSTIC')
  old_pending=c.execute("SELECT status FROM issues WHERE id='JOINT:PH0:PENDING'").fetchone()
  ck(old_pending and old_pending[0]=='CANCELLED','STALE_PENDING_CANCELED')
  issues=list(c.execute("SELECT * FROM issues WHERE domain='JOINT'"));acked={r['id']:r for r in issues if r['status']=='ACKED'}
  ck(set(acked)=={'JOINT:PH0:SAFE','JOINT:NEW:ALLOW','JOINT:NEW:DENY'},'DURABLE_ISSUES')
  jcert={r['id']:r for r in c.execute("SELECT * FROM certificates WHERE domain='JOINT'")}
  ck(len(jcert)==3 and all(r['status']=='REVOKED' for r in jcert.values()),'CERT_FINAL_REVOKED')
  nscope=0
  for r in jcert.values():
   box=json.loads(r['box']);pf=json.loads(r['proof']);revision=r['revision']
   phase=0 if revision==1 else 1
   models=json.loads(fam[revision-1]['models'])
   pts=list(region(box));ck(pts and len(pts)<=250 and len(pts)==pf['points'],'CERT_REGION_COUNT')
   ck(pf['phase']==phase and pf['label']==r['label'] and pf['source_sha']==eps['JOINT']['source_sha'] and
      pf['h_sha']==dg(models) and pf['anchor_sha']==paid[r['source']]['receipt_sha'] and
      pf['parent_bindings'] and len(pf['parent_bindings'])==2,'CERT_EVIDENCE_BIND')
   for binding in pf['parent_bindings']:
    d=binding['domain'];parent_cert=c.execute('SELECT * FROM certificates WHERE id=?',(binding['id'],)).fetchone()
    ck(d in ('GRAPH','SQL') and parent_cert and parent_cert['domain']==d and
      parent_cert['revision']==2 and parent_cert['source']==binding['source'] and
      binding['proof_sha']==dg(json.loads(parent_cert['proof'])) and
      binding['epoch']==parent_cert['epoch'],'PARENT_PROOF_BINDING')
   ck(all(expected(q,phase)==r['label'] and all(predicate(h,q)==r['label'] for h in models) for q in pts),'CERTIFIER_REGION_UNIFORM')
   ck(json.loads(paid[r['source']]['coord']) in pts and paid[r['source']]['label']==r['label'],'CERT_PHYSICAL_ANCHOR')
   nscope+=len(pts)
  for ident,r in acked.items():
   y=c.execute('SELECT * FROM receiver WHERE id=?',(ident,)).fetchone();ck(y and y['label']==r['label'] and y['domain']=='JOINT','RECEIVER_ISSUE_BIND')
   issue=next(ev['seq'] for ev in evs[('JOINT','CROSS_PENDING')] if json.loads(ev['payload'])['id']==ident)
   ack=next(ev['seq'] for ev in evs[('JOINT','DURABLE_ACK')] if json.loads(ev['payload'])['id']==ident)
   post=next(ev['seq'] for ev in evs[('JOINT','PAID')] if json.loads(ev['payload'])['id']==ident+':POST')
   ck(issue<ack<post,'ISSUE_ACK_POST_ORDER')
   ck(paid[ident+':POST']['label']==r['label'] and paid[ident+':POST']['coord']==r['coord'],'POST_PAID_MATCH')
  # Frozen domain challenge: all 1024 inputs are unique and physically re-checked.
  ch=json.loads((work/'FROZEN_CHALLENGE.json').read_text());pts=ch['points']
  ck(ch.get('created_before_sources') is True and len(pts)==ch['requested']==1024 and len({js(x) for x in pts})==1024 and ch['selection_sha']==dg(pts),'FROZEN_HELDOUT_PRECOMMIT')
  rows=readlines(work/'CHALLENGE_LABELS.jsonl');ck(len(rows)==1024,'CHALLENGE_ROWS')
  errors=collections.Counter();labels=collections.Counter()
  for i,(q,r) in enumerate(zip(pts,rows)):
   rid=f'JOINT:CHALLENGE:{i:04d}';phys=paid[rid]
   actual=expected(q,1)
   ck(r['id']==rid and r['point_sha']==dg(q) and r['actual']==phys['label']==actual and json.loads(phys['coord'])==q,'CHALLENGE_SIGNED_ORIGIN_LABEL')
   ck(r['p1']==predicate(m2[0],q) and r['equal_information_learner']==r['p1'],'CHALLENGE_P1_RECONSTRUCT')
   expected_static='ALLOW' if q['graph']['amount']-q['sql']['requested']==23 else 'DENY'
   ck(r['static_prechange']==expected_static,'CHALLENGE_STATIC_METHOD')
   for name in ('p1','equal_information_learner','independent_active','static_prechange'):
    if r[name]!=actual:errors[name]+=1
   labels[actual]+=1
  independent=json.loads((work/'INDEPENDENT_BASELINE_C6G.json').read_text())
  ck(independent['counts']==[4,2,1] and independent['paid_queries']==2 and independent['independent_selector'] is True,'INDEPENDENT_LEARNER_PAID')
  h=independent['survivors'];ck(len(h)==1 and h[0]=={'col':'credit_minus_locked','sign':'>=','cut':28},'INDEPENDENT_BASELINE_RECONSTRUCT')
  for i,r in enumerate(rows):
   q=pts[i];p='ALLOW' if q['graph']['amount']-q['sql']['requested']==23 and q['graph']['credit']-q['sql']['locked']>=28 else 'DENY'
   ck(r['independent_active']==p,'INDEPENDENT_BASELINE_PREDICTION')
  report=json.loads((work/'RUN_REPORT_C6G.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6G_THREE_LIVE_STRUCTURAL_CONTRAST' and report['challenge_requested']==1024 and report['unsafe_issued_p1_observed']==0 and report['challenge_kind']=='PUBLIC_DETERMINISTIC_GRID_PRECOMMITTED_BEFORE_ORIGIN_NOT_PRIVATE_HELDOUT' and
    dict(errors)=={'static_prechange':773} and dict(labels)=={'ALLOW':251,'DENY':773},'REPORT_BASELINES')
  ck(report['physical_origins']=={'GRAPH':len(graph_records),'SQL':len(sql_records),'JOIN':len(join_records)},'REPORT_ORIGIN_COUNTS')
  ck(c.execute("SELECT status FROM family WHERE domain='GRAPH' AND revision=2").fetchone()[0]=='ACTIVE' and not evs.get(('GRAPH','TRUST_PARENT_REVOKED')),'GRAPH_UNRELATED_PRESERVED')
  ck(c.execute("SELECT status FROM certificates WHERE id='C6D:SQL:2:ALLOW'").fetchone()[0]=='REVOKED' and len(evs.get(('SQL','TRUST_PARENT_REVOKED'),[]))==1,'SQL_FINAL_DEPENDENCY_OFF')
  outcome={'status':'PASS_INDEPENDENT_OFFLINE_C6G','source':'THREE_PHYSICAL_LOCAL_ORIGINS',
   'origin_counts':dict(report['physical_origins']),'signatures_verified':len(join_records),
   'graph_dinic_recomputed':len(graph_records) if deep else 0,'sql_hmac_verified':len(sql_records),
   'event_chain_reconstructed':len(seq),'structural_family_progress':[16,4,2,1],
   'diagnostic_old_y1_consumed_before_e2':True,'scoped_quarantine_before_family_repair':True,
   'certified_points_verified':nscope,'new_physical_post_matches':3,'challenge_distinct_semantic':1024,
   'challenge_errors':dict(report['challenge_errors']),
   'independent_active_learner_equal_prediction':True,
   'trust_limits':['KNOWN_TRUSTED_LOCAL_PROGRAM_FOR_PROOF','CONTROLLED_FLIP_VISIBLE_TO_ADMIN','NO_UNIQUE_SOTA_ADVANTAGE','NOT_FULL_AS_FILED_P1']}
  (work/'AUDIT_RESULT_C6G.json').write_text(js(outcome)+'\n')
  print(js(outcome),flush=True)
  return outcome
 finally:
  c.close();sg.close();jdb.close();wrong.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();audit(a.work,a.code)
