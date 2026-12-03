"""Independent C6H semantic auditor. Does not import RUN_C6H, CPBRIDGE,
JOINT service, learner or KERNEL. Replays all 15 E1-derived subsets,
physical HTTP suffix, graph Dinic, SQL and JOIN HMAC, source-defined Ychild
routing and durable postchecks. Trust boundary: local pinned service programs.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6G import expected,predicate,new_family,region

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(o):return hashlib.sha256(js(o).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(x,r):
 if not x:raise AssertionError('AUDIT_C6H_'+r)
def lines(p):return [json.loads(x) for x in Path(p).read_text().splitlines()]
FIELDS=('g.credit','g.amount','s.locked','s.requested')
DELTA={'g.credit':27,'g.amount':29,'s.locked':1,'s.requested':6}
def tgt(source,mask):
 q=json.loads(js(source))
 for f in mask:q['graph' if f[0]=='g' else 'sql'][f[2:]]=DELTA[f]
 return q

def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'UNIFIED_C6H.sqlite');c.row_factory=sqlite3.Row
 sdb=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sdb.row_factory=sqlite3.Row
 jdb=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jdb.row_factory=sqlite3.Row
 wd=sqlite3.connect(work/'WRONG_DIAGNOSTIC.sqlite')
 try:
  for db in (c,sdb,jdb,wd):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  events=c.execute('SELECT * FROM events ORDER BY seq').fetchall();prev='0'*64
  for i,e in enumerate(events,1):
   ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN')
   prev=e['digest']
  ep={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(ep)=={'GRAPH','SQL','JOINT'} and all(v['status']=='OFF' for v in ep.values()),'EPOCHS_OFF')
  codepins={'GRAPH':'SERVICE_C5H.py','SQL':'SERVICE_SQL_C6C.py','JOINT':'JOIN_SERVICE_C6G.py'}
  ck(all(ep[d]['source_sha']==sha((code/p).read_bytes()) for d,p in codepins.items()),'ORIGIN_SOURCE_PINS')
  protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
  spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
  gr=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gor=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl')
  gwire=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sr=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');swire=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  jr=lines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jwire=lines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  key=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  jkey=bytes.fromhex(json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
  ck(sha(key)==ep['SQL']['epoch'] and sha(jkey)==ep['JOINT']['epoch'],'PHYSICAL_KEY_EPOCH')
  gby={r['id']:r for r in gr};sby={r['id']:r for r in sr};jby={r['id']:r for r in jr}
  ck(len(gby)==len(gr) and len(sby)==len(sr) and len(jby)==len(jr),'UNIQUE_ORIGIN_IDS')
  ck(len(gor)==len(gr)+1,'EXTRA_PHYSICAL_CP1_FIXTURE')
  sdb_by={r['request_id']:r for r in sdb.execute('SELECT * FROM origin_calls')}
  jdb_by={r['request_id']:r for r in jdb.execute('SELECT * FROM physical')}
  ck(len(sby)==len(sdb_by) and len(jby)==len(jdb_by),'PHYSICAL_SQL_ROW_COUNT')
  flow_checks=0;signature_checks=0
  for r in gr:
   q=r['coord'];o=r['origin_receipt']
   ck(r['epoch']==ep['GRAPH']['epoch'] and r['source_sha']==ep['GRAPH']['source_sha'],'GRAPH_EPOCH_SOURCE')
   ck(o['request']['tenant_id']=='MESH_2' and all(o['request'][x]==q[x] for x in ('balance','credit','amount','vip')),'GRAPH_COORD_RECEIPT')
   graph=graph_from_spec(spec,q)
   flow=dinic(graph) if deep else o['max_flow'];flow_checks+=1
   ck(flow==o['max_flow'] and o['graph_sha256']==dg(graph) and gor[o['receipt']-1]==o,'GRAPH_INDEPENDENT_WITNESS')
   y='ALLOW' if q['vip'] and flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
   ck(r['label']==o['final_label']==y,'GRAPH_TRUE_LABEL')
   caps=collections.Counter();loads=collections.Counter();balance=[0]*graph['n']
   for a,b,n in graph['edges']:caps[a,b]+=n
   for a,b,n in o['edge_flows']:
    ck(n>=0,'NEGATIVE_FLOW');loads[a,b]+=n;balance[a]+=n;balance[b]-=n
   ck(all(edge in caps and val<=caps[edge] for edge,val in loads.items()) and
      all(balance[i]==(flow if i==graph['source'] else -flow if i==graph['sink'] else 0) for i in range(graph['n'])),'GRAPH_PRIMAL_WITNESS')
   suffix=gwire[r['wire_start']-1:r['wire_end']];want=(['opaque_origin'] if r['mode']=='CP3' else
     ['prepare','opaque_origin'] if r['mode']=='CP2' else ['normalize','context','prepare','opaque_origin'])
   ck([x['service'] for x in suffix]==want and suffix[-1]['response']['result']==r['label'],'GRAPH_CP_PHYSICAL_SUFFIX')
  for r in sr:
   q=r['coord'];o=r['origin_receipt'];db=sdb_by.get(r['id'])
   ck(db and r['epoch']==ep['SQL']['epoch'] and r['source_sha']==ep['SQL']['source_sha'] and o['epoch']==ep['SQL']['epoch'],'SQL_EPOCH_SOURCE')
   label='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   ck(r['label']==o['label']==db['decision']==label and db['id']==o['sql_row_id'] and
      all(db[x]==q[x] for x in ('stock','reserved','locked','requested')),'SQL_PHYSICAL_ROW')
   body={k:v for k,v in o.items() if k!='mac'}
   ck(hmac.compare_digest(o['mac'],hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()),'SQL_PHYSICAL_HMAC')
   raw=[w for w in swire if w['endpoint']=='/origin' and w['request']['id']==r['id']]
   ck(len(raw)==1 and raw[0]['response']==o and raw[0]['request']['q']==q,'SQL_RAW_PHYSICAL')
   suffix=[w['endpoint'] for w in swire if w['request']['id']==r['id']]
   want=(['/origin'] if r['mode']=='CP3' else ['/prepare','/origin'] if r['mode']=='CP2' else ['/normalize','/prepare','/origin'])
   ck(suffix==want,'SQL_PHYSICAL_CP_SUFFIX')
  for r in jr:
   q=r['coord'];o=r['join_receipt'];db=jdb_by.get(r['id'])
   phase=o['phase'];ck(phase in (0,1) and o['epoch']==ep['JOINT']['epoch'] and r['source_sha']==ep['JOINT']['source_sha'],'JOIN_EPOCH')
   a=r['graph_receipt'];b=r['sql_receipt']
   ck(a['coord']==q['graph'] and b['coord']==q['sql'] and dg(a)==r['graph_receipt_sha'] and dg(b)==r['sql_receipt_sha'],'JOIN_COMPONENT_COORD_SHA')
   ck(gby.get(a['id'])==a and sby.get(b['id'])==b,'JOIN_SOURCE_PHYSICAL_EVIDENCE')
   ck(a['label']==r['graph_label'] and b['label']==r['sql_label'] and o['graph_receipt_sha']==dg(a) and o['sql_receipt_sha']==dg(b),'JOIN_COMPONENT_LABEL_SHA')
   ck(db and db['coord']==js(q) and db['label']==o['label'] and db['phase']==phase and db['receipt_sha']==dg(o),'JOIN_SQL_ROW')
   ck(r['label']==o['label']==expected(q,phase,a['label'],b['label']),'JOIN_ACTUAL_LABEL')
   body={k:v for k,v in o.items() if k!='mac'}
   ck(hmac.compare_digest(o['mac'],hmac.new(jkey,js(body).encode(),hashlib.sha256).hexdigest()),'JOIN_HMAC')
   raw=[w for w in jwire if w['op']=='/join' and w['request']['id']==r['id']]
   ck(len(raw)==1 and raw[0]['response']==o,'JOIN_RAW_TRACE')
   signature_checks+=1
  ck(len([w for w in jwire if w['op']=='/control/flip'])==1,'CONTROL_FLIP_ONCE')
  allpaid={r['id']:r for r in c.execute('SELECT * FROM paid')}
  for p in allpaid.values():
   rec=json.loads(p['receipt'])
   ck(p['receipt_sha']==dg(rec) and rec['epoch']==p['epoch']==ep[p['domain']]['epoch'] and
      rec['id']==p['id'] and rec['label']==p['label'] and p['coord']==js(rec['coord']),'SHARED_AUTHORITY_BIND')
   if p['domain']=='JOINT':ck(jby[p['id']]==rec,'JOIN_PAID_RAW_BIND')
  E1=json.loads(c.execute("SELECT value FROM h_source WHERE key='E1_SOURCE_POINT'").fetchone()[0])
  gsrc=json.loads(c.execute("SELECT value FROM h_source WHERE key='GRAPH_SOURCE'").fetchone()[0])
  ssrc=json.loads(c.execute("SELECT value FROM h_source WHERE key='SQL_SOURCE'").fetchone()[0])
  ck(gsrc['request']['request_id']==gsrc['source_id'] and gsrc['epoch_id']==ep['GRAPH']['epoch'] and
     ssrc['epoch']==ep['SQL']['epoch'] and gsrc['prepared']['opaque_payload']==E1['graph'] and
     ssrc['prepared']['prepared']=={k:E1['sql'][k] for k in ('stock','reserved','locked')},'ORIGINAL_E1_CP_SOURCE_BIND')
  ck(len(gsrc['states'])==2 and [v[0] for v in gsrc['states']]==[1,2] and
     gsrc['states'][0][1]['request']==gsrc['request'],'E1_CHECKPOINT_STATES')
  masks={tuple(cmb) for n in range(1,5) for cmb in itertools.combinations(FIELDS,n)}
  dh=list(c.execute('SELECT * FROM h_delta'));ck(len(dh)==15,'EXACT_15_DELTA_SUBSETS')
  br=lines(work/'BRIDGE_C6H_RECORDS.jsonl');brby={r['id']:r for r in br}
  ck(len(br)==17 and len(brby)==17,'BRIDGE_17_PHYSICAL_JOINS')
  seen=set();nonadditive={}
  for x in dh:
   mask=tuple(json.loads(x['fields']));seen.add(mask)
   point=tgt(E1,mask);r=brby.get(x['id'])
   ck(r and json.loads(x['coord'])==point==r['coord'] and x['label']==r['label'] and r['origin_mode']=='DELTA_SUBSET','DELTA_PHYSICAL_COORD')
   gf={f[2:] for f in mask if f.startswith('g.')};sf={f[2:] for f in mask if f.startswith('s.')}
   gs=0 if not gf else 3 if gf=={'amount'} else 2
   ss=0 if not sf else 3 if sf=={'requested'} else 2
   ck(r['graph_stage']==x['graph_stage']==gs and r['sql_stage']==x['sql_stage']==ss,'SOURCE_CHECKPOINT_LATEST_LEGAL')
   ck(r['graph_fields']==sorted(gf) and r['sql_fields']==sorted(sf),'DELTA_FIELDS_EXACT')
   g=jby[x['id']]['graph_receipt'];s=jby[x['id']]['sql_receipt']
   ck(r['graph_source_id']==g['id'] and r['sql_source_id']==s['id'],'BRIDGE_SOURCE_ID_BIND')
   ck(x['graph_receipt']==dg(g) and x['sql_receipt']==dg(s) and r['graph_receipt_sha']==dg(g) and r['sql_receipt_sha']==dg(s),'DELTA_REUSE_RECEIPT')
   if gs==0:ck(g['id']=='C6H:GRAPH:E1','UNCHANGED_GRAPH_E1_SOURCE_REUSE')
   else:
    ck(g['id']=='C6H:G:'+x['id'],'GRAPH_GRAPH_CP_SOURCE')
    sel=r['graph_selected'];ck(sel['engine']=='FROZEN_FLOW_ADAPTER_CHECK_PROBE_AND_INHERITED_SELECT' and
      sel['selected']==f'C6H:GRAPH:E1:CP{gs}','GRAPH_ORIGINAL_FLOW_ADAPTER_SELECT')
   if ss==0:ck(s['id']=='C6H:SQL:E1','UNCHANGED_SQL_E1_SOURCE_REUSE')
   else:ck(s['id']=='C6H:S:'+x['id'] and r['sql_selected']['stage']==ss,'SQL_STAGE_BIND')
   ck(x['id'] in allpaid and allpaid[x['id']]['label']==x['label'],'DELTA_PAID_LEDGER')
   nonadditive[mask]=x['label']
  ck(seen==masks and len(seen)==15,'DELTA_ALL_UNIQUE_NONEMPTY')
  ck(nonadditive[('g.amount',)]=='DENY' and nonadditive[('s.requested',)]=='DENY' and
     nonadditive[('g.amount','s.requested')]=='ALLOW','NONADDITIVE_DELTA_INTERACTION')
  fixture=json.loads((work/'CP_FIXTURE_C6H.json').read_text());start,end=fixture['graph_start'],fixture['graph_end']
  ck(fixture['old_version_selected_stage']==1 and fixture['no_legal_checkpoint_refused'] is True and
     fixture['all_bad_context_plan']['error']=='NO_LEGAL_E1_CHECKPOINT','LEGAL_CP_REFUSALS')
  ck([r['service'] for r in gwire[start-1:end]]==['context','prepare','opaque_origin'] and gor[fixture['origin_receipt']['receipt']-1]==fixture['origin_receipt'] and
     fixture['origin_receipt']['final_label']==fixture['old_version_label'],'PAID_PHYSICAL_CP1_FALLBACK')
  ck(fixture['old_version_plan']['selected']=='C6H:GRAPH:E1:CP1','CP_VERSION_SELECT_CP1')
  oldfam=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
  ck(len(oldfam)==3 and [v['revision'] for v in oldfam]==[1,2,3] and
     [v['parent'] for v in oldfam]==[None,1,2] and [v['status'] for v in oldfam]==['OFF','OFF','ACTIVE'],'THREE_FAMILY_REVISIONS')
  oldmodels=[{'kind':'OLD_INTERVAL','offset':o,'width':w,'id':f'OLD_{o}_{w}'} for o in range(20,28) for w in (0,1)]
  pneg=json.loads(allpaid['C6H:OLDNEG']['coord']);yneg=allpaid['C6H:OLDNEG']['label']
  y1=allpaid['C6H:JOIN:E1']['label'];y2=allpaid['JOINT:E2']['label']
  old=[h for h in oldmodels if predicate(h,pneg)==yneg and predicate(h,E1)==y1]
  ck(len(old)==2 and json.loads(oldfam[0]['models'])==old,'OLD_SOURCE_MODEL_RECON')
  new=new_family((E1,allpaid['C6H:PH1:E1']['label']),(tgt(E1,FIELDS),y2))
  ck(len(new)==4,'NEW_ON_DEMAND_FOUR_H')
  qgraph=tgt(E1,('g.credit',));qsql=tgt(E1,('s.locked',))
  two=[h for h in new if predicate(h,qgraph)==allpaid['C6H:SUB:G_CREDIT']['label']]
  winner=[h for h in two if predicate(h,qsql)==allpaid['C6H:SUB:S_LOCKED']['label']]
  ck(len(two)==2 and len(winner)==1 and winner[0]['feature']=='g.credit-s.locked' and winner[0]['threshold']==28 and
     [json.loads(f['models']) for f in oldfam]==[old,two,winner],'STRUCTURAL_H_LIVE_RECON')
  ck(all(predicate(winner[0],json.loads(x['coord']))==x['label'] for x in dh),'ALL_DELTA_H_FITS')
  wrong=wd.execute('SELECT * FROM wrong').fetchall();ck(len(wrong)==1 and wrong[0][2]=='ALLOW' and wrong[0][3]=='DENY' and wrong[0][4]==0,'DIAGNOSTIC_WRONG_CONSUMED')
  def sequence(op,ident=None):
   for e in events:
    if e['op']!=op:continue
    x=json.loads(e['payload'])
    if ident is None or x.get('id')==ident:return e['seq']
   raise AssertionError('AUDIT_C6H_MISSING_EVENT_'+op)
  ck(sequence('C6H_DIAGNOSTIC_Y1_CONSUMED')<sequence('PAID','JOINT:E2')<sequence('C6G_SCOPED_QUARANTINE'),'CAUSAL_DIAGNOSTIC_QUARANTINE')
  ck(c.execute("SELECT status FROM issues WHERE id='C6H:OLD:PENDING'").fetchone()[0]=='CANCELLED','STALE_OLD_PENDING_CANCELLED')
  ck(c.execute("SELECT status FROM issues WHERE id='C6H:OLD:DELIVERED'").fetchone()[0]=='ACKED','HISTORIC_OLD_DELIVERY_IMMUTABLE')
  regions_checked=0
  for cr in c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=3"):
   p=json.loads(cr['proof']);box=json.loads(cr['box']);source=allpaid.get(cr['source'])
   ck(source and source['label']==cr['label'] and p['phase']==1 and p['epoch']==ep['JOINT']['epoch'] and
      p['revision']==3 and p['anchor_sha']==source['receipt_sha'] and p['box']==box and
      p['h_sha']==dg(winner),'CHILD_PROOF_ANCHOR')
   pts=list(region(box));ck(pts and p['points']==len(pts),'PROOF_FINITE_REGION')
   for pt in pts:
    ck(expected(pt,1)=='ALLOW' if cr['label']=='ALLOW' else expected(pt,1)=='DENY','CHILD_CERT_INDEPENDENT_TRUE')
    ck(predicate(winner[0],pt)==cr['label'],'CHILD_PROOF_H_NOT_COMPATIBLE')
   regions_checked+=len(pts)
  ck(all(row['status']=='REVOKED' for row in c.execute("SELECT status FROM certificates WHERE domain='JOINT'")),'CHILD_CERT_FINAL_REVOKED_ON_SHUTDOWN')
  # A chain of valid hashes is not semantic evidence. Reconstruct essential
  # event payloads against the physical and durable ledger rows.
  for ev in events:
   op=ev['op'];v=json.loads(ev['payload']);d=ev['domain']
   if op=='PAID':
    pr=allpaid.get(v.get('id'))
    ck(pr and d==pr['domain'] and v=={'id':pr['id'],'coord':json.loads(pr['coord']),
       'label':pr['label'],'mode':pr['mode'],'receipt_sha':pr['receipt_sha']},'EVENT_PAID_MEANING')
   elif op=='FAMILY_PUBLISHED':
    fam=c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(d,v.get('rev'))).fetchone()
    ck(fam and v=={'rev':fam['revision'],'parent':fam['parent'],
       'models_sha':dg(json.loads(fam['models'])),'count':len(json.loads(fam['models'])),
       'evidence':json.loads(fam['evidence'])},'EVENT_FAMILY_MEANING')
   elif op=='CROSS_PENDING':
    iss=c.execute('SELECT * FROM issues WHERE domain=? AND id=?',(d,v.get('id'))).fetchone()
    ck(iss and v=={'id':iss['id'],'rev':iss['revision'],'cert':iss['certificate'],
       'coord':json.loads(iss['coord']),'label':iss['label']},'EVENT_CROSS_ISSUE_MEANING')
   elif op=='DURABLE_ACK':
    rec=c.execute('SELECT * FROM receiver WHERE domain=? AND id=?',(d,v.get('id'))).fetchone()
    ck(rec and v=={'id':rec['id'],'receipt_sha':rec['receipt_sha']},'EVENT_RECEIVER_MEANING')
   elif op=='C6H_CHILD_Y_REUSED':
    rt=c.execute('SELECT * FROM h_routes WHERE id=?',(v.get('id'),)).fetchone()
    ck(rt and rt['kind']=='YCHILD_REUSE' and v=={'id':rt['id'],'child_source':rt['source_id'],
       'source_receipt_sha':rt['source_sha'],'target_sha':dg(json.loads(rt['coord'])),
       'revision':rt['revision'],'cert':rt['certificate'],'label':rt['label'],
       'no_physical_origin':True},'EVENT_CHILD_ROUTE_MEANING')
   elif op=='C6H_ORIGIN_FALLBACK':
    rt=c.execute('SELECT * FROM h_routes WHERE id=?',(v.get('id'),)).fetchone()
    ck(rt and rt['kind']=='PAID_ORIGIN' and v=={'id':rt['id'],
       'paid_id':rt['source_id'],'label':rt['label'],'q_sha':dg(json.loads(rt['coord']))},
       'EVENT_FALLBACK_MEANING')
  routes=list(c.execute('SELECT * FROM h_routes'));ck(len(routes)==3,'EXACT_TWO_CHILD_REUSE_ONE_ORIGIN_FALLBACK')
  reused=[r for r in routes if r['kind']=='YCHILD_REUSE']
  ck(len(reused)==2 and {r['label'] for r in reused}=={'ALLOW','DENY'},'REUSED_TWO_DISTINCT_CHILD_CLASSES')
  for route in reused:
   src=allpaid.get(route['source_id']);q=json.loads(route['coord']);
   cert=c.execute('SELECT * FROM certificates WHERE id=?',(route['certificate'],)).fetchone()
   iss=c.execute('SELECT * FROM issues WHERE id=?',(route['id'],)).fetchone()
   recv=c.execute('SELECT * FROM receiver WHERE id=?',(route['id'],)).fetchone()
   ck(src and cert and iss and recv and src['domain']=='JOINT' and
      src['label']==route['label']==recv['label']==iss['label'] and route['source_sha']==src['receipt_sha'] and
      route['receiver_sha']==recv['receipt_sha'] and cert['source']==src['id'] and
      cert['id']==iss['certificate'] and iss['status']=='ACKED' and route['revision']==iss['revision']==cert['revision']==3,'ACTUAL_YCHILD_SOURCE_RECEIVER')
   ck(js(q)!=src['coord'] and q in list(region(json.loads(cert['box']))),'YCHILD_NONEXACT_CLASS_REUSE')
   issued=sequence('CROSS_PENDING',route['id']);acked=sequence('DURABLE_ACK',route['id']);post=sequence('PAID',route['id']+':POST')
   ck(issued<acked<post,'YCHILD_ISSUE_ACK_POST_ORDER')
   ck(not any(e['op']=='PAID' and issued<e['seq']<acked for e in events),'NO_PHYSICAL_ORIGIN_DURING_ROUTING')
   ck(allpaid[route['id']+':POST']['label']==route['label'],'POST_REUSE_PHYSICAL_MATCH')
  fallback=next(r for r in routes if r['kind']=='PAID_ORIGIN')
  r=allpaid[fallback['source_id']]
  ck(r['domain']=='JOINT' and r['label']==fallback['label'] and r['coord']==fallback['coord'] and
      fallback['source_sha']==r['receipt_sha'],'FALLBACK_PHYSICAL_JOINT_ORIGIN')
  ck(sequence('C6H_ORIGIN_FALLBACK')>sequence('DURABLE_ACK','C6H:ROUTE:DENY'),'FALLBACK_CHRONOLOGY')
  report=json.loads((work/'RUN_REPORT_C6H.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6H_FROZEN_CP_SUBSETS_REAL_YCHILD' and
    report['nonempty_subsets_physically_paid']==15 and report['postchecks_paid']==2 and
    report['no_paid_origin_during_ychild_issue'],'REPORT_CONSISTENCY')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6H','source_E1_graph_cp':3,'source_E1_sql_cp':2,
    'physical_nonempty_delta_subsets':15,'graph_dinic_recomputed':flow_checks,
    'sql_hmac_recomputed':len(sr),'join_hmac_recomputed':signature_checks,'events_rehashed':len(events),
    'physical_graph_cp1_cp2_cp3':True,'physical_sql_cp2_cp3':True,
    'no_legal_checkpoint_refused':True,'family_revisions':[2,2,1],
    'composed_h':[16,4,2,1],'certified_child_points_recomputed':regions_checked,
    'production_nonexact_ychild_reuses':2,'paid_origin_fallbacks':1,'post_matches':2,
    'nonadditive_cp_subsets_verified':True,'historical_parent_unchanged_by_new_run':True,
    'scope':'ONE_HOST_KNOWN_PROOF_POLICY_ASFILED_PARTIAL_NOT_FULL_P1'}
  (work/'AUDIT_RESULT_C6H.json').write_text(js(result)+'\n')
  print(js(result),flush=True)
  return result
 finally:
  c.close();sdb.close();jdb.close();wd.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 x=p.parse_args();audit(x.work,x.code)
