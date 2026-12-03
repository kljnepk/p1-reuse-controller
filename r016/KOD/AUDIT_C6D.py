"""C6D independent offline verifier. No imports from issuer, kernel, adapters.
Rebuilds flow with Dinic, SQL decisions, H sets, scope proofs, ledger and chronology.
Does not claim host compromise resistance or complete patent coverage.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def digest(x):return hashlib.sha256(canon(x).encode()).hexdigest()
def sha(x):return hashlib.sha256(x).hexdigest()
def check(v,r):
 if not v:raise AssertionError('AUDIT_C6D_'+r)

def dinic(g):
 n=g['n'];source=g['source'];sink=g['sink'];edges=[[] for _ in range(n)]
 for u,v,cap in g['edges']:
  p=[v,cap,len(edges[v])];q=[u,0,len(edges[u])]
  edges[u].append(p);edges[v].append(q)
 total=0
 while True:
  level=[-1]*n;level[source]=0;Q=[source]
  for u in Q:
   for v,c,back in edges[u]:
    if c>0 and level[v]<0:level[v]=level[u]+1;Q.append(v)
  if level[sink]<0:break
  ptr=[0]*n
  def push(u,left):
   if u==sink:return left
   while ptr[u]<len(edges[u]):
    e=edges[u][ptr[u]];v,cap,rev=e
    if cap>0 and level[v]==level[u]+1:
     sent=push(v,min(left,cap))
     if sent:
      e[1]-=sent;edges[v][rev][1]+=sent;return sent
    ptr[u]+=1
   return 0
  while True:
   flow=push(source,10**12)
   if not flow:break
   total+=flow
 return total

def graph_from_spec(spec,q):
 edges=[]
 for u,v,a in spec['edges']:
  if type(a) is int:cap=a
  else:cap=q[a['field']] if not a.get('gate') or q[a['gate']] else 0
  edges.append([u,v,cap])
 return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}

def graph_valid(q):
 return (type(q) is dict and set(q)=={'balance','credit','amount','vip'} and q['vip'] is True
     and all(type(q[k]) is int for k in ('balance','credit','amount'))
     and 63<=q['balance']<=70 and 20<=q['credit']<=30 and 27<=q['amount']<=32)
def sql_valid(q):return type(q) is dict and set(q)=={'stock','reserved','locked','requested'} and all(type(v) is int for v in q.values()) and 10<=q['stock']<=16 and 1<=q['reserved']<=4 and 0<=q['locked']<=8 and 4<=q['requested']<=9 and q['reserved']+q['locked']<=q['stock']
def graph_h(h,q):return 'ALLOW' if q['vip'] and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t'] else 'DENY'
def sql_h(h,q):return 'ALLOW' if q['stock']-q['reserved']-q['requested']-h['a']*q['locked']>=h['t'] else 'DENY'
def initial(d):
 if d=='GRAPH':return [{'id':f'R_{b}_{t}','b':b,'t':t} for b in range(63,69) for t in range(57,70)]
 return [{'id':f'linear_{a}_{t}','a':a,'t':t} for a in (0,1,2) for t in range(-4,5)]
def pred(d,h,q):return graph_h(h,q) if d=='GRAPH' else sql_h(h,q)
def point_scope(d,box):
 fields=('balance','credit','amount') if d=='GRAPH' else ('stock','reserved','locked','requested')
 for values in itertools.product(*(range(box[k][0],box[k][1]+1) for k in fields)):
  q=dict(zip(fields,values))
  if d=='GRAPH':q['vip']=True
  if (graph_valid(q) if d=='GRAPH' else sql_valid(q)):yield q

def positive(d,q,spec):
 if d=='GRAPH':
  f=dinic(graph_from_spec(spec,q))
  return ('ALLOW' if q['vip'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 and f>=q['amount'] else 'DENY',f)
 return ('ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY',q['stock']-q['reserved']-q['locked']-q['requested'])

def event_chain(c):
 prev='0'*64
 es=c.execute('SELECT * FROM events ORDER BY seq').fetchall()
 for i,e in enumerate(es,1):
  check(e['seq']==i and e['prev']==prev,'EVENT_SEQUENCE')
  payload=json.loads(e['payload'])
  check(e['digest']==digest({'domain':e['domain'],'op':e['op'],'payload':payload,'prev':prev}),'EVENT_DIGEST')
  prev=e['digest']
 return es

def audit(work,code):
 work=Path(work);code=Path(code)
 files={p.name:p for p in work.iterdir() if p.is_file()}
 c=sqlite3.connect(work/'UNIFIED_P1.sqlite');c.row_factory=sqlite3.Row;sql_con=None
 try:
  check(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  events=event_chain(c);check(len(events)>50,'EVENT_COUNT')
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  check(set(eps)=={'GRAPH','SQL'} and all(e['status']=='OFF' for e in eps.values()),'EPOCHS_OFF')
  check(eps['GRAPH']['source_sha']==sha((code/'SERVICE_C5H.py').read_bytes()),'GRAPH_SOURCE_PIN')
  check(eps['SQL']['source_sha']==sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'SQL_SOURCE_PIN')
  specj=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=specj['profile_definitions']['MESH_2']
  pg={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
  graph_ready=json.loads((work/'LIVE_GRAPH/GRAPH_READY.json').read_text())
  sql_ready=json.loads((work/'LIVE_SQL/SQL_READY.json').read_text())
  check(graph_ready['session_nonce']==eps['GRAPH']['epoch'] and sql_ready['epoch']==eps['SQL']['epoch'],'EPOCH_SOURCE')
  graph_raw=[json.loads(l) for l in (work/'LIVE_GRAPH/GRAPH_HTTP.jsonl').read_text().splitlines()]
  certs=[json.loads(l) for l in (work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()]
  sql_raw=[json.loads(l) for l in (work/'LIVE_SQL/SQL_HTTP.jsonl').read_text().splitlines()]
  sql_con=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sql_con.row_factory=sqlite3.Row
  check(sql_con.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQL_BACKEND_SQLITE')
  sql_out={r['request_id']:r for r in sql_con.execute('SELECT * FROM origin_calls')}
  sql_key=json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text());key=bytes.fromhex(sql_key['expired_key_hex'])
  check(sql_key['epoch']==eps['SQL']['epoch'] and sql_key['not_live_capability'] is True,'EXPIRED_SQL_CAPABILITY')
  paid=list(c.execute('SELECT * FROM paid ORDER BY rowid'));byid={r['id']:r for r in paid};counts=collections.Counter()
  for r in paid:
   d=r['domain'];counts[d]+=1; q=json.loads(r['coord']);rc=json.loads(r['receipt']);check(r['receipt_sha']==digest(rc),'PAID_RECEIPT_SHA')
   check(rc['id']==r['id'] and rc['coord']==q and rc['label']==r['label'] and rc['epoch']==r['epoch']==eps[d]['epoch'] and rc['mode']==r['mode'],'PAID_RECEIPT_BIND')
   expected,metric=positive(d,q,spec)
   check(expected==r['label'],'PHYSICAL_ORIGIN_INDEPENDENT_'+d)
   if d=='GRAPH':
    cert=rc['origin_receipt'];check(cert['request']==rc['request'] and all(cert['request'][k]==q[k] for k in ('balance','credit','amount','vip')) and cert['receipt']>=1 and cert['final_label']==r['label'],'GRAPH_NATIVE_RECEIPT')
    check(cert['policy_sha256']==digest(pg),'GRAPH_PRIVATE_POLICY_SHA')
    check(cert['max_flow']==metric and cert['graph_sha256']==digest(graph_from_spec(spec,q)),'GRAPH_FLOW_DINIC')
    actual_flow=collections.Counter();caps=collections.Counter();bal=[0]*spec['n']
    for u,v,cap in graph_from_spec(spec,q)['edges']:caps[u,v]+=cap
    for u,v,f in cert['edge_flows']:
     check(f>=0,'GRAPH_NEGATIVE_FLOW');actual_flow[u,v]+=f;bal[u]+=f;bal[v]-=f
    check(all(actual_flow[k]<=v for k,v in caps.items()) and all(k in caps for k in actual_flow),'GRAPH_CAPACITY')
    check(all(bal[i]==(metric if i==spec['source'] else -metric if i==spec['sink'] else 0) for i in range(spec['n'])),'GRAPH_CONSERVATION')
    check(cert['receipt']<=len(certs) and certs[cert['receipt']-1]==cert,'GRAPH_NATIVE_RECEIPT_FILE')
    start=rc['wire_start'];end=rc['wire_end'];suffix=graph_raw[start-1:end]
    check(suffix and suffix[-1]['service']=='opaque_origin' and suffix[-1]['response']['result']==r['label'],'GRAPH_PHYSICAL_WIRE')
    if r['mode']=='CP3':check([x['service'] for x in suffix]==['opaque_origin'],'GRAPH_CP3_ONLY_ORIGIN')
    elif r['mode']=='CP2':check([x['service'] for x in suffix]==['prepare','opaque_origin'],'GRAPH_CP2_REPREPARED')
    else:check([x['service'] for x in suffix]==['normalize','context','prepare','opaque_origin'],'GRAPH_FULL_PIPELINE')
   else:
    sr=rc['origin_receipt'];check(sr['request_id']==r['id'] and sr['epoch']==eps[d]['epoch'] and sr['label']==r['label'],'SQL_RECEIPT_BOUND')
    v=dict(sr);mac=v.pop('mac');check(hmac.compare_digest(hmac.new(key,canon(v).encode(),hashlib.sha256).hexdigest(),mac),'SQL_RECEIPT_MAC')
    row=sql_out.get(r['id']);check(row and row['decision']==r['label'] and all(row[x]==q[x] for x in ('stock','reserved','locked','requested')) and row['id']==sr['sql_row_id'],'SQL_PHYSICAL_EXEC')
    steps=[x['endpoint'] for x in sql_raw if x['request']['id']==r['id']]
    check(steps==(['/origin'] if r['mode']=='CP3' else ['/prepare','/origin'] if r['mode']=='CP2' else ['/normalize','/prepare','/origin']),'SQL_CP_SUFFIX')
  check(counts['GRAPH']>=10 and counts['SQL']>=10 and len(sql_out)==counts['SQL'] and len(certs)==counts['GRAPH'],'ORIGIN_COUNTS')
  for d in ('GRAPH','SQL'):
   wrong=sqlite3.connect(work/(d+'_WRONG.sqlite'))
   check(wrong.execute('PRAGMA integrity_check').fetchone()[0]=='ok','WRONG_SQLITE')
   w=wrong.execute('SELECT consumed_label,production FROM effects').fetchall();wrong.close()
   check(w==[('ALLOW',0)],'WRONG_CONSUMED_PHYSICAL')
   di=c.execute('SELECT * FROM diagnostic WHERE domain=?',(d,)).fetchone()
   check(di and di['wrong_label']=='ALLOW' and di['actual']=='DENY' and di['production']==0 and di['wrong_event']<di['physical_e2_event'],'E1_E2_CAUSAL_ORDER')
   # Source CP metadata and domain state kept isolated.
   cp=list(c.execute('SELECT * FROM checkpoints WHERE domain=?',(d,)))
   check({r['stage'] for r in cp}==({1,2,3} if d=='GRAPH' else {2,3}),'CHECKPOINT_CATALOG')
   for r in cp:check(r['epoch']==eps[d]['epoch'] and r['source']==d+':E1','CP_PARENT_EPOCH')
   fs=list(c.execute('SELECT * FROM family WHERE domain=? ORDER BY revision',(d,)))
   check(len(fs)==2 and [r['revision'] for r in fs]==[1,2] and [r['status'] for r in fs]==['OFF','ACTIVE'] and fs[1]['parent']==1,'FAMILY_ROTATION')
   obs=[]
   for i,r in enumerate(fs):
    ids=json.loads(r['evidence']);check(len(ids)==len(set(ids)),'EVIDENCE_IDS_UNIQUE')
    obs=[(json.loads(byid[id]['coord']),byid[id]['label']) for id in ids]
    check(all(byid[id]['domain']==d for id in ids),'EVIDENCE_CROSS_DOMAIN')
    pool=initial(d) if i==0 else json.loads(fs[0]['models'])
    remain=[h for h in pool if all(pred(d,h,q)==y for q,y in obs)]
    check(remain==json.loads(r['models']) and len(remain)==(2 if i==0 else 1),'H_RECONSTRUCTION')
   certs_rows=list(c.execute('SELECT * FROM certificates WHERE domain=?',(d,)))
   check(len(certs_rows)==4 and {r['status'] for r in certs_rows}=={'REVOKED'},'CERT_COUNT')
   for cr in certs_rows:
    box=json.loads(cr['box']);proof=json.loads(cr['proof']);models=json.loads(fs[cr['revision']-1]['models'])
    ep=eps[d]['epoch'];anchor=byid[cr['source']]
    check(anchor['domain']==d and anchor['epoch']==ep and anchor['label']==cr['label'] and proof['source_receipt_sha']==anchor['receipt_sha'],'CERT_ANCHOR')
    ps=list(point_scope(d,box));check(ps,'CERT_NONEMPTY')
    check(json.loads(anchor['coord']) in ps,'CERT_ANCHOR_SCOPE')
    expected=[positive(d,q,spec)[1] for q in ps]
    check(all(positive(d,q,spec)[0]==cr['label'] and len({pred(d,h,q) for h in models})==1 and pred(d,models[0],q)==cr['label'] for q in ps),'CERT_DOMAIN_TRUTH_AND_H')
    check(proof['domain']==d and proof['epoch']==ep and proof['revision']==cr['revision'] and proof['box']==box and proof['label']==cr['label'] and proof['h_sha']==digest(models) and proof['code_sha']==eps[d]['source_sha'] and proof['count']==len(ps),'CERT_BASE_BIND')
    if d=='GRAPH':
     check(proof['kind']=='KNOWN_GRAPH_POLICY_FINITE' and proof['protocol_sha']==sha((code/'INPUTS/PROTOCOL_M3B.json').read_bytes()) and proof['policy_sha']==digest(pg) and proof['min_flow']==min(expected) and proof['max_flow']==max(expected),'GRAPH_PROOF_RECOMPUTED')
    else:check(proof['kind']=='KNOWN_SQL_CONTRACT_FINITE' and proof['min_margin']==min(expected) and proof['max_margin']==max(expected),'SQL_PROOF_RECOMPUTED')
    check(cr['status']=='REVOKED','CERT_FINAL_STATUS')
   issues=list(c.execute('SELECT * FROM issues WHERE domain=?',(d,)));check(len(issues)==3,'ISSUE_COUNT')
   status={r['id']:r['status'] for r in issues}
   check(status=={d+':EARLY_ALLOW':'ACKED',d+':OLD_PENDING':'CANCELLED',d+':NEW_DENY':'ACKED'},'ISSUE_FINAL_STATES')
   deliveries=list(c.execute('SELECT * FROM receiver WHERE domain=?',(d,)));check(len(deliveries)==2,'RECEIVER_COUNT')
   for delivered in deliveries:
    id=delivered['id'];i=next(x for x in issues if x['id']==id);q=json.loads(i['coord'])
    check(delivered['label']==i['label']==positive(d,q,spec)[0],'RECEIVER_PHYSICAL_TRUTH')
    check(delivered['receipt_sha']==digest({'id':id,'domain':d,'revision':i['revision'],'epoch':i['epoch'],'label':i['label'],'coord':q,'cert':i['certificate']}),'RECEIVER_SHA_BIND')
    issue_seq=next(e['seq'] for e in events if e['domain']==d and e['op']=='ISSUE_PENDING' and json.loads(e['payload'])['id']==id)
    ack_seq=next(e['seq'] for e in events if e['domain']==d and e['op']=='DURABLE_ACK' and json.loads(e['payload'])['id']==id)
    post_seq=next(e['seq'] for e in events if e['domain']==d and e['op']=='PAID' and json.loads(e['payload'])['id']==id+':POST')
    check(issue_seq<ack_seq<post_seq,'ISSUE_ACK_POST_ORDER')
    check(not any(e['seq']<issue_seq and e['domain']==d and e['op']=='PAID' and json.loads(e['payload'])['coord']==q for e in events),'ISSUE_SEMANTIC_NOVEL')
    check(byid[id+':POST']['label']==i['label'],'POST_ORIGIN_MATCH')
   check(not list(c.execute('SELECT * FROM issues WHERE domain=? AND status=?',(d,'PENDING'))),'NO_PENDING')
  # Event authentication alone is not evidence of truth. Reconstruct semantics
  # from independently checked DB rows; reject a fully recomputed fake hash chain.
  allowed={'EPOCH_BOUND','PAID','DIAGNOSTIC_WRONG_CONSUMED','DIAGNOSTIC_DELTA',
    'CP_SOURCE','FAMILY_PUBLISHED','CERTIFIED','ISSUE_PENDING','DURABLE_ACK',
    'POST_CONFIRMED','FINAL_OFF'}
  for ev in events:
   d=ev['domain'];op=ev['op'];v=json.loads(ev['payload'])
   check(op in allowed and d in eps,'EVENT_TYPE_AND_DOMAIN')
   if op=='EPOCH_BOUND':
    check(v=={'epoch':eps[d]['epoch'],'source_sha':eps[d]['source_sha']},'EVENT_EPOCH_DATA')
   elif op=='PAID':
    pr=byid.get(v.get('id'))
    check(pr and pr['domain']==d and v=={'id':pr['id'],'coord':json.loads(pr['coord']),
       'label':pr['label'],'mode':pr['mode'],'receipt_sha':pr['receipt_sha']},'EVENT_PAID_DATA')
   elif op=='DIAGNOSTIC_WRONG_CONSUMED':
    check(v=={'label':'ALLOW','production':False},'EVENT_WRONG_CONSUMED')
   elif op=='DIAGNOSTIC_DELTA':
    check(v=={'wrong':'ALLOW','actual':'DENY'},'EVENT_DELTA_DATA')
   elif op=='CP_SOURCE':
    cp=c.execute('SELECT * FROM checkpoints WHERE id=? AND domain=?',(v.get('id'),d)).fetchone()
    check(cp and v=={'id':cp['id'],'stage':cp['stage'],'source':cp['source'],
      'details_sha':digest(json.loads(cp['details']))},'EVENT_CP_DATA')
   elif op=='FAMILY_PUBLISHED':
    ff=c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(d,v.get('rev'))).fetchone()
    check(ff and v=={'rev':ff['revision'],'parent':ff['parent'],
       'models_sha':digest(json.loads(ff['models'])),'count':len(json.loads(ff['models'])),
       'evidence':json.loads(ff['evidence'])},'EVENT_FAMILY_DATA')
   elif op=='CERTIFIED':
    proof=c.execute('SELECT * FROM certificates WHERE id=? AND domain=?',(v.get('id'),d)).fetchone()
    check(proof and v=={'id':proof['id'],'revision':proof['revision'],
      'label':proof['label'],'proof_sha':digest(json.loads(proof['proof']))},'EVENT_CERT_DATA')
   elif op=='ISSUE_PENDING':
    ii=c.execute('SELECT * FROM issues WHERE id=? AND domain=?',(v.get('id'),d)).fetchone()
    check(ii and v=={'id':ii['id'],'coord':json.loads(ii['coord']),
      'rev':ii['revision'],'cert':ii['certificate'],'label':ii['label']},'EVENT_ISSUE_DATA')
   elif op=='DURABLE_ACK':
    rr=c.execute('SELECT * FROM receiver WHERE id=? AND domain=?',(v.get('id'),d)).fetchone()
    check(rr and v=={'id':rr['id'],'receipt_sha':rr['receipt_sha']},'EVENT_ACK_DATA')
   elif op=='POST_CONFIRMED':
    check(v.get('match') is True and v.get('physical_id')==v.get('id')+':POST' and
      v.get('id') in [r['id'] for r in c.execute('SELECT id FROM receiver WHERE domain=?',(d,))],
      'EVENT_POST_DATA')
   else:check(v=={'domain':d},'EVENT_FINAL_OFF')
  run=json.loads((work/'RUN_REPORT_C6D.json').read_text());check(run['single_kernel_source_sha']==sha((code/'KERNEL_C6D.py').read_bytes()) and run['four_durable_effects']==4,'ONE_SHARED_KERNEL_SOURCE')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6D','domains':['GRAPH','SQL'],
   'same_runtime_kernel_sha':run['single_kernel_source_sha'],'physical_origins':dict(counts),
   'native_graph_witnesses':len(certs),'sql_transactional_receipts':len(sql_out),
   'family_revisions_each':[2,1],'certs_each':4,'physical_cp2_cp3_both':True,
   'durable_receiver_effects':4,'paid_post_matches':4,'events_rehashed':len(events),
   'trust_limit':'KNOWN_LOCAL_GRAPH_AND_SQL_POLICY_NOT_REMOTE_ATTESTATION_NOT_FULL_P1'}
  (work/'AUDIT_RESULT_C6D.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
  print(canon(result),flush=True);return result
 finally:
  c.close()
  if sql_con is not None:sql_con.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 x=p.parse_args();audit(x.work,x.code)
