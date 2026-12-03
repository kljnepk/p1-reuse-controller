"""Independent semantic auditor C6E. Does not import runtime kernel, adapters,
learner, issuer, join worker or their prediction/proof functions. Rebuilds the
three physical outcomes, join lineage, hypotheses and durable delivery.
The local pinned contracts are trusted assumptions, NOT remote attestation.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3
from pathlib import Path

def j(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(j(x).encode())
def ck(v,what):
 if not v:raise AssertionError('AUDIT_C6E_'+what)
def readj(p):return json.loads(Path(p).read_text())
def lines(p):return [json.loads(x) for x in Path(p).read_text().splitlines() if x.strip()]
def graph_builder(spec,q):
 # This is a read-only graph construction based on pinned input specification;
 # mathematical flow is independently solved below (Edmonds-Karp).
 edges=[]
 for u,v,e in spec['edges']:
  cap=e if type(e) is int else (q[e['field']] if not e.get('gate') or q[e['gate']] else 0)
  ck(type(cap) is int and cap>=0,'GRAPH_CAPACITY_VALUE')
  edges.append([u,v,cap])
 return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}
def flow_ek(g):
 n=g['n'];r=[{} for _ in range(n)];s=g['source'];t=g['sink'];total=0
 for u,v,w in g['edges']:
  r[u][v]=r[u].get(v,0)+w;r[v].setdefault(u,0)
 while True:
  pre={s:None};queue=[s]
  for u in queue:
   for v,cap in r[u].items():
    if cap>0 and v not in pre:pre[v]=u;queue.append(v)
   if t in pre:break
  if t not in pre:break
  v=t;f=10**16
  while v!=s:
   u=pre[v];f=min(f,r[u][v]);v=u
  v=t
  while v!=s:
   u=pre[v];r[u][v]-=f;r[v][u]=r[v].get(u,0)+f;v=u
  total+=f
 return total

def gp_label(spec,q):
 g=graph_builder(spec,q);f=flow_ek(g)
 return ('ALLOW' if f>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 and q['vip'] is True else 'DENY',f,g)
def sql_label(q):return 'ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
def joint_label(pair):
 g=pair['graph'];s=pair['sql'];return 'ALLOW' if g['amount']-s['requested']==23 and sql_label(s)=='ALLOW' else 'DENY'
def hpred(h,q):
 g=q['graph'];s=q['sql'];delta=g['amount']-s['requested']
 return 'ALLOW' if (delta>=h['offset'] and delta<=h['offset']+h['width'] and sql_label(s)=='ALLOW') else 'DENY'

def audit(work,code,write=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'UNIFIED_P1.sqlite');c.row_factory=sqlite3.Row
 try:
  ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','LEDGER_INTEGRITY')
  es=list(c.execute('SELECT * FROM events ORDER BY seq'));ck(len(es)>80,'EVENT_COUNT')
  prev='0'*64
  for e in es:
   p=json.loads(e['payload']);ck(e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':p,'prev':prev}),'EVENT_CHAIN')
   prev=e['digest']
  ev=lambda domain,op:[x for x in es if x['domain']==domain and x['op']==op]
  ep={x['domain']:x for x in c.execute('SELECT * FROM epochs')}
  ck(set(ep)=={'GRAPH','SQL','JOINT'} and all(x['status']=='OFF' for x in ep.values()),'EPOCHS_OFF')
  for d,src in (('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6E.py')):
   ck(ep[d]['source_sha']==sha((code/src).read_bytes()),'CODE_SHA_'+d)
  proto=readj(code/'INPUTS/PROTOCOL_M3B.json');spec=proto['profile_definitions'][proto['tenants']['MESH_2']]
  ready_g=readj(work/'LIVE_GRAPH/GRAPH_READY.json');ready_s=readj(work/'LIVE_SQL/SQL_READY.json');ready_j=readj(work/'LIVE_JOIN/JOIN_READY.json')
  ck(ready_g['session_nonce']==ep['GRAPH']['epoch'] and ready_s['epoch']==ep['SQL']['epoch'] and ready_j['epoch']==ep['JOINT']['epoch'],'LIVE_EPOCHS')
  graph_receipts=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');graph_origin=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');graph_wire=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sql_receipts=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');sql_wire=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  joint_receipts=lines(work/'LIVE_JOIN/JOINT_RECORDS.jsonl');joint_wire=lines(work/'LIVE_JOIN/JOIN_HTTP.jsonl')
  ck((len(graph_receipts),len(sql_receipts),len(joint_receipts))==(19,18,5),'PHYSICAL_COUNTS')
  ck(len(graph_origin)==19 and len(joint_wire)==5,'ORIGIN_FILES')
  sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
  try:
   ck(sc.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQL_BACKEND_INTEGRITY')
   sql_rows={x['request_id']:x for x in sc.execute('SELECT * FROM origin_calls')}
   ck(len(sql_rows)==18,'SQL_BACKEND_COUNT')
  finally:sc.close()
  sk=readj(work/'LIVE_SQL/SQL_EXPIRED_KEY.json');jk=readj(work/'LIVE_JOIN/JOIN_EXPIRED_KEY.json')
  ck(sk['not_live_capability'] is True and jk['not_live_capability'] is True and sk['epoch']==ep['SQL']['epoch'] and jk['epoch']==ep['JOINT']['epoch'],'EXPIRED_KEYS')
  sgkey=bytes.fromhex(sk['expired_key_hex']);jkey=bytes.fromhex(jk['expired_key_hex'])
  bygraph={};bysql={}
  for i,rc in enumerate(graph_receipts):
   id=rc['id'];q=rc['coord'];expected,flow,graph=gp_label(spec,q)
   ck(id not in bygraph and rc['label']==expected and rc['epoch']==ep['GRAPH']['epoch'] and rc['source_sha']==ep['GRAPH']['source_sha'],'GRAPH_PAID_BIND')
   cr=rc['origin_receipt'];ck(cr==graph_origin[i] and cr['receipt']==i+1 and cr['final_label']==expected and cr['max_flow']==flow and cr['graph_sha256']==dg(graph),'GRAPH_NATIVE_FLOW')
   ck(cr['request']==rc['request'] and all(cr['request'][x]==q[x] for x in ('amount','balance','credit','vip')),'GRAPH_NATIVE_COORD')
   caps=collections.Counter();sent=collections.Counter();bal=[0]*graph['n']
   for u,v,w in graph['edges']:caps[u,v]+=w
   for u,v,f in cr['edge_flows']:
    ck(f>=0,'GRAPH_NEGATIVE_EDGE');sent[u,v]+=f;bal[u]+=f;bal[v]-=f
   ck(all(f<=caps[k] for k,f in sent.items()) and all(bal[i]==(flow if i==graph['source'] else -flow if i==graph['sink'] else 0) for i in range(graph['n'])),'GRAPH_PRIMAL')
   suffix=graph_wire[rc['wire_start']-1:rc['wire_end']]
   ck(suffix and suffix[-1]['service']=='opaque_origin' and suffix[-1]['response']['result']==expected,'GRAPH_HTTP_REAL')
   seq=[v['service'] for v in suffix]
   ck(seq==(['opaque_origin'] if rc['mode']=='CP3' else ['prepare','opaque_origin'] if rc['mode']=='CP2' else ['normalize','context','prepare','opaque_origin']),'GRAPH_HTTP_STAGES')
   bygraph[id]=rc
  for rc in sql_receipts:
   id=rc['id'];q=rc['coord'];expected=sql_label(q)
   ck(id not in bysql and rc['label']==expected and rc['epoch']==ep['SQL']['epoch'] and rc['source_sha']==ep['SQL']['source_sha'],'SQL_PAID_BIND')
   src=rc['origin_receipt'];row=sql_rows.get(id)
   ck(row is not None and src['request_id']==id and src['epoch']==ep['SQL']['epoch'] and src['label']==expected and row['decision']==expected,'SQL_PHYSICAL')
   ck(all(row[x]==q[x] for x in ('stock','reserved','locked','requested')) and src['sql_row_id']==row['id'],'SQL_COORD_BIND')
   auth=dict(src);mac=auth.pop('mac');ck(hmac.compare_digest(mac,hmac.new(sgkey,j(auth).encode(),hashlib.sha256).hexdigest()),'SQL_HMAC')
   paths=[v['endpoint'] for v in sql_wire if v['request']['id']==id]
   ck(paths==(['/origin'] if rc['mode']=='CP3' else ['/prepare','/origin'] if rc['mode']=='CP2' else ['/normalize','/prepare','/origin']),'SQL_HTTP_STAGES')
   bysql[id]=rc
  paid=list(c.execute('SELECT * FROM paid'));by_paid={p['id']:p for p in paid}
  ck(collections.Counter(p['domain'] for p in paid)=={'GRAPH':14,'SQL':13,'JOINT':5},'PAID_COUNTS')
  for p in paid:
   rc=json.loads(p['receipt']);ck(dg(rc)==p['receipt_sha'] and rc['label']==p['label'] and rc['id']==p['id'] and rc['coord']==json.loads(p['coord']) and rc['epoch']==p['epoch']==ep[p['domain']]['epoch'],'PAID_ROW_BOND')
   if p['domain']=='GRAPH':ck(bygraph[p['id']]==rc,'PAID_GRAPH_RECEIPT')
   if p['domain']=='SQL':ck(bysql[p['id']]==rc,'PAID_SQL_RECEIPT')
  for i,rc in enumerate(joint_receipts):
   rid=rc['id'];q=rc['coord'];jr=rc['join_receipt'];req=joint_wire[i]['request'];reply=joint_wire[i]['response']
   ck(rid in by_paid and json.loads(by_paid[rid]['receipt'])==rc,'JOINT_PAID_LINK')
   ck(jr==reply and req['coord']==q and jr['coord']==q and jr['id']==rid and jr['seq']==i+1 and jr['epoch']==ep['JOINT']['epoch'],'JOIN_HTTP_ORDER')
   g=bygraph.get('JOIN-G:'+rid);s=bysql.get('JOIN-S:'+rid)
   ck(g==rc['graph_receipt'] and s==rc['sql_receipt'] and dg(g)==rc['graph_receipt_sha']==jr['graph_receipt_sha'] and dg(s)==rc['sql_receipt_sha']==jr['sql_receipt_sha'],'CROSS_RECEIPT_BIND')
   ck(rc['graph_label']==g['label']==jr['graph_label']=='ALLOW' and rc['sql_label']==s['label']==jr['sql_label']=='ALLOW','JOINT_COMPONENTS_ALLOW')
   ck(g['coord']==q['graph'] and s['coord']==q['sql'] and req['graph_receipt_sha']==dg(g) and req['sql_receipt_sha']==dg(s),'JOINT_PHYSICAL_BOTH')
   tmp=dict(jr);mac=tmp.pop('mac')
   ck(hmac.compare_digest(mac,hmac.new(jkey,j(tmp).encode(),hashlib.sha256).hexdigest()),'JOIN_HMAC')
   ck(jr['label']==joint_label(q)==rc['label'],'JOIN_TRUE_CONTRACT')
  # E1/E2 truly consume wrong composite Y1 before the physical correcting E2.
  jo={r['id']:r for r in joint_receipts}
  ck([x['id'] for x in joint_receipts]==['JOINT:NEG22','JOINT:E1','JOINT:E2','JOINT:ISSUE:ALLOW:POST','JOINT:ISSUE:DENY:POST'],'JOINT_PHYSICAL_SEQUENCE')
  ck(jo['JOINT:E1']['label']=='ALLOW' and jo['JOINT:E2']['label']=='DENY' and
     all(jo['JOINT:E2'][k]=='ALLOW' for k in ('graph_label','sql_label')),'CROSS_DOMAIN_COUNTEREXAMPLE')
  ck(jo['JOINT:E1']['coord']['graph']==jo['JOINT:E2']['coord']['graph'] and
     jo['JOINT:E1']['coord']['sql']['requested']==5 and jo['JOINT:E2']['coord']['sql']['requested']==4,'ONLY_SQL_REQUEST_CHANGED')
  w=sqlite3.connect(work/'JOINT_WRONG.sqlite');ck(w.execute('pragma integrity_check').fetchone()[0]=='ok','WRONG_SQLITE');ck(w.execute('SELECT id,label,production FROM effects').fetchall()==[('JOINT:WRONG','ALLOW',0)],'PHYSICAL_WRONG');w.close()
  di=c.execute("SELECT * FROM diagnostic WHERE domain='JOINT'").fetchone()
  ck(di and di['wrong_label']=='ALLOW' and di['actual']=='DENY' and di['wrong_event']<di['physical_e2_event'],'CAUSAL_ORDER')
  # New JOINT hypothesis family must be reconstructed independently from PAID evidence.
  fs=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"));ck(len(fs)==2 and [(r['revision'],r['parent'],r['status']) for r in fs]==[(1,None,'OFF'),(2,1,'ACTIVE')],'JOINT_FAMILY_REVISIONS')
  pool=[{'id':f'JOIN_{off}_{width}','offset':off,'width':width} for off in range(20,28) for width in (0,1)]
  for rev,f in enumerate(fs,start=1):
   ids=json.loads(f['evidence']);observations=[(json.loads(by_paid[i]['coord']),by_paid[i]['label']) for i in ids]
   ck(all(by_paid[i]['domain']=='JOINT' for i in ids),'JOINT_EVIDENCE_DOMAIN')
   remain=[h for h in pool if all(hpred(h,q)==y for q,y in observations)]
   ck(remain==json.loads(f['models']) and len(remain)==(2 if rev==1 else 1),'JOIN_RECONSTRUCT_H')
   ck(ids==(['JOINT:NEG22','JOINT:E1'] if rev==1 else ['JOINT:NEG22','JOINT:E1','JOINT:E2']),'H_EVIDENCE_ORDER')
   pool=remain
  ck(fs[1]['models'] and json.loads(fs[1]['models'])[0]['width']==0,'JOIN_LEARNED_STRICT')
  certs=list(c.execute('SELECT * FROM certificates'));joint_certs=[x for x in certs if x['domain']=='JOINT']
  ck(len(joint_certs)==3 and len(certs)==11,'CERT_COUNTS')
  pcert={x['id']:x for x in certs}
  ck(pcert['C6D:GRAPH:2:ALLOW']['status']=='REVOKED' and pcert['C6D:SQL:2:ALLOW']['status']=='REVOKED','FINAL_SHUTDOWN_REVOKES_ALL')
  snapshots=ev('JOINT','PARENT_SCOPE_SNAPSHOT')
  ck(len(snapshots)==1 and json.loads(snapshots[0]['payload'])=={'graph_allow':'ACTIVE','sql_allow':'REVOKED','joint_pending':'CANCELLED'},'SCOPED_PARENT_REVOKE_AT_CASCADE')
  for cr in joint_certs:
   box=json.loads(cr['box']);proof=json.loads(cr['proof']);rev=cr['revision'];models=json.loads(fs[rev-1]['models'])
   ck(proof['kind']=='JOINT_PINNED_CONTRACT_FINITE' and cr['status']=='REVOKED','JOIN_CERT_STATUS')
   ck(proof['epoch']==ep['JOINT']['epoch'] and proof['revision']==rev and proof['h_sha']==dg(models) and proof['source_sha']==ep['JOINT']['source_sha'],'JOINT_CERT_EPOCH_H')
   ck(proof['source_receipt_sha']==by_paid[cr['source']]['receipt_sha'] and cr['label']==by_paid[cr['source']]['label'],'JOINT_CERT_PAID_ANCHOR')
   ck(proof['join_policy_sha']==dg({'join_offset':23,'rule':'both_allow_and_equal'}),'JOIN_PROOF_POLICY')
   bindings=proof['parent_bindings'];ck(len(bindings)==2 and [b['domain'] for b in bindings]==['GRAPH','SQL'],'JOIN_CERT_TWO_PARENTS')
   for pb in bindings:
    rr=pcert.get(pb['id']);ck(rr and rr['domain']==pb['domain'] and rr['revision']==2 and rr['epoch']==pb['epoch'] and pb['proof_sha']==dg(json.loads(rr['proof'])) and pb['source']==rr['source'],'JOINT_CERT_PARENT_SHA')
    rb=json.loads(rr['box']);bb=box['graph' if pb['domain']=='GRAPH' else 'sql']
    ck(all(rb[k][0]<=bb[k][0]<=bb[k][1]<=rb[k][1] for k in bb if k!='vip'),'JOIN_CERT_SUBSCOPE')
   # Recompute all points (not merely corners) with independent native graph solver.
   bgraph=box['graph'];bsql=box['sql'];points=[]
   for vals in itertools.product(*(range(bgraph[k][0],bgraph[k][1]+1) for k in ('balance','credit','amount'))):
    g=dict(zip(('balance','credit','amount'),vals),vip=True)
    for v in itertools.product(*(range(bsql[k][0],bsql[k][1]+1) for k in ('stock','reserved','locked','requested'))):
     s=dict(zip(('stock','reserved','locked','requested'),v));q={'graph':g,'sql':s}
     gl=gp_label(spec,g)[0];sl=sql_label(s)
     y='ALLOW' if gl==sl=='ALLOW' and g['amount']-s['requested']==23 else 'DENY'
     ck(y==cr['label'] and all(hpred(h,q)==y for h in models),'JOINT_CERT_FALSE_POINT')
     points.append(q)
   ck(len(points)==proof['count']==32 and sorted(set(q['graph']['amount']-q['sql']['requested'] for q in points))==proof['deltas'],'JOINT_CERT_FINITE_COUNT')
   anchor=json.loads(by_paid[cr['source']]['coord'])
   ck(anchor in points,'JOINT_CERT_ANCHOR_SCOPE')
  issues={r['id']:r for r in c.execute("SELECT * FROM issues WHERE domain='JOINT'")}
  ck({i:r['status'] for i,r in issues.items()}=={'JOINT:PENDING_OLD':'CANCELLED','JOINT:ISSUE:ALLOW':'ACKED','JOINT:ISSUE:DENY':'ACKED','JOINT:BEFORE_PARENT_OFF':'CANCELLED'},'JOINT_ISSUE_END_STATES')
  delivered=list(c.execute("SELECT * FROM receiver WHERE domain='JOINT'"));ck(len(delivered)==2,'JOINT_TWO_EFFECTS')
  for r in delivered:
   id=r['id'];v=issues[id];q=json.loads(v['coord']);ck(v['revision']==2 and v['epoch']==ep['JOINT']['epoch'] and v['label']==r['label']==joint_label(q),'JOINT_ISSUE_TRUE')
   ck(r['receipt_sha']==dg({'id':id,'domain':'JOINT','revision':2,'epoch':v['epoch'],'label':v['label'],'coord':q,'cert':v['certificate']}),'JOINT_EFFECT_SHA')
   pseq=next(x['seq'] for x in es if x['domain']=='JOINT' and x['op']=='CROSS_PENDING' and json.loads(x['payload'])['id']==id)
   aseq=next(x['seq'] for x in es if x['domain']=='JOINT' and x['op']=='DURABLE_ACK' and json.loads(x['payload'])['id']==id)
   sseq=next(x['seq'] for x in es if x['domain']=='JOINT' and x['op']=='PAID' and json.loads(x['payload'])['id']==id+':POST')
   ck(pseq<aseq<sseq,'JOINT_ISSUE_ACK_POST_SEQUENCE')
   ck(jo[id+':POST']['label']==v['label'],'JOINT_POST_MATCH')
   ck(not any(e['seq']<pseq and e['domain']=='JOINT' and e['op']=='PAID' and json.loads(e['payload'])['coord']==q for e in es),'JOINT_NOVEL_PAIR_BEFORE_ISSUE')
  ck(len(ev('JOINT','CASCADE_OFF'))==1 and len(ev('SQL','TRUST_PARENT_REVOKED'))==1,'JOIN_PARENT_CASCADE_AUDIT')
  ck(ev('JOINT','CASCADE_OFF')[0]['seq']>max(x['seq'] for x in ev('JOINT','DURABLE_ACK')),'CASCADE_AFTER_COMPLETED_EFFECTS')
  ck(c.execute("SELECT count(*) FROM receiver").fetchone()[0]==6,'OTHER_DOMAIN_RECEIVERS_UNCHANGED')
  # Stored summary is part of evidence; do not accept forged counters as a PASS.
  summary=readj(work/'RUN_REPORT_C6E.json');joint_summary=readj(work/'JOINT_REPORT.json')
  ck(summary['status']=='PASS_LOCAL_C6E_CROSS_DOMAIN_CAUSAL_BOUNDED' and summary['effects']==6 and summary['one_authority'] is True,'RUN_SUMMARY')
  ck(summary['origins']=={'GRAPH':19,'SQL':18,'JOIN':5} and summary['joint']==joint_summary,'RUN_SUMMARY_COUNTS')
  ck(joint_summary['initial_h']==16 and joint_summary['parent_joint_models']==2 and joint_summary['after_counterexample_h']==1 and
     joint_summary['true_joint_e2']=='DENY' and joint_summary['naive_conjunction_at_e2']=='ALLOW' and joint_summary['informed_baseline_at_e2']=='DENY' and
     joint_summary['parent_revocation_cascaded'] is True and len(joint_summary['composite_issued'])==2,'JOIN_SUMMARY_SEMANTICS')
  ck({v['id']:v['label'] for v in joint_summary['composite_issued']}=={'JOINT:ISSUE:ALLOW':'ALLOW','JOINT:ISSUE:DENY':'DENY'},'JOIN_REPORT_ISSUES')
  ck(all(json.loads(issues[v['id']]['coord'])==v['coord'] and issues[v['id']]['certificate']==v['cert'] for v in joint_summary['composite_issued']),'JOIN_REPORT_PAIRS')
  bench=readj(work/'BASELINES_C6E.json')
  ck(bench['label']=='FINITE_KNOWN_CONTRACT_COMPARISON_NOT_STOA','BENCH_SCOPE')
  actual={'points':0,'domain_only_wrong':0,'informed_rule_wrong':0,'repaired_joint_h_wrong':0}
  learned=json.loads(fs[1]['models'])[0]
  for box in (json.loads(next(cr['box'] for cr in joint_certs if cr['revision']==2 and cr['label']==v)) for v in ('ALLOW','DENY')):
   bg=box['graph'];bs=box['sql']
   for gg in itertools.product(*(range(bg[k][0],bg[k][1]+1) for k in ('balance','credit','amount'))):
    gp=dict(zip(('balance','credit','amount'),gg),vip=True)
    for ss in itertools.product(*(range(bs[k][0],bs[k][1]+1) for k in ('stock','reserved','locked','requested'))):
     sq=dict(zip(('stock','reserved','locked','requested'),ss));q={'graph':gp,'sql':sq}
     truth='ALLOW' if gp_label(spec,gp)[0]=='ALLOW' and sql_label(sq)=='ALLOW' and gp['amount']-sq['requested']==23 else 'DENY'
     actual['points']+=1;actual['domain_only_wrong']+=('ALLOW'!=truth)
     informed='ALLOW' if gp['amount']-sq['requested']==23 else 'DENY'
     actual['informed_rule_wrong']+=(informed!=truth);actual['repaired_joint_h_wrong']+=(hpred(learned,q)!=truth)
  ck(actual==bench['result']=={'points':64,'domain_only_wrong':32,'informed_rule_wrong':0,'repaired_joint_h_wrong':0},'BENCH_RECALCULATED')
  report={'status':'PASS_INDEPENDENT_OFFLINE_C6E','events_verified':len(es),'physical_origins':{'GRAPH':len(graph_receipts),'SQL':len(sql_receipts),'JOIN':5},
   'cross_positive_negative':{'E1':'ALLOW','E2':'DENY','both_components':'ALLOW'},
   'joint_h_family':[16,2,1],'composite_certified_effects':2,'joint_post_checks':2,
   'joint_cert_points':32*len(joint_certs),'parent_sql_revoked':True,'graph_parent_preserved':True,
   'naive_conjunction_mistake':True,'informed_baseline_matches':True,
   'trust_limit':'PINNED_TRUSTED_LOCAL_GRAPH_SQL_JOIN_SOURCE_NO_REMOTE_ATTESTATION_NOT_FULL_P1'}
  if write:(work/'AUDIT_RESULT_C6E.json').write_text(j(report)+'\n')
  print(j(report),flush=True);return report
 finally:c.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();audit(a.work,a.code)
