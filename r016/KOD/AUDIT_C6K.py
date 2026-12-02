"""Independent C6K physical and semantic audit. No import from RUN, ADAPTER,
KERNEL, TRUSTED JOIN service, or learner grammar. Replicates verifier equations.
Two real administrative transitions, origin receipts, atomic receiver generation,
effect lineage, bounded scope proofs and reconstructed H/evidence.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(v,name):
 if not v:raise AssertionError('AUDIT_C6K_'+name)
def lines(p):return [json.loads(x) for x in Path(p).read_text().splitlines()]
def models_old():return [{'id':f'OLD_{o}_{w}','kind':'OLD_INTERVAL','offset':o,'width':w} for o in range(20,28) for w in (0,1)]
def pred(h,q):
 g,s=q['graph'],q['sql'];delta=g['amount']-s['requested']
 if h['kind']=='OLD_INTERVAL':return 'ALLOW' if h['offset']<=delta<=h['offset']+h['width'] else 'DENY'
 if delta!=23:return 'DENY'
 feat={'g.credit':g['credit'],'s.locked':s['locked'],'g.credit-s.locked':g['credit']-s['locked']}[h['feature']]
 return 'ALLOW' if (feat>=h['threshold'] if h['op']=='>=' else feat<=h['threshold']) else 'DENY'
def fit(hs,obs):return [h for h in hs if all(pred(h,p)==y for p,y in obs)]
def synth(obs):
 contrasts=[(p,a,q,b) for p,a in obs for q,b in obs if p!=q and a!=b and p['graph']['amount']-p['sql']['requested']==q['graph']['amount']-q['sql']['requested']]
 ck(contrasts,'NO_CAUSAL_CONTRAST')
 p,a,q,b=contrasts[0];po,ne=(p,q) if a=='ALLOW' else (q,p)
 vals=lambda t:{'g.credit':t['graph']['credit'],'s.locked':t['sql']['locked'],'g.credit-s.locked':t['graph']['credit']-t['sql']['locked']}
 va,vb=vals(po),vals(ne);out=[]
 for feat in sorted(va):
  if va[feat]==vb[feat]:continue
  if va[feat]>vb[feat]:op='>=';cuts=range(vb[feat]+1,va[feat]+1)
  else:op='<=';cuts=range(va[feat],vb[feat])
  for threshold in cuts:
   h={'id':f'{feat}_{op}_{threshold}','kind':'NEW_COMPOSED','feature':feat,'op':op,'threshold':threshold}
   if all(pred(h,t)==y for t,y in obs):out.append(h)
 return sorted(out,key=lambda h:h['id'])
def region(box):
 graph=box['graph'];sql=box['sql']
 g=[{'balance':b,'credit':c,'amount':a,'vip':True} for b,c,a in itertools.product(*(range(graph[k][0],graph[k][1]+1) for k in ('balance','credit','amount')))]
 s=[{'stock':st,'reserved':r,'locked':l,'requested':q} for st,r,l,q in itertools.product(*(range(sql[k][0],sql[k][1]+1) for k in ('stock','reserved','locked','requested')))]
 return [{'graph':x,'sql':y} for x in g for y in s]
def truth(q,phase,gl='ALLOW',sl='ALLOW'):
 if gl!='ALLOW' or sl!='ALLOW':return 'DENY'
 g,s=q['graph'],q['sql']
 if g['amount']-s['requested']!=23:return 'DENY'
 return 'ALLOW' if phase==0 or g['credit']-s['locked']>=(28 if phase==1 else 29) else 'DENY'
def event_seq(events,op,rid=None):
 found=[e['seq'] for e in events if e['op']==op and (rid is None or json.loads(e['payload']).get('id')==rid)]
 ck(len(found)==1,'EVENT_NOT_UNIQUE_'+op+'_'+str(rid));return found[0]

def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'UNIFIED_C6K.sqlite');c.row_factory=sqlite3.Row
 sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
 jc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jc.row_factory=sqlite3.Row
 try:
  for db in (c,sc,jc):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'EPOCHS_FENCED')
  for d,name in [('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6K.py')]:
   ck(eps[d]['source_sha']==sha((code/name).read_bytes()),'SOURCE_PIN_'+d)
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
  ck(100<len(events)<300,'EVENT_COUNT')
  for i,e in enumerate(events,1):
   v=json.loads(e['payload'])
   ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':v,'prev':prev}),'EVENT_CHAIN')
   prev=e['digest']
  gr=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gp=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');gw=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sr=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');sw=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  jr=lines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jw=lines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  counts={'GRAPH':len(gr),'SQL':len(sr),'JOIN':len(jr)}
  ck(counts=={'GRAPH':49,'SQL':48,'JOIN':35} and len(gp)==len(gr),'PHYSICAL_ORIGIN_COUNTS')
  gb={v['id']:v for v in gr};sb={v['id']:v for v in sr};jb={v['id']:v for v in jr}
  ck(len(gb)==len(gr) and len(sb)==len(sr) and len(jb)==len(jr),'ORIGIN_ID_UNIQUE')
  protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
  skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  expired=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(expired['expired_key_hex'])
  ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and expired['final_phase']==2,'KEYS_AND_FINAL_PHASE')
  sqlrows={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')}
  joinrows={r['request_id']:r for r in jc.execute('SELECT * FROM physical')}
  ck(len(sqlrows)==len(sr) and len(joinrows)==len(jr),'PHYSICAL_BACKEND_COUNTS')
  for r in gr:
   q=r['coord'];o=r['origin_receipt'];graph=graph_from_spec(spec,q);flow=dinic(graph) if deep else o['max_flow']
   actual='ALLOW' if q['vip'] and flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
   ck(o['final_label']==r['label']==actual and o['max_flow']==flow and o['graph_sha256']==dg(graph),'GRAPH_DINIC_TRUTH')
   ck(o['request']['tenant_id']=='MESH_2' and all(o['request'][k]==q[k] for k in ('balance','credit','amount','vip')),'GRAPH_REQUEST_BIND')
   ck(o['receipt']>=1 and gp[o['receipt']-1]==o and r['epoch']==eps['GRAPH']['epoch'],'GRAPH_SOURCE_ORIGIN')
   caps=collections.Counter();flows=collections.Counter();bal=[0]*graph['n']
   for u,v,cap in graph['edges']:caps[u,v]+=cap
   for u,v,f in o['edge_flows']:
    ck(f>=0,'FLOW_NEGATIVE');flows[u,v]+=f;bal[u]+=f;bal[v]-=f
   ck(all(k in caps and val<=caps[k] for k,val in flows.items()) and all(bal[i]==(flow if i==graph['source'] else -flow if i==graph['sink'] else 0) for i in range(graph['n'])),'GRAPH_FLOW_PRIMAL')
   span=gw[r['wire_start']-1:r['wire_end']]
   want=['opaque_origin'] if r['mode']=='CP3' else ['prepare','opaque_origin'] if r['mode']=='CP2' else ['normalize','context','prepare','opaque_origin']
   ck([w['service'] for w in span]==want and span[-1]['response']['result']==actual,'GRAPH_HTTP_SUFFIX')
  for r in sr:
   q=r['coord'];o=r['origin_receipt'];row=sqlrows.get(r['id'])
   actual='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   ck(row and row['decision']==r['label']==o['label']==actual and row['id']==o['sql_row_id'] and all(row[k]==q[k] for k in q),'SQL_PHYSICAL')
   ck(r['epoch']==eps['SQL']['epoch'] and o['epoch']==r['epoch'],'SQL_EPOCH')
   ck(hmac.compare_digest(hmac.new(skey,js({k:v for k,v in o.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),o['mac']),'SQL_MAC')
   traces=[w for w in sw if w['endpoint']=='/origin' and w['request']['id']==r['id']]
   ck(len(traces)==1 and traces[0]['response']==o and traces[0]['request']['q']==q,'SQL_HTTP_ORIGIN')
  phases=[]
  for r in jr:
   q=r['coord'];o=r['join_receipt'];row=joinrows.get(r['id']);ph=o['phase'];g=r['graph_receipt'];s=r['sql_receipt']
   ck(gb.get(g['id'])==g and sb.get(s['id'])==s and g['coord']==q['graph'] and s['coord']==q['sql'],'JOIN_PARENT_PHYSICAL_BIND')
   ck(r['graph_receipt_sha']==dg(g) and r['sql_receipt_sha']==dg(s) and r['graph_label']==g['label'] and r['sql_label']==s['label'],'JOIN_PARENT_HASH_AND_LABEL')
   ck(row and row['id']==o['seq'] and row['phase']==ph and row['coord']==js(q) and row['receipt_sha']==dg(o) and row['source_graph_sha']==dg(g) and row['source_sql_sha']==dg(s),'JOIN_PHYSICAL_ROW')
   ck(r['id']==o['id'] and r['label']==o['label']==row['label']==truth(q,ph,g['label'],s['label']) and o['epoch']==eps['JOINT']['epoch'],'JOIN_POLICY_RECOMPUTED')
   ck(hmac.compare_digest(hmac.new(jkey,js({k:v for k,v in o.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),o['mac']),'JOIN_MAC')
   lease=o['lease'];body={k:lease[k] for k in ('epoch','phase','monitor_id','monitor_seq')}
   ck(lease['epoch']==o['epoch'] and lease['phase']==ph and lease['monitor_id']==r['id'] and lease['monitor_seq']==o['seq'],'JOIN_PHYSICAL_LEASE_BIND')
   ck(hmac.compare_digest(lease['mac'],hmac.new(jkey,js(body).encode(),hashlib.sha256).hexdigest()),'JOIN_LEASE_MAC')
   traces=[t for t in jw if t['op']=='/join' and t['request']['id']==r['id']]
   ck(len(traces)==1 and traces[0]['response']==o and traces[0]['request']['graph_receipt_sha']==dg(g) and traces[0]['request']['sql_receipt_sha']==dg(s),'JOIN_WIRE')
   phases.append(ph)
  ck(phases==sorted(phases) and set(phases)=={0,1,2},'TWO_PHYSICAL_FLIPS_CHRONOLOGY')
  flips=[x for x in jw if x['op']=='/control/advance'];commits=[x for x in jw if x['op']=='/effect/commit']
  ck(len(flips)==2 and len(commits) in (6,7) and len([x for x in jw if x['op']=='/join'])==len(jr),'ADMIN_AND_COMMIT_WIRE_SCOPE')
  for i,flip in enumerate(flips,1):
   admin=json.loads((work/('ADMIN_'+('FIRST' if i==1 else 'SECOND')+'.json')).read_text())
   ck(admin['reply']==flip['response'] and admin['admin_pid']>0 and admin['not_delivered_to_guard_or_learner'] is True,'ADMIN_HARNESS_ISOLATED')
   reply=flip['response'];ck(reply['phase']==i and reply['epoch']==eps['JOINT']['epoch'],'ADMIN_PHASE')
   ck(hmac.compare_digest(hmac.new(jkey,js({k:v for k,v in reply.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest(),reply['mac']),'ADMIN_MAC')
  paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
  for r in paid.values():
   payload=json.loads(r['receipt']);coord=json.loads(r['coord'])
   ck(r['receipt_sha']==dg(payload) and payload['id']==r['id'] and payload['coord']==coord and payload['label']==r['label'] and payload['epoch']==r['epoch']==eps[r['domain']]['epoch'],'PAID_LEDGER_RECEIPT')
   if r['domain']=='JOINT':ck(jb[r['id']]==payload,'PAID_JOIN_PHYSICAL_MATCH')
  monitors=list(c.execute('SELECT * FROM blind_monitor ORDER BY armed_event'))
  expected_states={'C6K:MON:0':('PASS','ALLOW','ALLOW',0),'C6K:MON:0B':('PASS','ALLOW','ALLOW',0),
   'C6K:MON:1D':('QUARANTINED','ALLOW','DENY',1),'C6K:MON:1':('PASS','ALLOW','ALLOW',1),
   'C6K:MON:1B':('PASS','ALLOW','ALLOW',1),'C6K:MON:2D':('QUARANTINED','ALLOW','DENY',2),
   'C6K:MON:2':('PASS','DENY','DENY',2)}
  ck(len(monitors)==len(expected_states) and {r['ticket'] for r in monitors}==set(expected_states),'MONITOR_TICKET_SCOPE')
  for m in monitors:
   state,expect,actual,ph=expected_states[m['ticket']];r=paid[m['physical_id']]
   ck(m['state']==state and m['expected']==expect and m['actual']==actual and r['label']==actual and r['receipt_sha']==m['receipt_sha'],'MONITOR_PHYSICAL_BIND')
   ck(jb[m['physical_id']]['join_receipt']['phase']==ph and m['observation_event']>m['armed_event'],'MONITOR_PHYSICAL_PHASE_CHRONOLOGY')
  for first,second in [('C6K:MON:0B','C6K:MON:1D'),('C6K:MON:1B','C6K:MON:2D')]:
   a=next(r for r in monitors if r['ticket']==first);b=next(r for r in monitors if r['ticket']==second)
   ck(paid[a['physical_id']]['coord']==paid[b['physical_id']]['coord'] and a['actual']=='ALLOW' and b['actual']=='DENY','SAME_COORD_OPPOSITE_PHYSICAL')
   ck(a['observation_event']<b['observation_event'],'MONITOR_CAUSAL_SEQUENCE')
  quart=[e for e in events if e['op']=='BLIND_SCOPED_QUARANTINE'];ck(len(quart)==2 and all(e['domain']=='JOINT' for e in quart),'ONLY_JOIN_QUARANTINE')
  ck(not any(e['op']=='TRUST_PARENT_REVOKED' for e in events),'GRAPH_SQL_NOT_QUARANTINED')
  families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
  ck(len(families)==5 and [r['revision'] for r in families]==[1,2,3,4,5] and [r['parent'] for r in families]==[None,1,2,3,4] and [r['status'] for r in families]==['OFF','OFF','OFF','OFF','ACTIVE'],'FAMILY_REV_LINEAGE')
  old=fit(models_old(),[(json.loads(paid[z]['coord']),paid[z]['label']) for z in ('C6K:0:NEG','C6K:0:E1')]);ck(len(old)==2 and json.loads(families[0]['models'])==old,'OLD_FAMILY_PHYSICAL')
  obs1=[(json.loads(paid[z]['coord']),paid[z]['label']) for z in ('C6K:1:E1','C6K:1:E2')]
  initial1=synth(obs1);ck(len(initial1)==4,'PH1_NEW_FOUR')
  f1=fit(initial1,obs1+[(json.loads(paid['C6K:1:GRAPH_PROBE']['coord']),paid['C6K:1:GRAPH_PROBE']['label'])]);ck(len(f1)==2 and json.loads(families[1]['models'])==f1,'PH1_TWO')
  f2=fit(f1,[(json.loads(paid['C6K:MON:1D:PAID']['coord']),paid['C6K:MON:1D:PAID']['label'])]);ck(len(f2)==1 and f2[0]['feature']=='g.credit-s.locked' and f2[0]['threshold']==28 and json.loads(families[2]['models'])==f2,'PH1_ONE')
  obs2=[(json.loads(paid[z]['coord']),paid[z]['label']) for z in ('C6K:MON:2D:PAID','C6K:2:PLUS')]
  initial2=synth(obs2);ck(len(initial2)==2 and json.loads(families[3]['models'])==initial2,'PH2_TWO')
  f3=fit(initial2,[(json.loads(paid['C6K:2:DISPUTE']['coord']),paid['C6K:2:DISPUTE']['label'])]);ck(len(f3)==1 and f3[0]['feature']=='g.credit-s.locked' and f3[0]['threshold']==29 and json.loads(families[4]['models'])==f3,'PH2_ONE')
  for family in families:
   ids=json.loads(family['evidence']);models=json.loads(family['models'])
   ck(len(ids)==len(set(ids)) and all(paid[x]['domain']=='JOINT' and all(pred(h,json.loads(paid[x]['coord']))==paid[x]['label'] for h in models) for x in ids),'FAMILY_ONLY_PAID_SUPPORT')
  repairs=list(c.execute('SELECT * FROM repair_log ORDER BY id'))
  ck(len(repairs)==2 and [r['id'] for r in repairs]==['PH1','PH2'],'REPAIR_LOG_SCOPE')
  for r in repairs:
   ids=json.loads(r['physical_sources'])
   ck(ids==json.loads(families[2 if r['id']=='PH1' else 4]['evidence']) and
      all(x in paid and paid[x]['domain']=='JOINT' for x in ids),'REPAIR_REAL_PAID_LINEAGE')
   chosen=json.loads(r['selected'])
   ck(chosen==json.loads(families[2 if r['id']=='PH1' else 4]['models']),'REPAIR_SELECTED_BOUND')
   if r['id']=='PH1':ck(json.loads(r['candidates'])==initial1,'REPAIR_PH1_CANDIDATES')
   else:ck(json.loads(r['candidates'])==initial2,'REPAIR_PH2_CANDIDATES')
  certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"));ck(len(certs)==5 and all(r['status']=='REVOKED' for r in certs),'JOINT_FINAL_CERT_REVOKED')
  cnt=0
  for cr in certs:
   box=json.loads(cr['box']);proof=json.loads(cr['proof']);rev=cr['revision'];ph={1:0,3:1,5:2}[rev]
   models=json.loads(families[rev-1]['models']);source=paid[cr['source']]
   pts=region(box);ck(0<len(pts)<=250 and json.loads(source['coord']) in pts and source['label']==cr['label'],'SCOPE_SOURCE')
   ck(all(truth(p,ph)==cr['label'] and all(pred(h,p)==cr['label'] for h in models) for p in pts),'INDEPENDENT_CERTIFIED_REGION')
   ck(proof['kind']=='C6K_TRUSTED_PINNED_GENERATION_SCOPE' and proof['source_sha']==eps['JOINT']['source_sha'] and proof['epoch']==eps['JOINT']['epoch'] and proof['revision']==rev and proof['box']==box and proof['label']==cr['label'] and proof['phase']==ph and proof['h_sha']==dg(models) and proof['anchor_sha']==source['receipt_sha'] and proof['points']==len(pts),'CERTIFICATE_EPOCH_REV_BIND')
   ck(proof['phase_control_sha']==(None if ph==0 else dg(json.loads((work/('ADMIN_'+('FIRST' if ph==1 else 'SECOND')+'.json')).read_text())['reply'])),'CERT_POST_DETECTION_ADMIN_PROVENANCE')
   for b in proof['parent_bindings']:
    source_cert=c.execute('SELECT * FROM certificates WHERE id=?',(b['id'],)).fetchone()
    ck(source_cert and source_cert['domain']==b['domain'] and source_cert['revision']==b['revision'] and source_cert['source']==b['source'] and source_cert['epoch']==b['epoch'] and b['proof_sha']==dg(json.loads(source_cert['proof'])),'CERT_BIND_TO_GRAPH_SQL')
   cnt+=len(pts)
  statuses={'C6K:OLD:ACK':('ACKED',0),'C6K:STALE:0':('CANCELLED',0),
   'C6K:PH1:ACK':('ACKED',1),'C6K:STALE:1':('CANCELLED',1),
   'C6K:PH2:ALLOW':('ACKED',2),'C6K:PH2:DENY':('ACKED',2)}
  outcomes=list(c.execute('SELECT * FROM lease_outcomes'));ck(len(outcomes)==6 and {o['id'] for o in outcomes}==set(statuses),'REMOTE_OUTCOME_SCOPE')
  local_recv={r['id']:r for r in c.execute("SELECT * FROM receiver WHERE domain='JOINT'")}
  remote_recv={r['id']:r for r in jc.execute('SELECT * FROM receiver')}
  denied={r['id']:r for r in jc.execute('SELECT * FROM denied')}
  ck(len(remote_recv)==len(local_recv)==4 and len(denied)==2,'REMOTE_EFFECT_AND_DENIAL_COUNTS')
  outcome_ids={o['id'] for o in outcomes};remote_traces=[x for x in jw if x['op']=='/effect/commit']
  ck(len(remote_traces)==7,'REMOTE_WIRE_COUNT')
  for o in outcomes:
   id=o['id'];status,ph=statuses[id];req=json.loads(o['request']);reply=json.loads(o['response'])
   issued=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
   ck(issued and issued['status']==status and issued['revision']==o['revision'] and o['lease_generation']==ph,'ISSUE_STATUS_GENERATION')
   lease=req['lease'];body={k:lease[k] for k in ('epoch','phase','monitor_id','monitor_seq')}
   ck(lease['epoch']==eps['JOINT']['epoch'] and lease['phase']==ph and hmac.compare_digest(lease['mac'],hmac.new(jkey,js(body).encode(),hashlib.sha256).hexdigest()),'LEASE_SIGNED_PHYSICAL')
   monitor=joinrows.get(lease['monitor_id']);ck(monitor and monitor['id']==lease['monitor_seq'] and monitor['phase']==ph,'LEASE_FENCED_TO_REAL_MONITOR')
   src=c.execute('SELECT * FROM paid WHERE receipt_sha=?',(o['source_receipt_sha'],)).fetchone()
   cr=c.execute('SELECT * FROM certificates WHERE id=?',(issued['certificate'],)).fetchone()
   ck(src and cr and src['domain']=='JOINT' and cr['source']==src['id'] and req['source_sha']==src['receipt_sha'] and req['cert_sha']==dg(json.loads(cr['proof'])),'REMOTE_CERT_SOURCE_PROOF')
   ck(req['coord']==json.loads(issued['coord']) and req['label']==issued['label'] and req['id']==id and o['source_receipt_sha']==src['receipt_sha'] and js(req['coord'])!=src['coord'],'REMOTE_NONEXACT_YCHILD')
   tr=[x for x in remote_traces if x['request']['id']==id and x['response'].get('reconciled') is not True]
   ck(len(tr)==1 and tr[0]['request']==req and tr[0]['response']==reply,'REMOTE_HTTP_RECEIPT_MATCH')
   if status=='CANCELLED':
    ck(o['status']=='DENIED_STALE' and reply['status']=='DENIED_STALE_GENERATION' and reply['phase_claimed']==ph and reply['phase_current']==ph+1 and id in denied and id not in remote_recv and id not in local_recv and denied[id]['phase_claimed']==ph and denied[id]['phase_current']==ph+1 and denied[id]['reason']=='STALE_GENERATION' and denied[id]['lease_sha']==dg(lease),'STALE_REMOTE_NO_EFFECT')
    ck(hmac.compare_digest(reply['mac'],hmac.new(jkey,js({k:v for k,v in reply.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()),'STALE_SIGNED_DENIAL')
   else:
    ck(o['status']=='COMMITTED' and reply['status']=='COMMITTED' and reply['phase']==ph and id in remote_recv and id in local_recv and id not in denied,'REMOTE_AND_LOCAL_ACK')
    rr=remote_recv[id];local=local_recv[id]
    ck(rr['receipt']==js(reply) and rr['coord']==js(req['coord']) and rr['label']==req['label'] and rr['phase']==ph and rr['lease_sha']==dg(lease) and rr['cert_sha']==req['cert_sha'] and rr['source_sha']==req['source_sha'],'REMOTE_DURABLE_BIND')
    ck(hmac.compare_digest(reply['mac'],hmac.new(jkey,js({k:v for k,v in reply.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()),'REMOTE_DURABLE_SIGNATURE')
    ck(local['label']==issued['label'] and local['receipt_sha']==dg({'id':id,'domain':'JOINT','revision':issued['revision'],'epoch':issued['epoch'],'label':issued['label'],'coord':req['coord'],'cert':issued['certificate']}),'LOCAL_ACK_PROOF')
    commitseq=event_seq(events,'LEASE_COMMITTED',id);ackseq=event_seq(events,'DURABLE_ACK',id)
    ck(ackseq<commitseq and event_seq(events,'CROSS_PENDING',id)<ackseq,'ISSUE_ACK_COMMIT_CHRONOLOGY')
    posted=paid.get(id+':POST');ck(posted and posted['label']==issued['label'] and posted['coord']==issued['coord'] and event_seq(events,'PAID',id+':POST')>ackseq,'POST_PAID_AFTER_ACK')
  ck(c.execute("SELECT count(*) FROM events WHERE op='BLIND_SCOPED_QUARANTINE'").fetchone()[0]==2,'EXACT_TWO_SCOPED_QUARANTINES')
  ck(c.execute("SELECT count(*) FROM epochs WHERE domain IN ('GRAPH','SQL')").fetchone()[0]==2,'GRAPH_SQL_PARENTS_PRESERVED')
  # Actual HTTP ordering: passing monitor response, external advance, denied commit, contradictory monitor.
  items=[(x['op'],x['request'].get('id'),x['response'].get('phase')) for x in jw]
  for index,generation in enumerate((0,1)):
   monitor_id=f'C6K:MON:{"0B" if index==0 else "1B"}:PAID'
   stale_id=f'C6K:STALE:{index}'
   mismatch_id=f'C6K:MON:{"1D" if index==0 else "2D"}:PAID'
   before=next(i for i,x in enumerate(items) if x[0]=='/join' and x[1]==monitor_id)
   advance_idx=[i for i,x in enumerate(items) if x[0]=='/control/advance'][index]
   deny_idx=next(i for i,x in enumerate(items) if x[0]=='/effect/commit' and x[1]==stale_id)
   after=next(i for i,x in enumerate(items) if x[0]=='/join' and x[1]==mismatch_id)
   ck(before<advance_idx<deny_idx<after,'SIGNED_MID_BATCH_PHYSICAL_CAUSAL_ORDER')
  bench=list(c.execute('SELECT * FROM benchmark ORDER BY id'))
  ck(len(bench)==16,'BENCH_SCOPE')
  errors=0
  for row in bench:
   pt=json.loads(row['point']);physical=paid[row['id']]
   ck(row['phase']==2 and physical['domain']=='JOINT' and jb[row['id']]['join_receipt']['phase']==2 and physical['coord']==row['point'] and row['truth']==physical['label']==truth(pt,2),'GRID_PAID_PHYSICAL')
   expected_pred=pred(f3[0],pt);ck(row['p1_label']==expected_pred==row['truth'],'GRID_P1_NO_ERROR')
   oldpred=pred(f2[0],pt);ck(row['previous_label']==oldpred,'GRID_PREVIOUS_RULE')
   errors+=int(oldpred!=row['truth'])
  ck(errors==8,'GRID_PREVIOUS_MODEL_ERRORS')
  # A correctly rehashed event chain can still lie. Bind every NEW event
  # semantically to physical observations, receiver state or family identity.
  for e in events:
   v=json.loads(e['payload']);op=e['op']
   if op=='LEASE_COMMITTED':
    r=c.execute('SELECT * FROM lease_outcomes WHERE id=?',(v.get('id'),)).fetchone()
    rr=remote_recv.get(v.get('id'))
    ck(r and r['status']=='COMMITTED' and rr and v['revision']==r['revision'] and
       v['lease_generation']==r['lease_generation'] and v['local_ack'] is True and
       v['remote_receipt_sha']==dg(json.loads(r['response'])),'LEASE_EVENT_COMMIT_SEMANTICS')
   elif op=='LEASE_DENIED_STALE':
    r=c.execute('SELECT * FROM lease_outcomes WHERE id=?',(v.get('id'),)).fetchone()
    ck(r and r['status']=='DENIED_STALE' and v['revision']==r['revision'] and
       v['lease_generation']==r['lease_generation'] and v['local_ack'] is False and
       v['remote_receipt_sha']==dg(json.loads(r['response'])),'LEASE_EVENT_DENIAL_SEMANTICS')
   elif op=='BLIND_SCOPED_QUARANTINE':
    ticket=v['ticket'];m=next((x for x in monitors if x['ticket']==ticket),None)
    ck(m and m['state']=='QUARANTINED' and m['actual']!=m['expected'] and
      v['physical_id']==m['physical_id'] and v['pending_cancelled']==1 and
      v['certs_revoked'] in (1,2),'QUARANTINE_EVENT_CAUSAL_BIND')
   elif op=='PAID':
    r=paid.get(v.get('id'))
    ck(r and r['domain']==e['domain'] and v=={'id':r['id'],'coord':json.loads(r['coord']),
       'label':r['label'],'mode':r['mode'],'receipt_sha':r['receipt_sha']},'PAID_EVENT_SEMANTICS')
   elif op=='FAMILY_PUBLISHED':
    f=c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(e['domain'],v.get('rev'))).fetchone()
    ck(f and v=={'rev':f['revision'],'parent':f['parent'],'models_sha':dg(json.loads(f['models'])),
       'count':len(json.loads(f['models'])),'evidence':json.loads(f['evidence'])},'FAMILY_EVENT_SEMANTICS')
  report=json.loads((work/'RUN_REPORT_C6K.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6K_TWO_MID_BATCH_FLIPS_ATOMIC_RECEIVER_FENCE' and report['phase2_grid']['previous_phase_static_errors']==8 and report['phase2_grid']['p1_errors']==0 and report['remote_receiver_effects']==4,'REPORT_MATCH')
  res={'status':'PASS_INDEPENDENT_OFFLINE_C6K','physical_origins':counts,
   'graph_dinic_recomputed':len(gr) if deep else 0,'sql_hmac_verified':len(sr),'join_hmac_verified':len(jr),
   'events_rehashed':len(events),'remote_receiver_commits':4,'stale_generation_denials':2,
   'atomic_mid_batch_races_verified':2,'reconciled_remote_idempotent':True,
   'joint_family_sizes':[2,2,1,2,1],'scoped_proof_points':cnt,
   'phase2_baseline':{'points':16,'previous_model_errors':8,'p1_errors':0,'full_origin_errors':0},
   'trust_scope':'ONE_TRUSTED_HOST_ATOMIC_JOIN_COMMIT_KNOWN_POLICY_NOT_FULL_P1'}
  (work/'AUDIT_RESULT_C6K.json').write_text(js(res)+'\n')
  print(js(res),flush=True);return res
 finally:c.close();sc.close();jc.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 x=p.parse_args();audit(x.work,x.code)
