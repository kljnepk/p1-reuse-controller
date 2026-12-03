"""Independent semantic audit of C6I. No RUN/KERNEL/adapter/service import.
Recomputes graph Dinic, SQL result, JOIN signed phase receipts, H reconstruction,
post-ACK late mismatch, proof-version fence and scoped recovery. Local-trust only.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6G import expected,predicate,new_family,region

def js(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(v):return hashlib.sha256(js(v).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(p,why):
 if not p:raise AssertionError('AUDIT_C6I_'+why)
def lines(p):return [json.loads(s) for s in Path(p).read_text().splitlines()]

def audit(work,code,deep=True):
 work=Path(work);code=Path(code)
 c=sqlite3.connect(work/'UNIFIED_C6I.sqlite');c.row_factory=sqlite3.Row
 sdb=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sdb.row_factory=sqlite3.Row
 jdb=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jdb.row_factory=sqlite3.Row
 try:
  for db in (c,sdb,jdb):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DATABASE_INTEGRITY')
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
  for i,e in enumerate(events,1):
   ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_HASH_CHAIN')
   prev=e['digest']
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'THREE_EPOCHS_OFF')
  for d,source in [('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6G.py')]:
   ck(eps[d]['source_sha']==sha((code/source).read_bytes()),'PIN_SOURCE_'+d)
  proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=proto['profile_definitions'][proto['tenants']['MESH_2']]
  gr=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gp=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl')
  gw=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl');sr=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');sw=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  jr=lines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jw=lines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  gby={r['id']:r for r in gr};sby={r['id']:r for r in sr};jby={r['id']:r for r in jr}
  ck(len(gr)==len(gp)==len(gby)==25 and len(sr)==len(sby)==24 and len(jr)==len(jby)==11,'PHYSICAL_RECORD_COUNTS')
  skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  jexpired=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())
  jkey=bytes.fromhex(jexpired['expired_key_hex'])
  ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and jexpired['final_phase']==1,'KEY_EPOCH_OR_FINAL_PHASE')
  sqlrows={r['request_id']:r for r in sdb.execute('SELECT * FROM origin_calls')}
  joinrows={r['request_id']:r for r in jdb.execute('SELECT * FROM physical')}
  ck(len(sqlrows)==len(sr) and len(joinrows)==len(jr),'SQL_PHYSICAL_ROW_COUNT')
  for r in gr:
   q=r['coord'];o=r['origin_receipt'];graph=graph_from_spec(spec,q)
   value=dinic(graph) if deep else o['max_flow']
   y='ALLOW' if (q['vip'] and value>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61) else 'DENY'
   ck(r['epoch']==eps['GRAPH']['epoch'] and r['source_sha']==eps['GRAPH']['source_sha'],'GRAPH_SOURCE_EPOCH')
   ck(o['request']['tenant_id']=='MESH_2' and all(o['request'][x]==q[x] for x in ('balance','credit','amount','vip')),'GRAPH_COORD_REQUEST')
   ck(o['graph_sha256']==dg(graph) and o['max_flow']==value and r['label']==o['final_label']==y and gp[o['receipt']-1]==o,'GRAPH_INDEPENDENT_FLOW')
   caps=collections.Counter();loads=collections.Counter();balance=[0]*graph['n']
   for a,b,n in graph['edges']:caps[a,b]+=n
   for a,b,n in o['edge_flows']:
    ck(n>=0,'GRAPH_NEGATIVE_EDGE_FLOW');loads[a,b]+=n;balance[a]+=n;balance[b]-=n
   ck(all(k in caps and val<=caps[k] for k,val in loads.items()) and
    all(balance[i]==(value if i==graph['source'] else -value if i==graph['sink'] else 0) for i in range(graph['n'])),'GRAPH_PRIMAL_FLOW')
   suffix=gw[r['wire_start']-1:r['wire_end']]
   want=['opaque_origin'] if r['mode']=='CP3' else ['prepare','opaque_origin'] if r['mode']=='CP2' else ['normalize','context','prepare','opaque_origin']
   ck([x['service'] for x in suffix]==want and suffix[-1]['response']['result']==r['label'],'GRAPH_HTTP_STAGE')
  for r in sr:
   q=r['coord'];o=r['origin_receipt'];db=sqlrows.get(r['id'])
   y='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   ck(db and r['epoch']==eps['SQL']['epoch'] and r['source_sha']==eps['SQL']['source_sha'] and o['epoch']==r['epoch'],'SQL_SOURCE_EPOCH')
   ck(r['label']==o['label']==db['decision']==y and o['sql_row_id']==db['id'] and
     all(db[x]==q[x] for x in ('stock','reserved','locked','requested')),'SQL_REAL_ROW_LABEL')
   body={k:v for k,v in o.items() if k!='mac'}
   ck(hmac.compare_digest(o['mac'],hmac.new(skey,js(body).encode(),hashlib.sha256).hexdigest()),'SQL_HMAC')
   wire=[x for x in sw if x['endpoint']=='/origin' and x['request']['id']==r['id']]
   ck(len(wire)==1 and wire[0]['request']['q']==q and wire[0]['response']==o,'SQL_HTTP_TRACE')
   raw=[x['endpoint'] for x in sw if x['request']['id']==r['id']]
   want=['/origin'] if r['mode']=='CP3' else ['/prepare','/origin'] if r['mode']=='CP2' else ['/normalize','/prepare','/origin']
   ck(raw==want,'SQL_HTTP_SUFFIX')
  phases=[]
  for r in jr:
   q=r['coord'];o=r['join_receipt'];db=joinrows.get(r['id']);phase=o['phase']
   a=r['graph_receipt'];b=r['sql_receipt']
   ck(gby.get(a['id'])==a and sby.get(b['id'])==b and a['coord']==q['graph'] and b['coord']==q['sql'],'JOIN_PARENT_PHYSICAL')
   ck(a['label']==r['graph_label'] and b['label']==r['sql_label'] and r['graph_receipt_sha']==dg(a) and r['sql_receipt_sha']==dg(b),'JOIN_COMPONENT_SHA')
   ck(db and db['id']==o['seq'] and db['coord']==js(q) and db['phase']==phase and db['label']==o['label'] and db['receipt_sha']==dg(o) and
      db['source_graph_sha']==dg(a) and db['source_sql_sha']==dg(b),'JOIN_SQL_ROW')
   ck(r['label']==o['label']==expected(q,phase,a['label'],b['label']) and o['id']==r['id'] and o['coord']==q and o['epoch']==eps['JOINT']['epoch'],'JOIN_INDEPENDENT_POLICY')
   mac=hmac.new(jkey,js({k:v for k,v in o.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
   ck(hmac.compare_digest(o['mac'],mac),'JOIN_HMAC')
   trace=[x for x in jw if x['op']=='/join' and x['request']['id']==r['id']]
   ck(len(trace)==1 and trace[0]['response']==o and trace[0]['request']['graph_receipt_sha']==dg(a) and trace[0]['request']['sql_receipt_sha']==dg(b),'JOIN_RAW_HTTP_TRACE')
   phases.append(phase)
  ck(phases==sorted(phases) and phases.count(0)==2 and phases.count(1)==9,'PHYSICAL_PHASE_SEQUENCE')
  flips=[r for r in jw if r['op']=='/control/flip'];ck(len(flips)==1 and len([r for r in jw if r['op']=='/join'])==len(jr),'ONE_SIGNED_ADMIN_FLIP')
  control=flips[0]['response'];cb={k:v for k,v in control.items() if k!='mac'}
  ck(control['epoch']==eps['JOINT']['epoch'] and control['phase']==1 and
     hmac.compare_digest(control['mac'],hmac.new(jkey,js(cb).encode(),hashlib.sha256).hexdigest()),'CONTROL_SIGNATURE')
  paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
  for p in paid.values():
   receipt=json.loads(p['receipt']);ck(p['receipt_sha']==dg(receipt) and p['domain'] in eps and
     p['epoch']==receipt['epoch']==eps[p['domain']]['epoch'] and p['id']==receipt['id'] and p['label']==receipt['label'] and p['coord']==js(receipt['coord']),'AUTHORITY_PAID')
   if p['domain']=='JOINT':ck(jby[p['id']]==receipt,'JOINT_LEDGER_VS_PHYSICAL')
  # Reconstruct the old and new H through physically paid observations.
  families=list(c.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"))
  ck(len(families)==3 and [r['revision'] for r in families]==[1,2,3] and [r['parent'] for r in families]==[None,1,2] and
     [r['status'] for r in families]==['OFF','OFF','ACTIVE'],'THREE_JOIN_FAMILY_REVISIONS')
  oldpool=[{'kind':'OLD_INTERVAL','offset':n,'width':w,'id':f'OLD_{n}_{w}'} for n in range(20,28) for w in (0,1)]
  evidence=[['C6I:OLDNEG','C6I:E1'],['C6I:PH1:E1','C6I:PH1:E2','C6I:REPAIR:G'],
            ['C6I:PH1:E1','C6I:PH1:E2','C6I:REPAIR:G','C6I:REPAIR:S','C6I:REPAIR:VALIDATE']]
  oldobs=[(json.loads(paid[x]['coord']),paid[x]['label']) for x in evidence[0]]
  old=[h for h in oldpool if all(predicate(h,q)==y for q,y in oldobs)]
  ck(len(old)==2 and json.loads(families[0]['models'])==old,'OLD_H_RECONSTRUCT')
  seed=[(json.loads(paid[x]['coord']),paid[x]['label']) for x in evidence[1][:2]]
  candidate=new_family(seed[0],seed[1])
  ck(len(candidate)==4,'NEW_GRAMMAR_FOUR_H')
  gg=paid['C6I:REPAIR:G'];qg=json.loads(gg['coord'])
  two=[h for h in candidate if predicate(h,qg)==gg['label']]
  ss=paid['C6I:REPAIR:S'];qs=json.loads(ss['coord'])
  one=[h for h in two if predicate(h,qs)==ss['label']]
  ck(len(two)==2 and len(one)==1 and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28,'NEW_REPAIR_OPERATOR')
  ck(json.loads(families[1]['models'])==two and json.loads(families[2]['models'])==one,'REPAIRED_MODELS_MATCH')
  for i,f in enumerate(families):
   ids=json.loads(f['evidence']);models=json.loads(f['models'])
   ck(ids==evidence[i] and all(paid[x]['domain']=='JOINT' for x in ids),'FAMILY_PAID_LINEAGE')
   ck(all(predicate(h,json.loads(paid[x]['coord']))==paid[x]['label'] for h in models for x in ids),'FAMILY_EVIDENCE_CONSISTENCY')
  # Reconstruct the actual scope proofs without production certifier code.
  certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"))
  ck(len(certs)==3 and all(x['status']=='REVOKED' for x in certs),'JOIN_CERT_FINAL_CLOSED')
  region_checks=0
  for r in certs:
   box=json.loads(r['box']);pf=json.loads(r['proof']);models=json.loads(families[r['revision']-1]['models'])
   points=list(region(box));ck(0<len(points)<=250,'PROOF_FINITE_REGION')
   anchor=paid.get(r['source']);ck(anchor and anchor['domain']=='JOINT' and anchor['label']==r['label'] and anchor['epoch']==eps['JOINT']['epoch'],'PROOF_PHYSICAL_ANCHOR')
   ck(json.loads(anchor['coord']) in points,'PROOF_ANCHOR_OUTSIDE')
   phase=0 if r['revision']==1 else 1
   for pt in points:
    # In this protocol all proof region components are certified ALLOW.
    ck(expected(pt,phase)==r['label'] and all(predicate(m,pt)==r['label'] for m in models),'PROOF_FINITE_DOMAIN_MATH')
   ck(pf['phase']==phase and pf['epoch']==eps['JOINT']['epoch'] and pf['revision']==r['revision'] and pf['h_sha']==dg(models) and
      pf['anchor_sha']==anchor['receipt_sha'] and pf['source_sha']==eps['JOINT']['source_sha'] and pf['box']==box and pf['label']==r['label'] and pf['points']==len(points),'PROOF_SOURCE_EPOCH_VERSION')
   ck(pf['phase_control_sha']==(None if phase==0 else dg(control)),'PROOF_SIGNED_VERSION_BIND')
   # Parent source certs preserved in authority and referenced cryptographically.
   for binding in pf['parent_bindings']:
    pr=c.execute('SELECT * FROM certificates WHERE id=?',(binding['id'],)).fetchone()
    ck(pr and binding['domain']==pr['domain'] and binding['epoch']==pr['epoch'] and binding['revision']==pr['revision'] and
       binding['source']==pr['source'] and binding['proof_sha']==dg(json.loads(pr['proof'])),'PARENT_CERT_PROVENANCE')
   region_checks+=len(points)
  incident=list(c.execute('SELECT * FROM i_incident'))
  ck(len(incident)==1,'ONE_LATE_INCIDENT');x=incident[0]
  prior=c.execute('SELECT * FROM issues WHERE id=?',(x['old_issue'],)).fetchone();receiver=c.execute('SELECT * FROM receiver WHERE id=?',(x['old_issue'],)).fetchone()
  checked=paid.get(x['post_paid_id']);q=json.loads(prior['coord'])
  ck(prior and prior['status']=='ACKED' and prior['revision']==1 and prior['label']==receiver['label']==x['old_label']=='ALLOW' and
     receiver['receipt_sha']==x['old_receiver_sha'] and checked and checked['label']==x['new_label']=='DENY','LATE_MISMATCH_OLD_VS_NEW')
  ck(json.loads(checked['coord'])==q and jby[x['post_paid_id']]['join_receipt']['phase']==1 and x['phase_before']==0 and x['phase_after']==1 and
     x['admin_receipt_sha']==dg(control) and x['quarantine_revoked']==1 and x['quarantine_cancelled']==1 and x['detected_before_quarantine']==1,'LATE_MISMATCH_PROVENANCE')
  ck(expected(q,0)=='ALLOW' and expected(q,1)=='DENY','LATE_SCOPE_TRUTH_CHANGED')
  pending=c.execute('SELECT * FROM issues WHERE id=?',('C6I:OLD:PENDING',)).fetchone()
  ck(pending and pending['revision']==1 and pending['status']=='CANCELLED' and not c.execute("SELECT 1 FROM receiver WHERE id='C6I:OLD:PENDING'").fetchone(),'PENDING_REFUSED_AND_CANCELLED')
  # Hash chaining alone cannot prove semantic chronology; compare actual source events.
  def seq(op,rid=None):
   matches=[e['seq'] for e in events if e['op']==op and (rid is None or json.loads(e['payload']).get('id')==rid)]
   ck(len(matches)==1,'EVENT_MISSING_OR_DUP_'+op+str(rid));return matches[0]
  ack=seq('DURABLE_ACK','C6I:OLD:ACKED')
  flip=seq('C6I_ADMIN_POLICY_SHIFT');fence=seq('C6I_PREDETECTION_FENCE_DENIED')
  post=seq('PAID','C6I:LATE:POST');mismatch=seq('C6I_LATE_POST_MISMATCH');quar=seq('C6G_SCOPED_QUARANTINE')
  r2=next(e['seq'] for e in events if e['op']=='FAMILY_PUBLISHED' and json.loads(e['payload']).get('rev')==2 and e['domain']=='JOINT')
  r3=next(e['seq'] for e in events if e['op']=='FAMILY_PUBLISHED' and json.loads(e['payload']).get('rev')==3 and e['domain']=='JOINT')
  ck(ack<flip<fence<post<mismatch<quar<r2<r3,'LATE_ACK_FLIP_FENCE_POST_QUARANTINE_REPAIR_CHRONOLOGY')
  # Bind event meaning to independently verified receipts, not just a rehashed
  # append-only chain; a forged rechain must not become a valid history.
  ctrl=next(e for e in events if e['op']=='C6I_ADMIN_POLICY_SHIFT')
  ck(json.loads(ctrl['payload'])=={'control_sha':dg(control),'phase':1,
      'old_ack_id':'C6I:OLD:ACKED','unannounced_to_h_learner':True},'CONTROL_EVENT_SEMANTICS')
  late_ev=next(e for e in events if e['op']=='C6I_LATE_POST_MISMATCH')
  ck(json.loads(late_ev['payload'])=={'old_issue':'C6I:OLD:ACKED','old_label':'ALLOW','new_label':'DENY',
      'physical_id':'C6I:LATE:POST','old_receiver_sha':receiver['receipt_sha'],
      'physical_receipt_sha':checked['receipt_sha'],'changed_after_ack':True},'MISMATCH_EVENT_SEMANTICS')
  quarantine_ev=next(e for e in events if e['op']=='C6G_SCOPED_QUARANTINE')
  ck(json.loads(quarantine_ev['payload'])=={'source':'C6I:LATE:POST','reason':'LATE_POST_MISMATCH',
      'revoked':1,'pending_cancelled':1},'QUARANTINE_EVENT_SCOPED')
  chk=next(e for e in events if e['op']=='C6I_PREDETECTION_FENCE_DENIED')
  ck(json.loads(chk['payload'])=={'issue_id':'C6I:OLD:PENDING','physical_paid':False,'receiver_unchanged':True},'PREDETECTION_REFUSAL_MEANING')
  ck(not any(e['op']=='DURABLE_ACK' and json.loads(e['payload']).get('id')=='C6I:OLD:PENDING' for e in events),'STALE_PENDING_NO_ACK')
  scopes=list(c.execute('SELECT * FROM i_checks'))
  ck(len(scopes)==1 and scopes[0]['id']=='UNRELATED_PARENT' and scopes[0]['kind']=='SCOPED' and
     json.loads(scopes[0]['record'])=={'GRAPH':2,'SQL':2},'UNRELATED_PARENT_ACTIVE_AT_RECOVERY')
  ck(not any(e['op']=='TRUST_PARENT_REVOKED' for e in events),'NO_PARENT_REVOKED')
  # Verifiable source Ychild and durable receiver, never same semantic point.
  routed=list(c.execute('SELECT * FROM i_routes'))
  ck(len(routed)==3,'EXACT_THREE_REUSE_ROUTES')
  expect_routes={'C6I:OLD:ACKED':('C6I:E1',1,'ALLOW'),
      'C6I:NEW:ALLOW':('C6I:REPAIR:VALIDATE',3,'ALLOW'),
      'C6I:NEW:DENY':('C6I:REPAIR:S',3,'DENY')}
  for route in routed:
   rid=route['id'];ck(rid in expect_routes,'UNKNOWN_YCHILD_ROUTE')
   source,rev,lab=expect_routes[rid];p=paid.get(source)
   cr=c.execute('SELECT * FROM certificates WHERE id=?',(route['cert'],)).fetchone()
   iss=c.execute('SELECT * FROM issues WHERE id=?',(rid,)).fetchone()
   recv=c.execute('SELECT * FROM receiver WHERE id=?',(rid,)).fetchone()
   q=json.loads(route['coord'])
   ck(p and iss and recv and cr and route['source_id']==source and route['revision']==rev and route['label']==lab and
      iss['revision']==rev and iss['status']=='ACKED' and iss['label']==lab and iss['coord']==route['coord'] and iss['certificate']==route['cert'] and
      recv['label']==lab and recv['receipt_sha']==route['receiver_sha'] and route['source_receipt_sha']==p['receipt_sha'] and cr['source']==source,'YCHILD_SOURCE_CERT_RECEIVER_BIND')
   ck(q!=json.loads(p['coord']),'YCHILD_NONEXACT_SOURCE')
   routed_event=next(e for e in events if e['op']=='C6I_YCHILD_REUSE' and json.loads(e['payload']).get('id')==rid)
   ck(json.loads(routed_event['payload'])=={'id':rid,'source':source,'revision':rev,'cert':route['cert'],
      'coord_sha':dg(q),'source_sha':p['receipt_sha'],'receiver_sha':recv['receipt_sha'],
      'origin_paid_at_issue':False},'ROUTE_EVENT_SEMANTIC_BIND')
   issue_at=seq('CROSS_PENDING',rid);ack_at=seq('DURABLE_ACK',rid);reuse_at=seq('C6I_YCHILD_REUSE',rid)
   ck(issue_at<ack_at<reuse_at and
      not any(e['op']=='PAID' and json.loads(e['payload']).get('coord')==q and e['domain']=='JOINT' and e['seq']<=ack_at for e in events),
      'YCHILD_NO_PAID_BEFORE_ACK')
   receipt_data={'id':rid,'domain':'JOINT','revision':rev,'epoch':eps['JOINT']['epoch'],'label':lab,'coord':q,'cert':route['cert']}
   ck(recv['receipt_sha']==dg(receipt_data),'YCHILD_RECEIVER_SEMANTIC_SHA')
   if rev==1:ck(ack_at<flip,'OLD_ACK_BEFORE_SHIFT')
   else:
    ck(r3<issue_at and post<issue_at,'NEW_ROUTE_AFTER_REPAIR')
    paid_id=rid+':POST'
    ck(paid_id in paid and paid[paid_id]['label']==lab and seq('PAID',paid_id)>ack_at and
      json.loads(paid[paid_id]['coord'])==q,'PAID_POSTISSUE_MATCH')
  ck('C6I:FALLBACK:PAID' in paid and paid['C6I:FALLBACK:PAID']['label']=='DENY' and
      seq('C6I_FALLBACK_ORIGIN')>r3,'FALLBACK_PAID_AFTER_REPAIR')
  fallback_ev=next(e for e in events if e['op']=='C6I_FALLBACK_ORIGIN')
  ck(json.loads(fallback_ev['payload'])=={'id':'C6I:FALLBACK:PAID','label':'DENY',
      'coord_sha':dg(json.loads(paid['C6I:FALLBACK:PAID']['coord']))},'FALLBACK_EVENT_SEMANTICS')
  report=json.loads((work/'RUN_REPORT_C6I.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6I_LATE_YCHILD_DRIFT_SCOPED_REPAIR' and report['new_postpaid']==2 and
     report['repaired_h']==[16,4,2,1] and report['pre_detection_proof_version_fence_denied_pending'],'RUN_REPORT_INVARIANTS')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6I','physical_origins':{'GRAPH':len(gr),'SQL':len(sr),'JOIN':len(jr)},
     'graph_dinic_checked':len(gr) if deep else 0,'sql_signed_verified':len(sr),'join_signed_verified':len(jr),
     'event_chain_semantic_and_sha':len(events),'certified_scope_points':region_checks,
     'old_past_ack_preserved':True,'post_ack_late_mismatch_physically_verified':True,
     'pre_detection_policy_version_fence_blocked_pending':True,
     'only_joint_revoked_before_repair':True,'repaired_h':[16,4,2,1],
     'new_certified_nonexact_reuses':2,'new_paid_postchecks':2,
     'trust_limit':'CONTROLLED_VISIBLE_ADMIN_FLIP_LOCAL_KNOWN_CERTIFIER_NOT_FULL_ASFILED'}
  (work/'AUDIT_RESULT_C6I.json').write_text(js(result)+'\n')
  print(js(result),flush=True)
  return result
 finally:
  c.close();sdb.close();jdb.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();audit(a.work,a.code)
