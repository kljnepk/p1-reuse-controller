"""Independent evidence audit for C6N two real service restarts.
Do NOT import RESTART_C6N, KERNEL_C6D, or any physical adapter.
Verify immutable parent DB, fresh epochs, physical graph by Dinic,
SQL and JOIN MAC, certificate->fresh anchor, and 8 new durable effects.
"""
from __future__ import annotations
import argparse, hashlib, hmac, json, sqlite3, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(o):return hashlib.sha256(js(o).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(cond,name):
 if not cond:raise AssertionError('AUDIT_C6N_'+name)

def pred(d,h,q):
 if d=='GRAPH':return 'ALLOW' if q['vip'] and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t'] else 'DENY'
 return 'ALLOW' if q['stock']-q['reserved']-q['requested']-h['a']*q['locked']>=h['t'] else 'DENY'

def scope(d,box):
 import itertools
 fields=('balance','credit','amount') if d=='GRAPH' else ('stock','reserved','locked','requested')
 for v in itertools.product(*(range(box[f][0],box[f][1]+1) for f in fields)):
  q=dict(zip(fields,v))
  if d=='GRAPH':q['vip']=True
  yield q

def audit(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 old=sqlite3.connect(parent/'MACHINE.sqlite');old.row_factory=sqlite3.Row
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','INTEGRITY')
  original_events=[tuple(r) for r in old.execute('SELECT * FROM events ORDER BY seq')]
  new_events=[tuple(r) for r in c.execute('SELECT * FROM events ORDER BY seq LIMIT ?',(len(original_events),))]
  ck(original_events==new_events,'PARENT_EVENTS_CHANGED')
  # Rehash the entire chain, then check meanings of new events against ledgers.
  events=list(c.execute('SELECT * FROM events ORDER BY seq'))
  previous='0'*64
  original_len=len(original_events)
  for i,e in enumerate(events,1):
   payload=json.loads(e['payload'])
   ck(e['seq']==i and e['prev']==previous and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':payload,'prev':previous}),'EVENT_CHAIN')
   previous=e['digest']
   if i<=original_len:continue
   domain=e['domain'];op=e['op']
   allowed={'N_NEW_PHYSICAL_EPOCH','N_JOIN_STAYS_OFF','N_REQUALIFIED_FROM_FRESH_ORIGIN',
     'N_PAID_ONLY_UNREPRESENTABLE','N_SESSION_FENCED_OFF','PAID','CERTIFIED','ISSUE_PENDING',
     'DURABLE_ACK','POST_CONFIRMED','FINAL_OFF'}
   ck(op in allowed,'NEW_EVENT_UNEXPECTED_TYPE')
   if op=='N_NEW_PHYSICAL_EPOCH':
    row=c.execute('SELECT * FROM n_sessions WHERE generation=? AND domain=?',(payload['generation'],domain)).fetchone()
    ck(row and payload=={'generation':row['generation'],'old_epoch':row['old_epoch'],'new_epoch':row['new_epoch'],
      'source_sha':row['source_sha'],'no_legacy_authority':True},'EVENT_EPOCH_MEANING')
   elif op=='N_REQUALIFIED_FROM_FRESH_ORIGIN':
    row=c.execute('SELECT * FROM n_qualifications WHERE generation=? AND domain=?',(payload['generation'],domain)).fetchone()
    ck(row and payload['new_revision']==row['revision'] and payload['models_sha']==row['models_sha'] and
       payload['paid_refs']==json.loads(row['evidence']),'EVENT_FAMILY_MEANING')
   elif op=='N_PAID_ONLY_UNREPRESENTABLE':
    row=c.execute('SELECT * FROM n_joins WHERE generation=?',(payload['generation'],)).fetchone()
    ck(row and payload['paid_id']==row['paid_id'] and payload['label']==row['label'],'EVENT_JOIN_MEANING')
   elif op=='N_JOIN_STAYS_OFF':
    ck(payload['reason']=='OLD_LANGUAGE_EXHAUSTED_AND_EPOCH_CHANGED','EVENT_JOIN_OFF_REASON')
   elif op=='N_SESSION_FENCED_OFF':
    ck(payload.get('no_reuse_after_service_shutdown') is True,'EVENT_FENCE_OFF')
   elif op=='PAID':
    r=c.execute('SELECT * FROM paid WHERE id=?',(payload['id'],)).fetchone()
    ck(r and r['domain']==domain and payload=={'id':r['id'],'coord':json.loads(r['coord']),
      'label':r['label'],'mode':r['mode'],'receipt_sha':r['receipt_sha']},'EVENT_PAID_MEANING')
   elif op=='CERTIFIED':
    r=c.execute('SELECT * FROM certificates WHERE id=?',(payload['id'],)).fetchone()
    ck(r and r['domain']==domain and payload=={'id':r['id'],'revision':r['revision'],
      'label':r['label'],'proof_sha':dg(json.loads(r['proof']))},'EVENT_CERT_MEANING')
   elif op=='ISSUE_PENDING':
    r=c.execute('SELECT * FROM issues WHERE id=?',(payload['id'],)).fetchone()
    ck(r and r['domain']==domain and payload=={'id':r['id'],'coord':json.loads(r['coord']),
      'rev':r['revision'],'cert':r['certificate'],'label':r['label']},'EVENT_ISSUE_MEANING')
   elif op=='DURABLE_ACK':
    r=c.execute('SELECT * FROM receiver WHERE id=?',(payload['id'],)).fetchone()
    ck(r and r['domain']==domain and payload=={'id':r['id'],'receipt_sha':r['receipt_sha']},'EVENT_ACK_MEANING')
   elif op=='POST_CONFIRMED':
    r=c.execute('SELECT * FROM paid WHERE id=?',(payload['physical_id'],)).fetchone()
    ck(r and r['domain']==domain and payload['id']+':POST'==r['id'] and payload.get('match') is True,'EVENT_POST_MEANING')
   else:
    ck(payload=={'domain':domain},'EVENT_FINAL_OFF_MEANING')

  for tab in ('paid','receiver','l_outbox','l_repairs','m_languages','l_inbox','l_subsets','l_diagnostic','m_transitions'):
   a=[tuple(r) for r in old.execute('SELECT * FROM '+tab+' ORDER BY rowid')]
   b=[tuple(r) for r in c.execute('SELECT * FROM '+tab+' ORDER BY rowid LIMIT ?',(len(a),))]
   ck(a==b,'PARENT_TABLE_CHANGED_'+tab)
  ck(sha((parent/'MACHINE.sqlite').read_bytes())==sha((work/'C6M_PARENT_SNAPSHOT/MACHINE.sqlite').read_bytes()),'PARENT_RAW_SNAPSHOT')
  ck([tuple(r) for r in c.execute('SELECT * FROM n_sessions ORDER BY generation,domain')][0][0]==1,'SESSION_MISSING')
  sessions=list(c.execute('SELECT * FROM n_sessions ORDER BY generation,domain'))
  ck(len(sessions)==6 and {(r['generation'],r['domain']) for r in sessions}=={(g,d) for g in (1,2) for d in ('GRAPH','SQL','JOINT')},'SESSIONS_COUNT')
  origins={r['domain']:r for r in old.execute('SELECT * FROM epochs')}
  latest={}
  for generation in (1,2):
   for d in ('GRAPH','SQL','JOINT'):
    r=next(r for r in sessions if r['generation']==generation and r['domain']==d)
    ck(r['old_epoch']==(origins[d]['epoch'] if generation==1 else latest[d]) and r['old_epoch']!=r['new_epoch'],'EPOCH_CHAIN_'+d)
    ck(r['source_sha']==origins[d]['source_sha'],'SOURCE_PIN_'+d)
    latest[d]=r['new_epoch']
  ck(all(tuple(c.execute('SELECT epoch,status FROM epochs WHERE domain=?',(d,)).fetchone())==(latest[d],'OFF') for d in latest),'FINAL_EPOCH_OFF')
  # Verify every new physical paid response, not only the aggregate counters.
  physical=0;cert_points=0;new_paid=list(c.execute("SELECT * FROM paid WHERE id LIKE 'N1:%' OR id LIKE 'N2:%'"));ck(len(new_paid)>=26,'PAID_COUNT')
  protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions']['MESH_2']
  expected_sha={'GRAPH':sha((code/'SERVICE_C5H.py').read_bytes()),'SQL':sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'JOINT':sha((code/'JOIN_SERVICE_C6M.py').read_bytes())}
  for r in new_paid:
   d=r['domain'];g=int(r['id'][1]);ep=next(s['new_epoch'] for s in sessions if s['generation']==g and s['domain']==d)
   q=json.loads(r['coord']);rc=json.loads(r['receipt']);ck(r['epoch']==ep==rc['epoch'] and rc['id']==r['id'] and rc['label']==r['label'] and rc['coord']==q and dg(rc)==r['receipt_sha'],'PAID_BODY')
   ck(rc['source_sha']==expected_sha[d],'PAID_SOURCE_SHA')
   if d=='GRAPH':
    cert=rc['origin_receipt'];graph=graph_from_spec(spec,q)
    flow=dinic(graph);y='ALLOW' if q['vip'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 and flow>=q['amount'] else 'DENY'
    ck(flow==cert['max_flow'] and y==r['label'] and cert['final_label']==y and cert['graph_sha256']==dg(graph),'GRAPH_INDEPENDENT_FLOW')
    physfile=work/f'N{g}_GRAPH/GRAPH_ORIGIN.jsonl';receipts=[json.loads(l) for l in physfile.read_text().splitlines()]
    ck(cert in receipts,'GRAPH_PHYSICAL_RECEIPT_FILE')
    physical+=1
   elif d=='SQL':
    receipt=rc['origin_receipt'];body={k:receipt[k] for k in ('label','request_id','sql_row_id','prepared_sha','epoch')}
    key=json.loads((work/f'N{g}_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex']
    mac=hmac.new(bytes.fromhex(key),js(body).encode(),hashlib.sha256).hexdigest()
    y='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
    sq=sqlite3.connect(work/f'N{g}_SQL/SQL_ORIGIN.sqlite');sq.row_factory=sqlite3.Row
    rec=sq.execute('SELECT * FROM origin_calls WHERE request_id=?',(r['id'],)).fetchone();sq.close()
    ck(rec and rec['decision']==y==r['label'] and rec['id']==receipt['sql_row_id'] and receipt['mac']==mac,'SQL_INDEPENDENT_ORIGIN')
    physical+=1
   else:
    receipt=rc['join_receipt'];key=json.loads((work/f'N{g}_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex']
    body={k:v for k,v in receipt.items() if k!='mac'}
    ck(hmac.new(bytes.fromhex(key),js(body).encode(),hashlib.sha256).hexdigest()==receipt['mac'],'JOIN_HMAC')
    ck(receipt['epoch']==ep and receipt['id']==r['id'] and receipt['label']==r['label'],'JOIN_PHYSICAL_BODY')
    ck(r['label']=='ALLOW' and receipt['phase']==0,'JOIN_PHASE0_RESULT')
    ck(c.execute('SELECT count(*) FROM family WHERE domain=? AND status=?',('JOINT','ACTIVE')).fetchone()[0]==0,'JOIN_UNSAFE_REUSE')
    physical+=1
  qual=list(c.execute('SELECT * FROM n_qualifications ORDER BY generation,domain'))
  ck(len(qual)==4,'QUALIFICATION_COUNT')
  for r in qual:
   d=r['domain'];g=r['generation'];v=r['revision'];f=c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(d,v)).fetchone()
   old_models=json.loads(old.execute('SELECT models FROM family WHERE domain=? ORDER BY revision DESC LIMIT 1',(d,)).fetchone()[0])
   ck(f and f['status']=='OFF' and json.loads(f['models'])==old_models and dg(old_models)==r['models_sha'],'FAMILY_MODELS')
   evidence=json.loads(r['evidence']);ck(len(evidence)==4 and evidence==json.loads(f['evidence']),'FRESH_EVIDENCE_COUNT')
   for rid in evidence:
    paid=c.execute('SELECT * FROM paid WHERE id=?',(rid,)).fetchone()
    ck(paid and paid['domain']==d and paid['epoch']==next(s['new_epoch'] for s in sessions if s['generation']==g and s['domain']==d),'EVIDENCE_FRESH')
    ck(pred(d,old_models[0],json.loads(paid['coord']))==paid['label'],'MODEL_PROSPECTIVE')
   ct=list(c.execute('SELECT * FROM certificates WHERE domain=? AND revision=?',(d,v)))
   ck(len(ct)==2 and all(x['status']=='REVOKED' for x in ct),'CERT_FINAL_REVOKED')
   for cr in ct:
    src=c.execute('SELECT * FROM paid WHERE id=?',(cr['source'],)).fetchone()
    pf=json.loads(cr['proof']);box=json.loads(cr['box']);points=list(scope(d,box));ck(src and src['epoch']==next(s['new_epoch'] for s in sessions if s['generation']==g and s['domain']==d),'CERT_FRESH_ANCHOR')
    ck(cr['label']==src['label'] and pf['epoch']==src['epoch'] and pf['revision']==v and pf['h_sha']==r['models_sha'] and pf['source_receipt_sha']==src['receipt_sha'] and pf['box']==box and pf['label']==cr['label'],'CERT_PROOF_BIND')
    ck(all(pred(d,old_models[0],p)==cr['label'] for p in points),'CERT_H_REGION')
    for p in points:
     if d=='GRAPH':
      fl=dinic(graph_from_spec(spec,p));expected='ALLOW' if p['vip'] and p['balance']>=65 and p['balance']+p['credit']-p['amount']>=61 and fl>=p['amount'] else 'DENY'
     else:expected='ALLOW' if p['stock']-p['reserved']-p['locked']>=p['requested'] else 'DENY'
     ck(expected==cr['label'],'CERT_INDEPENDENT_UNIFORM');cert_points+=1
  expected_issues={f'N{g}:{d}:DELIVER:{lab}' for g in (1,2) for d in ('GRAPH','SQL') for lab in ('ALLOW','DENY')}
  actual={r['id'] for r in c.execute('SELECT id FROM issues WHERE id LIKE "N1:%" OR id LIKE "N2:%"')}
  ck(actual==expected_issues,'ISSUE_8_EXACT')
  effects={r['id'] for r in c.execute('SELECT id FROM receiver WHERE id LIKE "N1:%" OR id LIKE "N2:%"')}
  ck(effects==expected_issues,'EFFECTS_8_EXACT')
  for id in expected_issues:
   iss=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();rec=c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
   ck(iss['status']=='ACKED' and iss['label']==rec['label'] and rec['domain']==iss['domain'],'EFFECT_ACK')
   ck(iss['epoch']==next(s['new_epoch'] for s in sessions if s['generation']==int(id[1]) and s['domain']==iss['domain']),'ISSUE_CURRENT_EPOCH')
   paid=c.execute('SELECT * FROM paid WHERE id=?',(id+':POST',)).fetchone();ck(paid and paid['epoch']==iss['epoch'] and paid['label']==iss['label'],'PAID_POST')
  ck(len(list(c.execute('SELECT * FROM n_joins')))==2,'JOIN_FALLBACKS_COUNT')
  for r in c.execute('SELECT * FROM n_joins'):
   ck(r['no_reuse']==1 and r['paid_id'] in {x['id'] for x in new_paid if x['domain']=='JOINT'},'JOIN_FALLBACK_PROVEN')
  report={'status':'PASS_INDEPENDENT_OFFLINE_C6N','new_physical_paid_recomputed':physical,
   'fresh_session_epochs':6,'fresh_family_revisions':4,'new_certified_durable_effects':8,
   'certified_scope_points':cert_points,'paid_only_join_fallbacks':2,
   'historical_event_prefix_preserved':len(original_events),'historical_acks_preserved':True,
   'limitation':'CLEAN_SERVICE_RESTART_TWO_GENERATIONS_NO_REMOTE_UNKNOWN_IO_FAILOVER_NOT_FULL_P1'}
  (work/'AUDIT_RESULT_C6N.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(js(report),flush=True);return report
 finally:c.close();old.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();audit(a.work,a.code,a.parent)
