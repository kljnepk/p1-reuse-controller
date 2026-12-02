"""Independent C6O offline auditor (does NOT import RUN/REMOTE/RECEIVER).
Checks preserved C6N parent, fresh GRAPH/SQL origin and source proofs, atomic
remote effects, authentic status replies, outbox reconciliation and real crash
markers. Explicit trust: one local SQLite receiver with persisted idempotency.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(condition,why):
 if not condition:raise AssertionError('AUDIT_C6O_'+why)
def pred(domain,model,q):
 if domain=='GRAPH':return 'ALLOW' if q['vip'] and q['balance']>=model['b'] and q['balance']+q['credit']-q['amount']>=model['t'] else 'DENY'
 return 'ALLOW' if q['stock']-q['reserved']-q['requested']-model['a']*q['locked']>=model['t'] else 'DENY'
def box_points(domain,box):
 if domain=='GRAPH':
  for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in ('balance','credit','amount'))):yield {'balance':b,'credit':c,'amount':a,'vip':True}
 else:
  for s,r,l,q in itertools.product(*(range(box[k][0],box[k][1]+1) for k in ('stock','reserved','locked','requested'))):yield {'stock':s,'reserved':r,'locked':l,'requested':q}
def policy(domain,q,spec):
 if domain=='GRAPH':
  flow=dinic(graph_from_spec(spec,q));label='ALLOW' if q['vip'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 and flow>=q['amount'] else 'DENY'
  return label,flow
 if domain=='SQL':return ('ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'),q['stock']-q['reserved']-q['locked']-q['requested']
 raise AssertionError('AUDIT_C6O_UNKNOWN_POLICY_DOMAIN')
def read_db(path):
 c=sqlite3.connect(str(path));c.row_factory=sqlite3.Row;ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY_'+Path(path).name)
 return c

def audit(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 old=read_db(parent/'MACHINE.sqlite');c=read_db(work/'MACHINE.sqlite')
 remote=read_db(work/'REMOTE_RECEIVER/EFFECT_RECEIVER.sqlite')
 try:
  ck(sha((parent/'MACHINE.sqlite').read_bytes())==sha((work/'C6N_PARENT_SNAPSHOT/MACHINE.sqlite').read_bytes()),'PARENT_RAW_SNAPSHOT')
  for table in ('events','paid','receiver','l_outbox','l_repairs','m_languages','l_inbox','l_subsets','l_diagnostic','m_transitions','n_sessions','n_qualifications','n_joins'):
   original=[tuple(r) for r in old.execute('SELECT * FROM '+table+' ORDER BY rowid')]
   copy=[tuple(r) for r in c.execute('SELECT * FROM '+table+' ORDER BY rowid LIMIT ?',(len(original),))]
   ck(original==copy,'HISTORIC_TABLE_CHANGED_'+table)
  parent_events=old.execute('SELECT count(*) FROM events').fetchone()[0]
  parent_receiver=old.execute('SELECT count(*) FROM receiver').fetchone()[0]
  parent_outbox=old.execute('SELECT count(*) FROM l_outbox').fetchone()[0]
  ck(parent_events>=220 and parent_receiver>=15 and parent_outbox>=7,'PARENT_HISTORY_EXPECTED')
  prev='0'*64;events=list(c.execute('SELECT * FROM events ORDER BY seq'))
  for i,r in enumerate(events,1):
   payload=json.loads(r['payload'])
   ck(r['seq']==i and r['prev']==prev and r['digest']==dg({'domain':r['domain'],'op':r['op'],'payload':payload,'prev':prev}),'EVENT_CHAIN')
   prev=r['digest']
  original_sessions=[tuple(r) for r in old.execute('SELECT * FROM n_sessions ORDER BY generation,domain')]
  sessions=list(c.execute('SELECT * FROM n_sessions ORDER BY generation,domain'))
  ck(len(sessions)==9 and len(original_sessions)==6 and [tuple(r) for r in sessions[:6]]==original_sessions,'FRESH_SESSIONS')
  newest={r['domain']:r for r in sessions if r['generation']==3}
  ck(set(newest)=={'GRAPH','SQL','JOINT'},'THIRD_SESSION_DOMAINS')
  sha_s={'GRAPH':sha((code/'SERVICE_C5H.py').read_bytes()),'SQL':sha((code/'SERVICE_SQL_C6C.py').read_bytes()),'JOINT':sha((code/'JOIN_SERVICE_C6M.py').read_bytes())}
  for d,r in newest.items():
   prior=next(x for x in sessions if x['generation']==2 and x['domain']==d)
   ck(prior['new_epoch']==r['old_epoch'] and r['old_epoch']!=r['new_epoch'] and r['source_sha']==sha_s[d],'SESSION_SOURCE_EPOCH')
   end=c.execute('SELECT epoch,status FROM epochs WHERE domain=?',(d,)).fetchone()
   ck(tuple(end)==(r['new_epoch'],'OFF'),'FINAL_EPOCH_OFF')
  ck(c.execute("SELECT count(*) FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0,'JOINT_UNREPRESENTABLE')
  ck(c.execute("SELECT count(*) FROM certificates WHERE status='ACTIVE'").fetchone()[0]==0,'CERTS_FENCED_ON_SHUTDOWN')
  # New origin receipts: no RUN, adapter or P1 policy imported here.
  spec=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())['profile_definitions']['MESH_2']
  paid=list(c.execute("SELECT * FROM paid WHERE id LIKE 'N3:%' OR id LIKE 'O:%'"))
  ck(len(paid)==17,'NEW_PHYSICAL_ORIGINS')
  domain_counts=collections.Counter()
  for r in paid:
   d=r['domain'];domain_counts[d]+=1;obj=json.loads(r['receipt']);q=json.loads(r['coord'])
   ck(r['epoch']==newest[d]['new_epoch'] and obj['epoch']==r['epoch'] and obj['coord']==q and obj['id']==r['id'] and obj['label']==r['label'] and dg(obj)==r['receipt_sha'],'PAID_EPOCH_AND_RECEIPT')
   ck(obj['source_sha']==sha_s[d],'ORIGIN_CODE_PIN')
   if d in ('GRAPH','SQL'):
    expected,metric=policy(d,q,spec);ck(expected==r['label'],'PHYSICAL_INDEPENDENT_RESULT_'+d)
    if d=='GRAPH':
     rec=obj['origin_receipt'];ck(rec['max_flow']==metric and rec['graph_sha256']==dg(graph_from_spec(spec,q)) and rec['final_label']==expected,'GRAPH_DINIC_AND_RECEIPT')
     receipts=[json.loads(x) for x in (work/'O_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()]
     ck(rec in receipts,'GRAPH_ACTUAL_FILE')
    else:
     receipt=obj['origin_receipt'];secret=bytes.fromhex(json.loads((work/'O_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
     body={k:receipt[k] for k in ('label','request_id','sql_row_id','prepared_sha','epoch')}
     ck(hmac.compare_digest(hmac.new(secret,js(body).encode(),hashlib.sha256).hexdigest(),receipt['mac']),'SQL_PHYSICAL_MAC')
     rc=read_db(work/'O_SQL/SQL_ORIGIN.sqlite')
     try:
      row=rc.execute('SELECT * FROM origin_calls WHERE request_id=?',(r['id'],)).fetchone()
      ck(row and row['decision']==expected and receipt['sql_row_id']==row['id'],'SQL_PHYSICAL_TRANSACTION')
     finally:rc.close()
   else:
    rec=obj['join_receipt'];secret=bytes.fromhex(json.loads((work/'O_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
    unsigned={k:v for k,v in rec.items() if k!='mac'}
    ck(hmac.compare_digest(hmac.new(secret,js(unsigned).encode(),hashlib.sha256).hexdigest(),rec['mac']) and rec['epoch']==r['epoch'] and rec['id']==r['id'] and rec['label']==r['label'],'JOIN_HMAC')
  ck(dict(domain_counts)=={'GRAPH':8,'JOINT':1,'SQL':8},'DOMAIN_PAID_COUNTS')
  qual=list(c.execute('SELECT * FROM n_qualifications WHERE generation=3'))
  ck(len(qual)==2,'QUALIFIED_GRAPH_SQL')
  points=0
  for r in qual:
   d=r['domain'];rev=r['revision'];family=c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(d,rev)).fetchone()
   ck(family and family['status']=='OFF' and len(json.loads(family['models']))==1,'NEW_FAMILY_REVOKED_ON_CLOSE')
   models=json.loads(family['models']);ck(dg(models)==r['models_sha'],'QUALIFIED_MODEL_SHA')
   source_ids=json.loads(r['evidence']);ck(len(source_ids)==4 and source_ids==json.loads(family['evidence']),'FOUR_FRESH_SOURCES')
   for id in source_ids:
    paidrec=c.execute('SELECT * FROM paid WHERE id=?',(id,)).fetchone()
    ck(paidrec and paidrec['epoch']==newest[d]['new_epoch'] and pred(d,models[0],json.loads(paidrec['coord']))==paidrec['label'],'FRESH_MODEL_EVIDENCE')
   certificates=list(c.execute('SELECT * FROM certificates WHERE domain=? AND revision=?',(d,rev)))
   ck(len(certificates)==2 and all(x['status']=='REVOKED' for x in certificates),'TWO_FENCED_CERTS')
   for x in certificates:
    anchor=c.execute('SELECT * FROM paid WHERE id=?',(x['source'],)).fetchone();pf=json.loads(x['proof']);box=json.loads(x['box'])
    ck(anchor and pf['source_receipt_sha']==anchor['receipt_sha'] and pf['revision']==rev and pf['epoch']==anchor['epoch'] and pf['h_sha']==r['models_sha'] and pf['box']==box,'CERT_PROOF_IDENTITY')
    allpoints=list(box_points(d,box));ck(allpoints and json.loads(anchor['coord']) in allpoints,'CERT_ANCHOR_IN_BOX')
    for q in allpoints:
     val,metric=policy(d,q,spec)
     ck(val==x['label'] and pred(d,models[0],q)==x['label'],'CERT_ALL_POINTS_TRUE');points+=1
  # Remote receiver is a separate persisted SQLite. It is not the local ACK mirror.
  effect_rows=list(remote.execute('SELECT * FROM effects ORDER BY receiver_seq'))
  ck(len(effect_rows)==4 and [x['receiver_seq'] for x in effect_rows]==[1,2,3,4],'REMOTE_EFFECTS_EXACTLY_ONCE')
  physical=list(remote.execute('SELECT * FROM physical_log ORDER BY seq'))
  ck(len(physical)==5 and sum(r['op']=='COMMIT_EFFECT' for r in physical)==4 and sum(r['op']=='GENERATION_BUMP' for r in physical)==1,'PHYSICAL_COMMIT_LOG')
  key=(work/'REMOTE_RECEIVER/RECEIVER_KEY.bin').read_bytes();ck(len(key)==32,'REMOTE_KEY_SHA')
  def verify_sig(receipt):
   mac=receipt['mac'];body={k:v for k,v in receipt.items() if k!='mac'}
   ck(hmac.compare_digest(mac,hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()),'SIGNED_REMOTE_STATUS')
  remote_ids={'O:GRAPH:AFTER_COMMIT','O:SQL:CLIENT_SIGKILL','O:GRAPH:BEFORE_COMMIT','O:SQL:STATUS_UNAVAILABLE'}
  actual={r['op_id'] for r in effect_rows};ck(actual==remote_ids,'EXPECTED_REMOTE_KEYS')
  o=list(c.execute('SELECT * FROM o_ops ORDER BY rowid'))
  ck(len(o)==5 and {x['id'] for x in o}==remote_ids|{'O:SQL:STALE_GENERATION'},'O_OPS_SCOPE')
  for r in o:
   id=r['id'];row=c.execute('SELECT * FROM l_outbox WHERE id=?',(id,)).fetchone();issue=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
   ck(row and issue and r['domain']==issue['domain'] and row['request_id']==id and issue['certificate']==r['cert'],'OUTBOX_ISSUE_CERT_BIND')
   body=json.loads(row['payload']);ph=sha(js(body).encode());ck(ph==r['request_sha'] and body['op_id']==id and body['domain']==r['domain'] and body['epoch']==issue['epoch'] and body['coord']==json.loads(issue['coord']) and body['label']==issue['label'] and body['cert']==issue['certificate'],'OUTBOX_PAYLOAD_BIND')
   cert=c.execute('SELECT * FROM certificates WHERE id=?',(body['cert'],)).fetchone();ck(cert and body['proof_sha']==dg(json.loads(cert['proof'])) and body['source_id']==cert['source'] and cert['revision']==body['revision'],'OUTBOX_SOURCE_PROOF')
   if id not in remote_ids:
    ck(r['status']=='FENCED' and row['state']=='CANCELLED' and issue['status']=='CANCELLED' and not remote.execute('SELECT 1 FROM effects WHERE op_id=?',(id,)).fetchone(),'STALE_NO_EFFECT')
    continue
   remote_row=next(x for x in effect_rows if x['op_id']==id)
   ck(remote_row['request_sha']==ph and remote_row['label']==issue['label'] and remote_row['domain']==r['domain'] and remote_row['generation']==1 and json.loads(remote_row['coord'])==json.loads(issue['coord']) and remote_row['cert']==issue['certificate'],'REMOTE_EFFECT_IDENTITY')
   ident={'op_id':id,'request_sha':ph,'identity':remote_row['identity'],'generation':1,'domain':r['domain'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate'],'receiver_seq':remote_row['receiver_seq']}
   ck(remote_row['identity']==sha(js({'op_id':id,'domain':r['domain'],'cert':issue['certificate'],'epoch':issue['epoch']}).encode()) and remote_row['receipt_sha']==sha(js(ident).encode()),'REMOTE_EFFECT_RECEIPT_RECALCULATED')
   rcpt=json.loads(r['acknowledged_response']);verify_sig(rcpt)
   ck(rcpt['status']=='COMMITTED' and rcpt['op_id']==id and rcpt['request_sha']==ph and rcpt['receipt_sha']==remote_row['receipt_sha'] and rcpt['receiver_seq']==remote_row['receiver_seq'] and rcpt['label']==remote_row['label'] and rcpt['domain']==remote_row['domain'] and rcpt['coord']==json.loads(remote_row['coord']) and rcpt['cert']==remote_row['cert'] and rcpt['generation']==remote_row['generation'],'REMOTE_SIGNED_COMMIT_BIND')
   mirror=c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
   ck(r['status']=='ACKED' and row['state']=='ACKED' and issue['status']=='ACKED' and mirror and mirror['receipt_sha']==remote_row['receipt_sha'] and mirror['label']==issue['label'],'OUTBOX_ACK_ATOMIC_MIRROR')
   post=c.execute('SELECT * FROM paid WHERE id=?',(id+':POST',)).fetchone()
   ck(post and post['label']==issue['label'] and post['epoch']==issue['epoch'],'POST_P1_ORIGIN_CONFIRMED')
  # New receipts and journal entries must correspond exactly to the new
  # four local mirror ACKs (plus the four qualified N3 local effects).
  expected_mirrors=remote_ids|{f'N3:{d}:DELIVER:{lab}' for d in ('GRAPH','SQL') for lab in ('ALLOW','DENY')}
  newer_receivers={r['id'] for r in c.execute('SELECT * FROM receiver ORDER BY rowid LIMIT -1 OFFSET ?',(parent_receiver,))}
  ck(newer_receivers==expected_mirrors,'EXTRA_OR_MISSING_LOCAL_RECEIVER')
  expected_issues=expected_mirrors|{'O:SQL:STALE_GENERATION'}
  newer_issues={r['id'] for r in c.execute('SELECT * FROM issues WHERE id LIKE ? OR id LIKE ?',('N3:%','O:%'))}
  ck(newer_issues==expected_issues,'NEW_ISSUE_SCOPE')
  for row in physical:
   if row['op']=='COMMIT_EFFECT':
    body=json.loads(row['body']);rid=row['op_id']
    linked=next((r for r in effect_rows if r['op_id']==rid),None)
    ck(linked and body['op_id']==rid and body['request_sha']==linked['request_sha'] and
       body['receiver_seq']==linked['receiver_seq'] and body['label']==linked['label'] and
       body['coord']==json.loads(linked['coord']),'PHYSICAL_COMMIT_CONTENT')
   else:
    ck(row['op']=='GENERATION_BUMP' and json.loads(row['body'])=={'old':1,'new':2},'RECEIVER_GENERATION_CHRONOLOGY')
  recovery=list(c.execute('SELECT * FROM o_recovery ORDER BY id'))
  actions_set={r['action'] for r in recovery}
  recorded=[r for r in events[parent_events:] if r['op'].startswith('O_') and r['op'][2:] in actions_set]
  ck(len(recorded)==len(recovery),'REMOTE_JOURNAL_EVENTS_EXACT')
  for ev,rr in zip(recorded,recovery):
   body=json.loads(rr['body']);op=c.execute('SELECT domain FROM o_ops WHERE id=?',(rr['op_id'],)).fetchone()
   ck(ev['op']=='O_'+rr['action'] and op and ev['domain']==op['domain'] and
      json.loads(ev['payload'])=={'id':rr['op_id'],**body},'RECOVERY_EVENT_SEMANTIC_RESEAL')
  source_counts=collections.Counter(x['action'] for x in c.execute('SELECT * FROM o_recovery'))
  ck(source_counts['PREPARED']==5 and source_counts['REMOTE_MAY_HAVE_RUN']==7 and source_counts['TRANSPORT_UNKNOWN']==3 and source_counts['STATUS_UNAVAILABLE']>=2 and source_counts['ACK_REMOTE_COMMIT']==4 and source_counts['RECEIVER_VERIFIED_ABSENT']==2 and source_counts['SAME_KEY_RETRY_AUTHORIZED']==2 and source_counts['RECEIVER_GENERATION_FENCED']==1,'RECOVERY_STATE_COUNTS')
  for rr in c.execute("SELECT op_id,action,body FROM o_recovery WHERE action IN ('RECEIVER_VERIFIED_ABSENT','RECEIVER_GENERATION_FENCED')"):
   obs=json.loads(rr['body']);signed=obs.get('signed_reply')
   ck(isinstance(signed,dict),'MISSING_AUTHENTICATED_STATUS')
   verify_sig(signed)
   expected_status='ABSENT' if rr['action']=='RECEIVER_VERIFIED_ABSENT' else 'FENCED'
   ck(signed['status']==expected_status and signed['op_id']==rr['op_id'] and signed['request_sha']==c.execute('SELECT request_sha FROM o_ops WHERE id=?',(rr['op_id'],)).fetchone()[0] and signed['generation']==obs['generation'],'REMOTE_STATUS_AUTHENTICATED_MEANING')
  def actions(id):return [r['action'] for r in c.execute('SELECT action FROM o_recovery WHERE op_id=? ORDER BY id',(id,))]
  ck('RECEIVER_VERIFIED_ABSENT' not in actions('O:GRAPH:AFTER_COMMIT'),'POST_COMMIT_RETRY_PROHIBITED')
  for id in ('O:GRAPH:BEFORE_COMMIT','O:SQL:STATUS_UNAVAILABLE'):
   a=actions(id);ck(a.index('TRANSPORT_UNKNOWN')<a.index('RECEIVER_VERIFIED_ABSENT')<a.index('SAME_KEY_RETRY_AUTHORIZED')<a.index('ACK_REMOTE_COMMIT'),'ABSENCE_BEFORE_REPLAY')
  a=actions('O:SQL:STATUS_UNAVAILABLE')
  ck(a.index('STATUS_UNAVAILABLE')<a.index('RECEIVER_VERIFIED_ABSENT'),'OUTAGE_NO_BLIND_REPEAT')
  ck('STATUS_UNAVAILABLE' in actions('O:GRAPH:AFTER_COMMIT'),'STATUS_FAILED_CLOSED')
  report=json.loads((work/'RUN_REPORT_C6O.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6O_DURABLE_REMOTE_UNKNOWN_IO_RECOVERY' and report['real_sigkill_returncodes']==[-9,-9,-9] and report['remote_effect_count']==4 and report.get('autonomous_remote_outbox_scan') is True,'RUN_REPORT_MUST_MATCH')
  ck(all(x['state'] not in ('INTENT','REMOTE') for x in c.execute('SELECT state FROM l_outbox')),'NO_UNRESOLVED_FINAL')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6O','parent_history_events':parent_events,
   'new_graph_sql_join_origins':dict(domain_counts),'fresh_epoch_count':3,
   'new_certified_scope_points':points,'remote_effects_exactly_once':len(effect_rows),
   'real_SIGKILL_returncodes':report['real_sigkill_returncodes'],
   'no_remote_effect_for_stale_generation':True,'verified_absence_before_same_key_retry':2,
   'remote_signature_and_receipt_checked':4,'paid_postcheck_matches':4,
   'history_receiver_prefix':parent_receiver,'history_outbox_prefix':parent_outbox,
   'trust_scope':'LOCAL_DURABLE_SQLITE_RECEIVER_SHARED_KEY_NO_MULTI_HOST_FAILOVER_NOT_FULL_P1'}
  (work/'AUDIT_RESULT_C6O.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
  print(js(result),flush=True);return result
 finally:
  remote.close();c.close();old.close()
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for x in ('work','code','parent'):p.add_argument('--'+x,required=True)
 a=p.parse_args();audit(a.work,a.code,a.parent)
