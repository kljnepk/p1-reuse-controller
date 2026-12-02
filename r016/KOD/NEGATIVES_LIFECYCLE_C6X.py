"""Isolated semantic falsifications; only explicit auditor assertions count."""
import argparse,contextlib,hashlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_LIFECYCLE_C6X import audit,js,dg
from NEGATIVES_C6R import CASES,NEW_CASES,mutate

BASE=[n for n in CASES[:30] if n not in ('YCHILD_RECEIVER','YCHILD_OUTBOX','YCHILD_PAID_POST_RESEAL','FALLBACK_UNPAID')]+NEW_CASES
EXTRA=['CANCEL_RECORD_DELETE','CANCEL_ISSUE_REVIVE','CANCEL_OUTBOX_REVIVE','CANCEL_PAYLOAD_RESEAL','CANCEL_EVENT_RECHAIN','CANCEL_WRONG_REFERENCE','PENDING_SNAPSHOT_SENT','PENDING_SNAPSHOT_ISSUE','EMPTY_SNAPSHOT_MODE','DISPATCH_DROP','DISPATCH_PAYLOAD_REHASH','REMOTE_CANCELLED_EFFECT','REMOTE_EFFECT_LABEL','HISTORICAL_ACK_CANCEL','ACK_FALSE_RECONCILIATION','ACK_WRONG_CONTENT','LATE_POST_REHASH','REV3_PARENT','REV3_H','CERT_REACTIVATE','EMPTY_BODY_RECHAIN','EMPTY_LANGUAGE_REVIVE','EMPTY_INITIAL_MODELS','EMPTY_FALSE_SURVIVOR','EMPTY_FALSE_FALLBACK','EMPTY_FALSE_RESULT','GRID_WRONG_ACTUAL','GRID_DROP','GRID_WRONG_PRIOR_H','REPAIR_MIX_GENERATIONS','RECONCILE_WIRE_CONFLICT','FAULT_FALSE_RETURN','FAULT_FALSE_PREFIX','CANCELLED_AFTER_FALSE_FALLBACK','TERMINAL_DELETE']
RESEALED={'E2_RESEAL_RECEIPT','CONSUMER_RESEAL','PAID_E2_LABEL_RESEAL','E1_PHASE','EVENT_RECHAIN','SOURCE_SEAL_REHASH','SOURCE_CHECKPOINT_REHASH','TRIAL_NEW_CATALOG_REHASH','CANCEL_PAYLOAD_RESEAL','CANCEL_EVENT_RECHAIN','DISPATCH_PAYLOAD_REHASH','LATE_POST_REHASH','EMPTY_BODY_RECHAIN'}
EXTRA+=['LOCAL_ACK_LABEL','LOCAL_ACK_DIGEST','PENDING_SNAPSHOT_PAYLOAD','EMPTY_VOCABULARY_REDUCED']

def rechain(c):
 prev='0'*64
 for r in c.execute('SELECT * FROM events ORDER BY seq').fetchall():
  h=dg({'domain':r['domain'],'op':r['op'],'payload':json.loads(r['payload']),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,r['seq']));prev=h

def alter(work,name):
 if name in BASE:return mutate(work,name)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name=='LOCAL_ACK_LABEL':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6X:LATE:ONE'")
  elif name=='LOCAL_ACK_DIGEST':c.execute("UPDATE receiver SET receipt_sha='bad' WHERE id='C6X:LATE:ONE'")
  elif name=='PENDING_SNAPSHOT_PAYLOAD':
   s=sqlite3.connect(work/'SNAPSHOTS/ACK_WITH_PENDING.sqlite');p=json.loads(s.execute("SELECT payload FROM l_outbox WHERE id='C6X:PENDING:ONE'").fetchone()[0]);p['source_sha']='0'*64;s.execute("UPDATE l_outbox SET payload=? WHERE id='C6X:PENDING:ONE'",(js(p),));s.commit();s.close()
  elif name=='EMPTY_VOCABULARY_REDUCED':
   d=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:3'").fetchone()[0]);d['expanded_derivation']['fields'].remove('sql.locked');c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:3'",(js(d),))
  elif name=='CANCEL_RECORD_DELETE':c.execute("DELETE FROM u_cancelled WHERE id='C6X:PENDING:ONE'")
  elif name=='CANCEL_ISSUE_REVIVE':c.execute("UPDATE issues SET status='PENDING' WHERE id='C6X:PENDING:ONE'")
  elif name=='CANCEL_OUTBOX_REVIVE':c.execute("UPDATE l_outbox SET state='INTENT' WHERE id='C6X:PENDING:ONE'")
  elif name=='CANCEL_PAYLOAD_RESEAL':
   row=c.execute("SELECT payload FROM l_outbox WHERE id='C6X:PENDING:ONE'").fetchone();p=json.loads(row[0]);p['source_sha']='0'*64
   c.execute("UPDATE l_outbox SET payload=? WHERE id='C6X:PENDING:ONE'",(js(p),));c.execute("UPDATE u_cancelled SET payload_sha=? WHERE id='C6X:PENDING:ONE'",(dg(p),))
  elif name=='CANCEL_EVENT_RECHAIN':
   r=c.execute("SELECT seq,payload FROM events WHERE op='U_BRANCH_REVOKED' AND payload LIKE '%C6X:PENDING:ONE%'").fetchone();p=json.loads(r['payload']);p['cancelled']=[];c.execute('UPDATE events SET payload=? WHERE seq=?',(js(p),r['seq']));rechain(c)
  elif name=='CANCEL_WRONG_REFERENCE':c.execute("UPDATE u_cancelled SET physical_id='C6X:R3:ALLOW:POST' WHERE id='C6X:PENDING:ONE'")
  elif name in ('PENDING_SNAPSHOT_SENT','PENDING_SNAPSHOT_ISSUE','EMPTY_SNAPSHOT_MODE'):
   s=sqlite3.connect(work/'SNAPSHOTS'/('TERMINAL_EMPTY.sqlite' if name=='EMPTY_SNAPSHOT_MODE' else 'ACK_WITH_PENDING.sqlite'))
   if name=='PENDING_SNAPSHOT_SENT':s.execute("UPDATE l_outbox SET state='SENDING' WHERE id='C6X:PENDING:ONE'")
   elif name=='PENDING_SNAPSHOT_ISSUE':s.execute("UPDATE issues SET status='ACKED' WHERE id='C6X:PENDING:ONE'")
   else:s.execute("UPDATE l_state SET value='\"READY\"' WHERE key='mode'")
   s.commit();s.close()
  elif name=='DISPATCH_DROP':c.execute("DELETE FROM u_dispatch WHERE id='C6X:LATE:TWO'")
  elif name=='DISPATCH_PAYLOAD_REHASH':
   p=json.loads(c.execute("SELECT payload FROM l_outbox WHERE id='C6X:LATE:TWO'").fetchone()[0]);p['lease']['phase']=1
   c.execute("UPDATE l_outbox SET payload=? WHERE id='C6X:LATE:TWO'",(js(p),));c.execute("UPDATE u_dispatch SET payload_sha=? WHERE id='C6X:LATE:TWO'",(dg(p),))
  elif name in ('REMOTE_CANCELLED_EFFECT','REMOTE_EFFECT_LABEL'):
   remote=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
   if name=='REMOTE_CANCELLED_EFFECT':remote.execute("UPDATE receiver SET id='C6X:PENDING:ONE' WHERE id='C6X:LATE:ONE'")
   else:remote.execute("UPDATE receiver SET label='DENY' WHERE id='C6X:LATE:ONE'")
   remote.commit();remote.close()
  elif name=='HISTORICAL_ACK_CANCEL':c.execute("UPDATE issues SET status='CANCELLED' WHERE id='C6X:LATE:ONE'")
  elif name in ('ACK_FALSE_RECONCILIATION','ACK_WRONG_CONTENT'):
   p=json.loads(c.execute("SELECT response FROM l_outbox WHERE id='C6X:LATE:TWO'").fetchone()[0]);p['reconciled' if name=='ACK_FALSE_RECONCILIATION' else 'source_sha']=False if name=='ACK_FALSE_RECONCILIATION' else '0'*64
   c.execute("UPDATE l_outbox SET response=? WHERE id='C6X:LATE:TWO'",(js(p),))
  elif name=='LATE_POST_REHASH':
   p=json.loads(c.execute("SELECT receipt FROM paid WHERE id='C6X:LATE:ONE:POST'").fetchone()[0]);p['label']='ALLOW';c.execute("UPDATE paid SET label='ALLOW',receipt=?,receipt_sha=? WHERE id='C6X:LATE:ONE:POST'",(js(p),dg(p)))
  elif name=='REV3_PARENT':c.execute("UPDATE family SET parent=1 WHERE domain='JOINT' AND revision=3")
  elif name=='REV3_H':
   m=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=3").fetchone()[0]);m[0]['threshold']+=1;c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=3",(js(m),))
  elif name=='CERT_REACTIVATE':c.execute("UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:3:ALLOW'")
  elif name=='EMPTY_BODY_RECHAIN':
   r=c.execute('SELECT * FROM u_terminal').fetchone();b=json.loads(r['body']);b['mode']='READY';c.execute('UPDATE u_terminal SET body=?',(js(b),));c.execute('UPDATE events SET payload=? WHERE seq=?',(js(b),r['event_seq']));rechain(c)
  elif name=='EMPTY_LANGUAGE_REVIVE':c.execute("UPDATE m_languages SET state='RECOVERED' WHERE job='REPAIR:3'")
  elif name in ('EMPTY_INITIAL_MODELS','EMPTY_FALSE_SURVIVOR','REPAIR_MIX_GENERATIONS'):
   d=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:3'").fetchone()[0])
   if name=='EMPTY_INITIAL_MODELS':d['expanded_initial_models']=[]
   elif name=='EMPTY_FALSE_SURVIVOR':d['models']=d['expanded_initial_models'][:1]
   else:d['evidence'].append('C6X:original-E1')
   c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:3'",(js(d),))
  elif name in ('EMPTY_FALSE_FALLBACK','EMPTY_FALSE_RESULT','CANCELLED_AFTER_FALSE_FALLBACK'):
   ident='C6X:PENDING:ONE' if name=='CANCELLED_AFTER_FALSE_FALLBACK' else 'C6X:EMPTY:FALLBACK:0';p=json.loads(c.execute('SELECT result FROM l_inbox WHERE id=?',(ident,)).fetchone()[0])
   if name=='EMPTY_FALSE_RESULT':p['label']='ALLOW' if p['label']=='DENY' else 'DENY'
   elif name=='CANCELLED_AFTER_FALSE_FALLBACK':p['physical_id']='C6X:original-E1'
   else:p['mode']='YCHILD_REUSE'
   c.execute('UPDATE l_inbox SET result=? WHERE id=?',(js(p),ident))
  elif name=='GRID_WRONG_ACTUAL':c.execute("UPDATE u_checks SET actual='DENY' WHERE id='REPAIR:1:U_CHECK:0'")
  elif name=='GRID_DROP':c.execute("DELETE FROM u_checks WHERE id='REPAIR:1:U_CHECK:0'")
  elif name=='GRID_WRONG_PRIOR_H':c.execute("UPDATE u_checks SET before_h='[]' WHERE id='REPAIR:1:U_CHECK:0'")
  elif name=='RECONCILE_WIRE_CONFLICT':
   p=work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl';rows=[json.loads(x) for x in p.read_text().splitlines()]
   row=next(x for x in rows if x['op']=='/effect/commit' and x['response'].get('reconciled'));row['request']['source_sha']='0'*64;p.write_text(''.join(js(x)+'\n' for x in rows))
  elif name in ('FAULT_FALSE_RETURN','FAULT_FALSE_PREFIX'):
   p=work/'FAULTS_C6X.json';d=json.loads(p.read_text())
   if name=='FAULT_FALSE_RETURN':d[0]['returncode']=0
   else:d[0]['marker']['events_digest']='0'*64
   p.write_text(js(d)+'\n')
  elif name=='TERMINAL_DELETE':c.execute('DELETE FROM u_terminal')
  else:raise ValueError('UNKNOWN_U_MUTATION_'+name)
  c.commit()
 finally:c.close()

def fingerprints(work):return {p.relative_to(work).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in work.rglob('*') if p.is_file()}
def run(work,code):
 work=Path(work);results=[]
 with contextlib.redirect_stdout(io.StringIO()):audit(work,code)
 with tempfile.TemporaryDirectory(prefix='P1_C6X_MUTANTS_') as tmp:
  for i,name in enumerate(BASE+EXTRA):
   target=Path(tmp)/str(i);shutil.copytree(work,target);before=fingerprints(target);alter(target,name)
   if before==fingerprints(target):raise RuntimeError('U_MUTATION_NO_CHANGE_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6X_LIFECYCLE_'):raise
    results.append({'case':name,'rejected':True,'reason':str(e),'resealed':name in RESEALED})
   else:raise RuntimeError('U_MUTATION_ACCEPTED_'+name)
   finally:shutil.rmtree(target)
 result={'status':'PASS_C6X_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(r['resealed'] for r in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
