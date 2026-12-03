"""Mutate copies only. Only explicit independent-auditor rejection counts."""
import argparse,contextlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6V import audit_consensus,js,dg
from NEGATIVES_C6R import CASES,NEW_CASES,mutate,RESEALED as BASE_RESEALED
from NEGATIVES_C6U import run as inherited,fingerprints,rechain

BASE=[n for n in CASES[:30] if n not in ('YCHILD_RECEIVER','YCHILD_OUTBOX','YCHILD_PAID_POST_RESEAL','FALLBACK_UNPAID')]+NEW_CASES
SQL={
 'QUERY_POLICY_FLIP':"UPDATE v_policy SET mode='ACTIVE'",
 'DROP_CLARIFICATION':'DELETE FROM v_clarifications',
 'FALSE_BEFORE_H':"UPDATE v_clarifications SET before_h='[]'",
 'FALSE_AFTER_H':"UPDATE v_clarifications SET after_h='[]'",
 'WRONG_OLD_REVISION':'UPDATE v_clarifications SET old_revision=1',
 'DROP_DISPUTE_PLAN':'DELETE FROM v_disputes',
 'PLAN_NOT_APPLIED':"UPDATE v_disputes SET state='PLANNED'",
 'PLAN_FALSE_H':"UPDATE v_disputes SET h_sha='bad'",
 'DROP_CANCELLATION':"DELETE FROM u_cancelled WHERE id='C6V:PENDING:ALLOW'",
 'REVIVE_CANCELLED_ISSUE':"UPDATE issues SET status='PENDING' WHERE id='C6V:PENDING:ALLOW'",
 'REVIVE_CANCELLED_OUTBOX':"UPDATE l_outbox SET state='INTENT' WHERE id='C6V:PENDING:ALLOW'",
 'CANCEL_WRONG_EVIDENCE':"UPDATE u_cancelled SET physical_id='C6V:original-E1' WHERE id='C6V:PENDING:ALLOW'",
 'CANCEL_HISTORICAL_ACK':"UPDATE issues SET status='CANCELLED' WHERE id='C6V:R2:ALLOW'",
 'REVIVE_OLD_CERT':"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:2:ALLOW'",
 'FALSE_NEW_FAMILY_PARENT':"UPDATE family SET parent=1 WHERE domain='JOINT' AND revision=3",
 'FALSE_GRID_RESULT':"UPDATE u_checks SET actual='DENY' WHERE id='REPAIR:1:U_CHECK:0'",
 'DROP_GRID_OBSERVATION':"DELETE FROM u_checks WHERE id='REPAIR:1:U_CHECK:0'",
 'FALSE_GRID_PRIOR_H':"UPDATE u_checks SET before_h='[]' WHERE id='REPAIR:1:U_CHECK:0'",
 'DROP_DISPATCH':"DELETE FROM u_dispatch WHERE id='C6V:R3:DENY'",
 'FALSE_LOCAL_ACK':"UPDATE receiver SET label='DENY' WHERE id='C6V:R3:ALLOW'",
 'FALSE_LOCAL_ACK_HASH':"UPDATE receiver SET receipt_sha='bad' WHERE id='C6V:R3:ALLOW'"}
SNAP={
 'PENDING_ALREADY_SENT':('PENDING_BEFORE_DISPUTE.sqlite',"UPDATE l_outbox SET state='SENDING' WHERE id='C6V:PENDING:ALLOW'"),
 'PAID_PLAN_MISSING':('PAID_BEFORE_CLARIFICATION.sqlite','DELETE FROM v_disputes'),
 'PAID_PLAN_ALREADY_APPLIED':('PAID_BEFORE_CLARIFICATION.sqlite',"UPDATE v_disputes SET state='APPLIED'"),
 'PAID_PENDING_ALREADY_CANCELLED':('PAID_BEFORE_CLARIFICATION.sqlite',"UPDATE l_outbox SET state='CANCELLED' WHERE id='C6V:PENDING:ALLOW'"),
 'ATOMIC_OLD_CERT_STILL_ACTIVE':('ATOMIC_CLARIFICATION.sqlite',"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:2:ALLOW'"),
 'ATOMIC_MODE_READY':('ATOMIC_CLARIFICATION.sqlite',"UPDATE l_state SET value='\"READY\"' WHERE key='mode'")}
MORE=['CANCEL_PAYLOAD_RESEAL','CANCEL_EVENT_RECHAIN','PLAN_EVENT_RECHAIN','CONSENSUS_EVENT_RECHAIN','DISPUTE_RECEIPT_RESEAL','FALSE_RECONCILED_REPLY','FALSE_REMOTE_EFFECT','RECONCILE_CHANGED_WIRE','FAULT_FALSE_RETURN','FAULT_FALSE_PREFIX','CLARIFY_NEW_SOURCE','CLARIFY_DROPPED_EVIDENCE']
RESEALED=(set(BASE)&BASE_RESEALED)|{'CANCEL_PAYLOAD_RESEAL','CANCEL_EVENT_RECHAIN','PLAN_EVENT_RECHAIN','CONSENSUS_EVENT_RECHAIN','DISPUTE_RECEIPT_RESEAL'}

def alter(work,name):
 if name in BASE:return mutate(work,name)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name in SQL:c.execute(SQL[name])
  elif name in SNAP:
   file,sql=SNAP[name];s=sqlite3.connect(work/'SNAPSHOTS'/file);s.execute(sql);s.commit();s.close()
  elif name=='CANCEL_PAYLOAD_RESEAL':
   p=json.loads(c.execute("SELECT payload FROM l_outbox WHERE id='C6V:PENDING:ALLOW'").fetchone()[0]);p['source_sha']='0'*64
   c.execute("UPDATE l_outbox SET payload=? WHERE id='C6V:PENDING:ALLOW'",(js(p),));c.execute("UPDATE u_cancelled SET payload_sha=? WHERE id='C6V:PENDING:ALLOW'",(dg(p),))
  elif name in ('CANCEL_EVENT_RECHAIN','PLAN_EVENT_RECHAIN','CONSENSUS_EVENT_RECHAIN'):
   op,key,value={'CANCEL_EVENT_RECHAIN':('V_FAMILY_REVOKED','cancelled',[]),'PLAN_EVENT_RECHAIN':('V_DISPUTE_PLANNED','revision',1),'CONSENSUS_EVENT_RECHAIN':('V_CONSENSUS_SELECTED','count',1)}[name]
   r=c.execute('SELECT seq,payload FROM events WHERE op=?',(op,)).fetchone();p=json.loads(r['payload']);p[key]=value;c.execute('UPDATE events SET payload=? WHERE seq=?',(js(p),r['seq']));rechain(c)
  elif name=='DISPUTE_RECEIPT_RESEAL':
   p=json.loads(c.execute("SELECT receipt FROM paid WHERE id='C6V:DISPUTE:FALLBACK'").fetchone()[0]);p['label']='DENY' if p['label']=='ALLOW' else 'ALLOW'
   c.execute("UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE id='C6V:DISPUTE:FALLBACK'",(p['label'],js(p),dg(p)))
  elif name=='FALSE_RECONCILED_REPLY':
   p=json.loads(c.execute("SELECT response FROM l_outbox WHERE id='C6V:R3:ALLOW'").fetchone()[0]);p['reconciled']=False;c.execute("UPDATE l_outbox SET response=? WHERE id='C6V:R3:ALLOW'",(js(p),))
  elif name=='FALSE_REMOTE_EFFECT':
   r=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');r.execute("UPDATE receiver SET id='C6V:PENDING:ALLOW' WHERE id='C6V:R2:ALLOW'");r.commit();r.close()
  elif name=='RECONCILE_CHANGED_WIRE':
   p=work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl';rr=[json.loads(x) for x in p.read_text().splitlines()];next(r for r in rr if r['op']=='/effect/commit' and r['response'].get('reconciled'))['request']['source_sha']='0'*64;p.write_text(''.join(js(r)+'\n' for r in rr))
  elif name in ('FAULT_FALSE_RETURN','FAULT_FALSE_PREFIX'):
   p=work/'FAULTS_C6V.json';r=json.loads(p.read_text())
   if name=='FAULT_FALSE_RETURN':r[0]['returncode']=0
   else:r[0]['marker']['events_digest']='0'*64
   p.write_text(js(r)+'\n')
  elif name in ('CLARIFY_NEW_SOURCE','CLARIFY_DROPPED_EVIDENCE'):
   d=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:2'").fetchone()[0])
   if name=='CLARIFY_NEW_SOURCE':d['source']['id']='FAKE'
   else:d['evidence'].remove('C6V:DISPUTE:FALLBACK')
   c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:2'",(js(d),))
  else:raise ValueError('UNKNOWN_C6V_MUTATION_'+name)
  c.commit()
 finally:c.close()

def run(work,code):
 work=Path(work);old=inherited(work/'ACTIVE',code);results=[]
 with contextlib.redirect_stdout(io.StringIO()):audit_consensus(work/'CONSENSUS',code)
 with tempfile.TemporaryDirectory(prefix='C6V_MUTANTS_') as tmp:
  for i,name in enumerate(BASE+list(SQL)+list(SNAP)+MORE):
   target=Path(tmp)/str(i);shutil.copytree(work/'CONSENSUS',target);before=fingerprints(target);alter(target,name)
   if before==fingerprints(target):raise RuntimeError('V_MUTATION_NO_CHANGE_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit_consensus(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6V_'):raise
    results.append({'case':name,'rejected':True,'reason':str(e),'resealed':name in RESEALED})
   else:raise RuntimeError('V_MUTATION_ACCEPTED_'+name)
   finally:shutil.rmtree(target)
 result={'status':'PASS_C6V_SEMANTIC_FALSIFICATIONS','active_count':old['count'],'active_resealed':old['resealed'],'consensus_count':len(results),'consensus_resealed':sum(r['resealed'] for r in results),'count':old['count']+len(results),'resealed':old['resealed']+sum(r['resealed'] for r in results),'consensus_cases':results,'active_cases':old['cases']}
 (work/'NEGATIVE_RESULT_C6V.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if not k.endswith('_cases')}));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
