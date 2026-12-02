"""C6N: durable parent C6M -> two whole-origin service restarts with explicit epoch fencing.
No historical record is overwritten. New policy generations need fresh paid anchors,
new family revisions and certificates. Unrepresentable JOIN stays OFF, paid fallback only.
Research-only local trusted environment; not generic failover protocol.
"""
from __future__ import annotations
import argparse, hashlib, json, os, sqlite3, sys, shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,require,event,txn
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUNTIME_C6L import DurableKernel,put
from RUNTIME_C6M import ProofJoin

OLD_PARENT='P1_R070C6O_C6M_DURABLE_LANGUAGE_RECOVERY_R001_20261107'
OLD_PIN='03185e048f190e6d05927648c8ad905458145bd12693d843d99303c3df4fc658'

def sha(b):return hashlib.sha256(b).hexdigest()
def db_digest(c,table):
 return dg([list(r) for r in c.execute('SELECT * FROM '+table+' ORDER BY rowid')])

def preflight(k):
 c=k.c
 require(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','N_SQL_INTEGRITY')
 require(c.execute("SELECT count(*) FROM epochs WHERE status!='OFF'").fetchone()[0]==0,'N_PARENT_EPOCH_NOT_OFF')
 require(c.execute("SELECT count(*) FROM certificates WHERE status='ACTIVE'").fetchone()[0]==0,'N_PARENT_CERT_ACTIVE')
 require(c.execute("SELECT count(*) FROM l_outbox WHERE state IN ('INTENT','REMOTE')").fetchone()[0]==0,'N_UNKNOWN_REMOTE_OUTBOX')
 require(c.execute("SELECT count(*) FROM issues WHERE status='PENDING'").fetchone()[0]==0,'N_PENDING_UNRECONCILED')
 require(c.execute("SELECT count(*) FROM l_repairs WHERE stage NOT IN ('DONE','OFF_FINAL')").fetchone()[0]==0,'N_UNFINISHED_REPAIR')
 require(c.execute("SELECT count(*) FROM m_languages WHERE state='EXHAUSTED'").fetchone()[0]>=1,'N_MISSING_EXHAUSTION')
 require(c.execute("SELECT count(*) FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0,'N_JOIN_NOT_OFF')


def schema(c):
 c.executescript('''
 CREATE TABLE n_sessions(generation INTEGER NOT NULL,domain TEXT NOT NULL,old_epoch TEXT NOT NULL,
    new_epoch TEXT NOT NULL,source_sha TEXT NOT NULL,PRIMARY KEY(generation,domain));
 CREATE TABLE n_qualifications(generation INTEGER NOT NULL,domain TEXT NOT NULL, revision INTEGER NOT NULL,
    models_sha TEXT NOT NULL,evidence TEXT NOT NULL,PRIMARY KEY(generation,domain));
 CREATE TABLE n_joins(generation INTEGER PRIMARY KEY,paid_id TEXT NOT NULL,label TEXT NOT NULL,
    no_reuse INTEGER NOT NULL CHECK(no_reuse=1));
 ''')

def rebase(k,g,s,j,generation):
 c=k.c;adapt={'GRAPH':g,'SQL':s,'JOINT':j}
 def f():
  # The check and epoch rotation are one transaction, not an unsafe precheck.
  require(c.execute("SELECT count(*) FROM epochs WHERE status!='OFF'").fetchone()[0]==0,'N_REBASE_EPOCH_ACTIVE')
  require(c.execute("SELECT count(*) FROM l_outbox WHERE state IN ('INTENT','REMOTE')").fetchone()[0]==0,'N_REBASE_REMOTE_UNRESOLVED')
  require(c.execute("SELECT count(*) FROM issues WHERE status='PENDING'").fetchone()[0]==0,'N_REBASE_PENDING')
  for domain,adapter in adapt.items():
   old=c.execute('SELECT epoch,source_sha,status FROM epochs WHERE domain=?',(domain,)).fetchone()
   require(old and old['status']=='OFF' and old['source_sha']==adapter.source_sha,'N_REBASE_SOURCE_PIN_'+domain)
   require(old['epoch']!=adapter.epoch,'N_REUSED_OLD_EPOCH_'+domain)
   c.execute('INSERT INTO n_sessions VALUES(?,?,?,?,?)',(generation,domain,old['epoch'],adapter.epoch,adapter.source_sha))
   c.execute("UPDATE family SET status='OFF' WHERE domain=? AND status='ACTIVE'",(domain,))
   c.execute("UPDATE certificates SET status='REVOKED' WHERE domain=? AND status='ACTIVE'",(domain,))
   c.execute('UPDATE epochs SET epoch=?,status=? WHERE domain=?',(adapter.epoch,'ACTIVE',domain))
   event(c,domain,'N_NEW_PHYSICAL_EPOCH',{'generation':generation,'old_epoch':old['epoch'],'new_epoch':adapter.epoch,
         'source_sha':adapter.source_sha,'no_legacy_authority':True})
  put(c,'mode','OFF');put(c,'latest_lease',None);put(c,'certifier_binding',None)
  event(c,'JOINT','N_JOIN_STAYS_OFF',{'generation':generation,'reason':'OLD_LANGUAGE_EXHAUSTED_AND_EPOCH_CHANGED'})
 txn(c,f)

def qualified_family(k,a,generation):
 c=k.c;domain=a.domain
 old=c.execute('SELECT revision,models,status FROM family WHERE domain=? ORDER BY revision DESC LIMIT 1',(domain,)).fetchone()
 require(old and old['status']=='OFF','N_EXPECT_PARENT_OFF_'+domain)
 models=json.loads(old['models']);require(len(models)==1,'N_EXPECT_UNIQUE_PARENT_H_'+domain)
 # A parent model is a candidate, not a proof for a new service epoch.
 refs=[]
 for tag,q in [('E1',a.e1),('E2',a.e2)]:
  rid=f'N{generation}:{domain}:{tag}';y=k.paid(a,rid,q,'FULL');refs.append(rid)
  require(a.predict(models[0],q)==y,'N_CHANGED_PARENT_H_'+domain)
 boxed=[]
 for label,box in (('ALLOW',a.allow),('DENY',a.deny)):
  q=next(q for q in a.box_points(box) if a.contains(q,box) and not c.execute('SELECT 1 FROM paid WHERE domain=? AND epoch=? AND coord=?',(domain,a.epoch,js(q))).fetchone())
  rid=f'N{generation}:{domain}:ANCHOR:{label}';y=k.paid(a,rid,q,'FULL')
  require(y==label and a.predict(models[0],q)==y,'N_ANCHOR_MODEL_FALSE_'+domain)
  refs.append(rid);boxed.append((label,box,rid))
 newrev=old['revision']+1
 def publish():
  state=c.execute('SELECT revision,status FROM family WHERE domain=? ORDER BY revision DESC LIMIT 1',(domain,)).fetchone()
  require(state['revision']==old['revision'] and state['status']=='OFF','N_PARENT_CAS_'+domain)
  for rid in refs:
   row=c.execute('SELECT domain,epoch FROM paid WHERE id=?',(rid,)).fetchone()
   require(row and row['domain']==domain and row['epoch']==a.epoch,'N_EVIDENCE_EPOCH')
  c.execute('INSERT INTO family VALUES(?,?,?,?,?,?)',(domain,newrev,old['revision'],js(models),js(refs),'ACTIVE'))
  c.execute('INSERT INTO n_qualifications VALUES(?,?,?,?,?)',(generation,domain,newrev,dg(models),js(refs)))
  event(c,domain,'N_REQUALIFIED_FROM_FRESH_ORIGIN',{'generation':generation,'parent':old['revision'],'new_revision':newrev,
       'models_sha':dg(models),'paid_refs':refs,'old_source_not_auth':True})
 txn(c,publish)
 certs={label:k.certify(a,newrev,box,label,rid) for label,box,rid in boxed}
 delivered=[]
 for label,box,_ in boxed:
  q=next((q for q in a.box_points(box) if a.contains(q,box) and not c.execute('SELECT 1 FROM paid WHERE domain=? AND coord=?',(domain,js(q))).fetchone()),None)
  require(q is not None,'N_NONEXACT_POINT_MISSING_'+domain)
  id=f'N{generation}:{domain}:DELIVER:{label}'
  k.issue(a,id,q,newrev,certs[label]);require(k.deliver(id)=='CREATED','N_RECEIVER_CREATED')
  require(k.deliver(id)=='RECONCILED','N_RECEIVER_IDEMPOTENT')
  k.post(a,id);delivered.append(id)
 return {'rev':newrev,'paid_refs':refs,'certs':certs,'delivered':delivered}

def one_session(k,code,work,generation):
 adapters=[]
 try:
  g=Graph(code,work/f'N{generation}_GRAPH');adapters.append(g)
  s=SQL(code,work/f'N{generation}_SQL');adapters.append(s)
  j=ProofJoin(code,work/f'N{generation}_JOIN',g,s,k);adapters.append(j)
  rebase(k,g,s,j,generation)
  # Even JOIN has a fresh physical validation, but no certified reuse:
  # its C6M final language is explicitly exhausted.
  data={'generation':generation,'graph':qualified_family(k,g,generation),'sql':qualified_family(k,s,generation)}
  rid=f'N{generation}:JOINT:PAID_FALLBACK'
  q=j.e1;y=k.paid(j,rid,q,'FULL')
  require(cdict(k.c,'family','domain=\'JOINT\' AND status=\'ACTIVE\'')==0,'N_JOIN_RESURRECTED')
  k.c.execute('INSERT INTO n_joins VALUES(?,?,?,1)',(generation,rid,y))
  event(k.c,'JOINT','N_PAID_ONLY_UNREPRESENTABLE',{'generation':generation,'paid_id':rid,'label':y,'old_H_empty':True})
  data['join_paid']={'id':rid,'label':y}
  return data
 finally:
  for a in reversed(adapters):
   try:a.stop()
   except Exception as e:print('C6N_STOP_ADAPTER_FAILED',str(e),flush=True)
  if adapters:
   k.shutdown() # OFF and revoke current certificates for next physical rebase.
   def shutdown_family():
    for domain in ('GRAPH','SQL','JOINT'):
     k.c.execute("UPDATE family SET status='OFF' WHERE domain=? AND status='ACTIVE'",(domain,))
     event(k.c,domain,'N_SESSION_FENCED_OFF',{'generation':generation,'no_reuse_after_service_shutdown':True})
   txn(k.c,shutdown_family)

def cdict(c,table,where):return c.execute(f'SELECT count(*) FROM {table} WHERE '+where).fetchone()[0]

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 require(not work.exists(),'N_WORK_EXISTS');work.mkdir(parents=True)
 legacy=work/'C6M_PARENT_SNAPSHOT';legacy.mkdir()
 # Caller supplies verified archived C6M WORK bytes; snapshot is immutable source.
 saved=parent/'MACHINE.sqlite';require(saved.is_file(),'N_PARENT_DATABASE_MISSING')
 shutil.copy2(saved,legacy/'MACHINE.sqlite')
 shutil.copy2(saved,work/'MACHINE.sqlite')
 prefix=sha(saved.read_bytes());k=DurableKernel(work/'MACHINE.sqlite')
 try:
  preflight(k);schema(k.c)
  # Never mutate parent rows. Only epochs, family statuses and new append-only rows
  # in the child copy are changed by explicit recovery transactions.
  old_receiver=[tuple(r) for r in k.c.execute('SELECT * FROM receiver ORDER BY rowid')]
  old_acks=[tuple(r) for r in k.c.execute("SELECT * FROM l_outbox WHERE state='ACKED' ORDER BY rowid")]
  results=[one_session(k,code,work,n) for n in (1,2)]
  require(old_receiver==[tuple(r) for r in k.c.execute('SELECT * FROM receiver ORDER BY rowid LIMIT ?',(len(old_receiver),))],'N_OLD_RECEIVER_CHANGED')
  require(old_acks==[tuple(r) for r in k.c.execute("SELECT * FROM l_outbox WHERE state='ACKED' ORDER BY rowid")],'N_OLD_ACK_CHANGED')
  require(sha(saved.read_bytes())==prefix and sha((legacy/'MACHINE.sqlite').read_bytes())==prefix,'N_PARENT_IMMUTABILITY')
  require(cdict(k.c,'n_sessions','1=1')==6 and cdict(k.c,'n_joins','1=1')==2,'N_TWO_REBOOTS')
  require(cdict(k.c,'n_qualifications','1=1')==4,'N_REQUALIFIED_BOTH')
  report={'status':'PASS_LOCAL_C6N_TWO_PHYSICAL_SERVICE_RESTARTS_AND_REQUALIFICATION',
   'parent_machine_sha256':prefix,'generations':2,'all_physical_services_restarted':6,
   'new_certified_effects':8,'join_reuse_after_empty':0,'join_paid_fallbacks':2,
   'historical_receiver_prefix_preserved':True,'historical_ack_prefix_preserved':True,
   'old_epoch_never_used_for_new_issue':True,'sessions':results,
   'limits':['CONTROLLED_CLEAN_SERVICE_RESTARTS_NOT_CRASH_DURING_UNKNOWN_IO','KNOWN_GRAPH_SQL_PROOFS',
     'JOIN_UNREPRESENTABLE_PAYS_ORIGIN_NO_CAPABILITY_RECOVERY','ONE_TRUSTED_LOCAL_HOST','ASFILED_PARTIAL_NOT_FULL_P1']}
  (work/'RUN_REPORT_C6N.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({'status':report['status'],'physical_epochs_restarted':6,'new_effects':8,'JOIN_paid_fallbacks':2}),flush=True)
  return report
 finally:k.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
