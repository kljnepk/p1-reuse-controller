"""C6O: real unknown remote I/O reconciliation under the existing P1 machine.
Freshly requalifies GRAPH and SQL in epoch N3. JOINT with exhausted H remains
paid-only. Tests remote kill before & after commit, controller kill after receipt,
receiver unavailable, stale generation; same l_outbox, issues, certificates,
receiver and P1 event chain. No historical C6N processes are re-executed.
"""
from __future__ import annotations
import argparse,hashlib,json,os,secrets,signal,sqlite3,subprocess,sys,time,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6L import DurableKernel,put
from RUNTIME_C6M import ProofJoin
from RESTART_C6N import preflight,rebase,qualified_family
from ADAPTERS_C6D import Graph,SQL
from KERNEL_C6D import require,js,dg,event,txn
from REMOTE_C6O import durable_schema,enqueue,attempt,reconcile,replay_if_absent,recover_uncertain,http

PARENT_SHA='a93444b4d12926aa8f8dfe9edf5a716affef92f25ad4b0c3fa127de871c15f9c'

def sha(b):return hashlib.sha256(b).hexdigest()

def selected(k,a,cert,exclude):
 row=k.c.execute('SELECT box FROM certificates WHERE id=?',(cert,)).fetchone();require(row,'O_CERTIFICATE_NOT_FOUND')
 box=json.loads(row[0]);seen={r[0] for r in k.c.execute('SELECT coord FROM paid WHERE domain=?',(a.domain,))}
 for point in a.box_points(box):
  key=js(point)
  if a.contains(point,box) and key not in seen and key not in exclude:
   exclude.add(key);return point
 raise RuntimeError('STOP_C6O_EXHAUSTED_NEW_SEMANTIC_COORD_'+a.domain)

class Receiver:
 def __init__(self,code,work):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.db=self.work/'EFFECT_RECEIVER.sqlite';self.key=self.work/'RECEIVER_KEY.bin';self.admin=self.work/'ADMIN_TOKEN.txt'
  self.key.write_bytes(os.urandom(32));self.admin.write_text(secrets.token_hex(32)+'\n')
  self.proc=None;self.starts=[];self.current_url=None
  self.start()
 def start(self):
  require(self.proc is None or self.proc.poll() is not None,'O_RECEIVER_ALREADY_LIVE')
  seq=len(self.starts)+1;ready=self.work/('READY_'+str(seq)+'.json');log=self.work/('RECEIVER_'+str(seq)+'.log')
  output=log.open('xb')
  cmd=[sys.executable,'-I','-B','-S',str(self.code/'RECEIVER_C6O.py'),
       '--db',str(self.db),'--key',str(self.key),'--admin-token',str(self.admin),
       '--ready',str(ready),'--trace',str(self.work/'RECEIVER_HTTP.jsonl')]
  self.proc=subprocess.Popen(cmd,cwd=str(self.code),stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
  output.close();end=time.monotonic()+25
  while not ready.exists():
   require(self.proc.poll() is None and time.monotonic()<end,'O_RECEIVER_START_'+log.read_text(errors='replace')[-1000:])
   time.sleep(.03)
  info=json.loads(ready.read_text());require(info['pid']==self.proc.pid,'O_RECEIVER_PID')
  self.current_url=info['url'];self.starts.append({'pid':self.proc.pid,'ready':ready.name,'generation':info['generation'],'log':log.name})
  return self.current_url
 def crash_exit(self):
  require(self.proc is not None,'O_MISSING_PROCESS')
  rc=self.proc.wait(timeout=15);require(rc==-9,'O_EXPECTED_REAL_SIGKILL_'+str(rc));return rc
 def shutdown(self):
  if self.proc is not None and self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=10)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=5)
  self.current_url=None

def recorded(k):
 return {'events':k.c.execute('SELECT count(*) FROM events').fetchone()[0],
   'receivers':[tuple(r) for r in k.c.execute('SELECT * FROM receiver ORDER BY rowid')],
   'outbox':[tuple(r) for r in k.c.execute('SELECT * FROM l_outbox ORDER BY rowid')]}

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 require(not work.exists(),'O_WORK_EXISTS');work.mkdir(parents=True)
 saved=parent/'MACHINE.sqlite';require(saved.is_file(),'O_PARENT_DB_NOT_FOUND')
 (work/'C6N_PARENT_SNAPSHOT').mkdir();shutil.copy2(saved,work/'C6N_PARENT_SNAPSHOT/MACHINE.sqlite')
 shutil.copy2(saved,work/'MACHINE.sqlite')
 old_sha=sha(saved.read_bytes());k=DurableKernel(work/'MACHINE.sqlite');g=s=j=None;receiver=None
 try:
  preflight(k)
  require(k.c.execute('SELECT count(*) FROM n_sessions').fetchone()[0]==6,'O_PARENT_SIX_EPOCHS')
  history=recorded(k);durable_schema(k.c)
  g=Graph(code,work/'O_GRAPH');s=SQL(code,work/'O_SQL');j=ProofJoin(code,work/'O_JOIN',g,s,k)
  rebase(k,g,s,j,3)
  graph=qualified_family(k,g,3);sql=qualified_family(k,s,3)
  # Both original P1 domains now have real fresh physical anchors and certificates.
  require(k.c.execute("SELECT count(*) FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0,'O_JOIN_REUSE_UNSAFE')
  join_label=k.paid(j,'O:JOINT:PAID',j.e1,'FULL')
  event(k.c,'JOINT','O_FALLBACK_UNREPRESENTABLE',{'id':'O:JOINT:PAID','label':join_label,'no_reuse':True})
  receiver=Receiver(code,work/'REMOTE_RECEIVER')
  chosen={'GRAPH':set(),'SQL':set()};outcomes={};returncodes=[]
  def create(a,label,id):
   proof={'GRAPH':graph,'SQL':sql}[a.domain]['certs'][label]
   point=selected(k,a,proof,chosen[a.domain]);rev={'GRAPH':graph,'SQL':sql}[a.domain]['rev']
   k.issue(a,id,point,rev,proof)
   enqueue(k,id,1)
   return id
  # Receiver dies AFTER durable commit, BEFORE responding; status is unknown.
  op=create(g,'ALLOW','O:GRAPH:AFTER_COMMIT')
  require(attempt(k,receiver.current_url,receiver.key,op,fault='AFTER')=='UNKNOWN','O_EXPECT_UNKNOWN_POST_COMMIT')
  returncodes.append(receiver.crash_exit())
  require(recover_uncertain(k,receiver.current_url,receiver.key)[op]=='UNKNOWN','O_UNAVAILABLE_STATUS_MUST_REFUSE')
  receiver.start()
  outcomes[op]=recover_uncertain(k,receiver.current_url,receiver.key)[op]
  require(outcomes[op]=='ACKED','O_RECONCILE_DURABLE_AFTER_KILL')
  require(reconcile(k,receiver.current_url,receiver.key,op)=='ALREADY_ACKED','O_RECONCILE_IDEMPOTENT')
  # Client dies after receiving COMMITTED but before writing local ACK.
  op=create(s,'ALLOW','O:SQL:CLIENT_SIGKILL')
  log=work/'CLIENT_SIGKILL.log'
  with log.open('xb') as fd:
   c=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CLIENT_C6O.py'),'--db',str(k.db),
    '--url',receiver.current_url,'--key',str(receiver.key),'--id',op],cwd=str(code),stdout=fd,stderr=subprocess.STDOUT,start_new_session=True)
   rc=c.wait(timeout=25)
  require(rc==-9,'O_CONTROLLER_SIGKILL_RETURN_CODE_'+str(rc));returncodes.append(rc)
  require(k.c.execute('SELECT state FROM l_outbox WHERE id=?',(op,)).fetchone()[0]=='REMOTE','O_LOCAL_ACK_NOT_WRITTEN')
  outcomes[op]=recover_uncertain(k,receiver.current_url,receiver.key)[op]
  require(outcomes[op]=='ACKED','O_CLIENT_RECOVERY_NOT_ACKED')
  # Receiver dies BEFORE effect transaction. Only a signed ABSENT after restart
  # permits retry, and it MUST be the original idempotency key.
  op=create(g,'DENY','O:GRAPH:BEFORE_COMMIT')
  require(attempt(k,receiver.current_url,receiver.key,op,fault='BEFORE')=='UNKNOWN','O_EXPECT_UNKNOWN_PRECOMMIT')
  returncodes.append(receiver.crash_exit());receiver.start()
  outcomes[op]=recover_uncertain(k,receiver.current_url,receiver.key,allow_signed_absent_retry=True)[op]
  require(outcomes[op]=='ACKED','O_SAME_KEY_RETRY_FAILED')
  # A transport outage with no signed observation is not evidence of absence.
  op=create(s,'DENY','O:SQL:STATUS_UNAVAILABLE')
  stale_url=receiver.current_url;receiver.shutdown()
  require(attempt(k,stale_url,receiver.key,op)=='UNKNOWN','O_OUTAGE_UNKNOWN')
  require(recover_uncertain(k,stale_url,receiver.key)[op]=='UNKNOWN','O_OUTAGE_NO_RETRY')
  require(k.c.execute('SELECT count(*) FROM receiver WHERE id=?',(op,)).fetchone()[0]==0,'O_OUTAGE_MIRROR_NOT_WRITTEN')
  receiver.start()
  outcomes[op]=recover_uncertain(k,receiver.current_url,receiver.key,allow_signed_absent_retry=True)[op]
  require(outcomes[op]=='ACKED','O_OUTAGE_RECONCILED')
  # Generation fence prevents an old but once-valid certificate from causing a
  # new remote effect. No remote effect and no local ACK for the stale request.
  op=create(s,'DENY','O:SQL:STALE_GENERATION')
  bump=http(receiver.current_url,'/admin/bump',{'token':receiver.admin.read_text().strip()})
  require(bump['status']=='BUMPED' and bump['generation']==2,'O_GENERATION_BUMP')
  outcomes[op]=attempt(k,receiver.current_url,receiver.key,op)
  require(outcomes[op]=='FENCED','O_GENERATION_STALE_MUST_REFUSE')
  # Re-run physical origin postchecks, after all four ACK, within same fresh
  # epoch and with P1 source-specific paid origin, not an inferred label.
  for id,a in [('O:GRAPH:AFTER_COMMIT',g),('O:GRAPH:BEFORE_COMMIT',g),
               ('O:SQL:CLIENT_SIGKILL',s),('O:SQL:STATUS_UNAVAILABLE',s)]:
   k.post(a,id)
  require(all(r==-9 for r in returncodes) and len(returncodes)==3,'O_THREE_REAL_KILLS')
  require(k.c.execute("SELECT count(*) FROM o_ops WHERE status='ACKED'").fetchone()[0]==4,'O_FOUR_REMOTE_ACK')
  require(k.c.execute("SELECT count(*) FROM o_ops WHERE status='FENCED'").fetchone()[0]==1,'O_ONE_STALE_REJECT')
  effects=sqlite3.connect(receiver.db)
  try:require(effects.execute('SELECT count(*) FROM effects').fetchone()[0]==4,'O_REMOTE_EFFECTS_EXACTLY_FOUR')
  finally:effects.close()
  require(k.c.execute("SELECT count(*) FROM l_outbox WHERE state='REMOTE'").fetchone()[0]==0,'O_NO_UNCERTAIN_AT_END')
  require(all(tuple(r)==history['receivers'][i] for i,r in enumerate(k.c.execute('SELECT * FROM receiver ORDER BY rowid LIMIT ?',(len(history['receivers']),)))),'O_HISTORY_RECEIVER_PRESERVED')
  require(all(tuple(r)==history['outbox'][i] for i,r in enumerate(k.c.execute('SELECT * FROM l_outbox ORDER BY rowid LIMIT ?',(len(history['outbox']),)))),'O_HISTORY_OUTBOX_PRESERVED')
  require(k.c.execute('SELECT count(*) FROM events WHERE seq<=?',(history['events'],)).fetchone()[0]==history['events'],'O_EVENT_PREFIX')
  report={'status':'PASS_LOCAL_C6O_DURABLE_REMOTE_UNKNOWN_IO_RECOVERY',
   'parent_expected_sha256':PARENT_SHA,'parent_machine_sha256':old_sha,
   'original_parent_events':history['events'],'all_origin_epoch_requalified':True,
   'fresh_graph_family':graph['rev'],'fresh_sql_family':sql['rev'],
   'receiver_starts':len(receiver.starts),'real_sigkill_returncodes':returncodes,
   'remote_effect_count':4,'remote_ack_count':4,'remote_stale_generation_denials':1,
   'paid_post_matches':4,'join_paid_only':1,'no_blind_retry_on_unavailable_status':True,
   'actual_reconciliations':outcomes,'autonomous_remote_outbox_scan':True,'remote_process_starts':receiver.starts,
   'limitations':['ONE_TRUSTED_HOST_AND_DURABLE_RECEIVER_SQLITE','RECEIVER_VALIDATES_LOCAL_SIGNED_LEASE_AND_GENERATION_NOT_ENTIRE_P1_PROOF',
     'TESTED_CRASH_BOUNDARIES_NOT_ALL_PROCESS_INSTRUCTIONS','REMOTE_AUTH_KEY_AVAILABLE_ONLY_WITHIN_TRUST_BOUNDARY',
     'SIGNED_ABSENT_IS_FROM_THIS_PINNED_RECEIVER_NOT_ARBITRARY_NETWORK_ORIGIN',
     'NO_MULTI_HOST_LINEARIZABILITY_PROOF','JOIN_H_REMAINS_EXHAUSTED_NO_CERTIFIED_REUSE',
     'NOT_FULL_ASFILED','NO_SOTA_ADVANTAGE_ESTABLISHED']}
  (work/'RUN_REPORT_C6O.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  print(js({'status':report['status'],'real_sigkills':returncodes,'remote_commits':4,
           'signed_absent_retries':2,'generation_denials':1,'postchecks':4}),flush=True)
  return report
 finally:
  try:
   if receiver is not None:receiver.shutdown()
  finally:
   for a in (j,s,g):
    if a is not None:
     try:a.stop()
     except Exception as e:print('O_STOP_ORIGIN',str(e),file=sys.stderr)
   # All service epochs are fenced OFF before return; DO NOT reactivate past H.
   if g is not None:
    k.shutdown()
    def finish():
     for d in ('GRAPH','SQL','JOINT'):
      k.c.execute("UPDATE family SET status='OFF' WHERE domain=? AND status='ACTIVE'",(d,))
      event(k.c,d,'O_SERVICES_CLOSED',{'clean':True,'new_epoch_not_reusable':True})
    txn(k.c,finish)
   k.close()
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('work','code','parent'):p.add_argument('--'+n,required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
