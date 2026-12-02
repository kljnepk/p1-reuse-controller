"""P1 C6C: physical SQL inventory workflow; adapter transfer experiment.
Uses verified C6B graph as immutable control, no C6B HTTP replay.
All new P1 decisions, CPs, H repairs and deliveries are in one SQLite ledger.
"""
from __future__ import annotations
import argparse,hashlib,http.client,json,os,signal,sqlite3,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CORE_C6C import AX,candidates,choose,consensus,contained,dg,domain,g1,js,old,pred,proof,truth,verify_proof
ID='P1_R070C6D_C6C_SQL_WORKFLOW_TRANSFER_R001_20261031'
ALLOW_BOX={'stock':[14,16],'reserved':[1,2],'locked':[0,1],'requested':[4,6]}
DENY_BOX={'stock':[10,11],'reserved':[3,4],'locked':[5,6],'requested':[7,9]}
E1={'stock':14,'reserved':3,'locked':1,'requested':7}
E2={'stock':14,'reserved':3,'locked':6,'requested':7}

def ck(x,msg):
 if not x:raise RuntimeError('STOP_C6C_'+msg)
def atom(c,fn):
 c.execute('BEGIN IMMEDIATE')
 try:
  r=fn();c.commit();return r
 except BaseException:
  c.rollback();raise

def setup(c):
 c.executescript('''PRAGMA journal_mode=DELETE;
 CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,op TEXT NOT NULL,payload TEXT NOT NULL,prev TEXT NOT NULL,sha TEXT NOT NULL);
 CREATE TABLE origin(id TEXT PRIMARY KEY,q TEXT NOT NULL,label TEXT NOT NULL,epoch TEXT NOT NULL,receipt TEXT NOT NULL,receipt_sha TEXT NOT NULL,reason TEXT NOT NULL,cp_stage INTEGER NOT NULL);
 CREATE TABLE wrong(id TEXT PRIMARY KEY,source TEXT,e2 TEXT,consumer TEXT,actual TEXT,deliverable INT NOT NULL);
 CREATE TABLE family(revision INTEGER PRIMARY KEY,parent INTEGER,models TEXT NOT NULL,source_refs TEXT NOT NULL,status TEXT NOT NULL,sha TEXT NOT NULL);
 CREATE TABLE certificates(id TEXT PRIMARY KEY,revision INTEGER,label TEXT NOT NULL,box TEXT NOT NULL,proof TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE issues(id TEXT PRIMARY KEY,revision INTEGER,q TEXT NOT NULL,label TEXT NOT NULL,cert TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE receiver(id TEXT PRIMARY KEY,label TEXT NOT NULL,receipt_sha TEXT NOT NULL);
 CREATE TABLE checkpoints(id TEXT PRIMARY KEY,stage INT,source_id TEXT,epoch TEXT,state_sha TEXT,requested INT);
 ''')
def event(c,op,payload):
 prev=c.execute('SELECT sha FROM events ORDER BY seq DESC LIMIT 1').fetchone();prev=prev[0] if prev else '0'*64
 stamp=dg({'op':op,'payload':payload,'prev':prev});c.execute('INSERT INTO events(op,payload,prev,sha) VALUES(?,?,?,?)',(op,js(payload),prev,stamp))

def http_call(url,endpoint,req):
 u=urlsplit(url);ck(u.hostname=='127.0.0.1' and u.scheme=='http','LOOPBACK_ONLY')
 c=http.client.HTTPConnection('127.0.0.1',u.port,timeout=10)
 try:
  body=js(req).encode();c.request('POST','/'+endpoint,body,headers={'Content-Type':'application/json'})
  res=c.getresponse();data=res.read()
 finally:c.close()
 ck(res.status==200,'HTTP_'+endpoint+'_'+data.decode()[:200]);return json.loads(data)

class Physical:
 def __init__(self,work,code):
  self.work=Path(work);self.code=Path(code);self.log=(self.work/'SQL_SERVICE.log').open('wb')
  cmd=[sys.executable,'-I','-B','-S',str(code/'SERVICE_SQL_C6C.py'),'--db',str(work/'PHYSICAL_SQL.sqlite'),
       '--ready',str(work/'SQL_READY.json'),'--trace',str(work/'HTTP_SQL.jsonl'),
       '--key-out',str(work/'SQL_EXPIRED_KEY.json')]
  self.proc=subprocess.Popen(cmd,stdout=self.log,stderr=subprocess.STDOUT)
  until=time.monotonic()+20;ready=work/'SQL_READY.json'
  while not ready.exists():
   ck(self.proc.poll() is None and time.monotonic()<until,'SQL_WORKER_READY');time.sleep(.02)
  d=json.loads(ready.read_text());ck(d['pid']==self.proc.pid,'SQL_WORKER_PID');self.url=d['url'];self.epoch=d['epoch']
 def stop(self):
  if self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=8)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
  self.log.close()
 def evaluate(self,c,id,q,reason,cp_stage=0,prepared=None,normal_sha=None):
  ck(g1(q),'G1_INPUT')
  if cp_stage==3:
   ck(prepared is not None and normal_sha is None,'CP3_PREPARED')
   p=prepared
  else:
   if cp_stage==2:
    ck(normal_sha is not None,'CP2_NORMAL_STATE');norm={'normal_sha':normal_sha}
   else:norm=http_call(self.url,'normalize',{'id':id,'q':q})
   p=http_call(self.url,'prepare',{'id':id,'q':q,'normal_sha':norm['normal_sha']})
  req={'id':id,'q':q,'prepared':p['prepared'],'prepared_sha':p['prepared_sha']}
  r=http_call(self.url,'origin',req)
  ck(r['request_id']==id and r['epoch']==self.epoch and r['label'] in ('ALLOW','DENY'),'ORIGIN_RECEIPT')
  # The actual physical result is recorded before the learner or issuer uses it.
  c.execute('INSERT INTO origin VALUES(?,?,?,?,?,?,?,?)',(id,js(q),r['label'],self.epoch,js(r),dg(r),reason,cp_stage))
  event(c,'PHYSICAL_ORIGIN',{'id':id,'q':q,'label':r['label'],'reason':reason,'cp':cp_stage,'receipt':dg(r)})
  return r['label'],p

def addfamily(c,rev,parent,models,source,why):
 body={'revision':rev,'parent':parent,'models':models,'paid_ids':source}
 def fn():
  prev=c.execute('SELECT revision,status FROM family ORDER BY revision DESC LIMIT 1').fetchone()
  if parent is None:ck(prev is None,'FIRST_ROOT_ONLY')
  else:ck(prev==(parent,'ACTIVE'),'FAMILY_PARENT_CAS')
  if parent is not None:
   c.execute('UPDATE family SET status=? WHERE revision=?',('OFF',parent))
   c.execute('UPDATE certificates SET status=? WHERE revision=? AND status=?',('REVOKED',parent,'ACTIVE'))
   c.execute('UPDATE issues SET status=? WHERE revision=? AND status=?',('CANCELLED',parent,'PENDING'))
  c.execute('INSERT INTO family VALUES(?,?,?,?,?,?)',(rev,parent,js(models),js(source),'ACTIVE',dg(body)))
  event(c,why,body)
 atom(c,fn)

def certify(c,rev,box,label,sha,epoch,models):
 ck(all(consensus(models,q)==label for q in domain() if contained(q,box)),'H_NOT_UNANIMOUS_BOX')
 p=proof(box,label,sha,epoch,rev);ck(verify_proof(p,sha,epoch,rev),'PROOF_INVALID')
 cid='SQL:CERT:'+str(rev)+':'+label
 c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?)',(cid,rev,label,js(box),js(p),'ACTIVE'))
 event(c,'CERTIFIED_SCOPE',{'id':cid,'label':label,'revision':rev,'proof':p})
 return cid

def issue(c,id,q,rev,cert,status='PENDING'):
 ck(g1(q),'ISSUE_G1');f=c.execute('SELECT status,models FROM family WHERE revision=?',(rev,)).fetchone()
 ck(f and f[0]=='ACTIVE' and len(json.loads(f[1]))>0,'ISSUE_ACTIVE_H')
 cr=c.execute('SELECT revision,label,box,proof,status FROM certificates WHERE id=?',(cert,)).fetchone()
 ck(cr and cr[0]==rev and cr[4]=='ACTIVE','ISSUE_VALID_CERT')
 ck(contained(q,json.loads(cr[2])) and verify_proof(json.loads(cr[3]),CODE_SHA,EPOCH,rev),'ISSUE_PROOF_BIND')
 ck(consensus(json.loads(f[1]),q)==cr[1],'ISSUE_H_CONSENSUS')
 ck(c.execute('SELECT count(*) FROM origin WHERE q=?',(js(q),)).fetchone()[0]==0,'ISSUE_SEMANTIC_NOVEL')
 def fn():
  ck(c.execute('SELECT status FROM family WHERE revision=?',(rev,)).fetchone()[0]=='ACTIVE','ISSUE_REVISION_CHANGED')
  c.execute('INSERT INTO issues VALUES(?,?,?,?,?,?)',(id,rev,js(q),cr[1],cert,status));event(c,'ISSUE_PENDING',{'id':id,'q':q,'rev':rev,'cert':cert,'label':cr[1]})
 atom(c,fn)

def deliver(c,id):
 def fn():
  row=c.execute('SELECT revision,q,label,cert,status FROM issues WHERE id=?',(id,)).fetchone();ck(bool(row),'DELIVER_MISSING')
  rev,q,label,cert,status=row
  if status=='ACKED':return 'RECONCILED'
  ck(status=='PENDING','DELIVER_NOT_PENDING')
  ck(c.execute('SELECT status FROM family WHERE revision=?',(rev,)).fetchone()[0]=='ACTIVE','DELIVER_STALE_REV')
  ck(c.execute('SELECT status FROM certificates WHERE id=?',(cert,)).fetchone()[0]=='ACTIVE','DELIVER_STALE_CERT')
  receipt=dg({'id':id,'label':label,'q':json.loads(q),'revision':rev,'cert':cert})
  c.execute('INSERT INTO receiver VALUES(?,?,?)',(id,label,receipt));c.execute('UPDATE issues SET status=? WHERE id=?',('ACKED',id))
  event(c,'DURABLE_ACK',{'id':id,'label':label,'receipt_sha':receipt})
  return 'CREATED'
 return atom(c,fn)

def main(work,code):
 global CODE_SHA,EPOCH
 work=Path(work);code=Path(code)
 ck(not work.exists(),'WORK_EXACTLY_ONCE');work.mkdir(parents=True)
 CODE_SHA=hashlib.sha256((code/'SERVICE_SQL_C6C.py').read_bytes()).hexdigest()
 c=sqlite3.connect(work/'P1_TRANSFER.sqlite',isolation_level=None)
 try:
  setup(c);worker=Physical(work,code);EPOCH=worker.epoch
  try:
   lab1,p1=worker.evaluate(c,'SQL:E1',E1,'E1')
   ck(lab1=='ALLOW','E1_ALLOW')
   # E2 first *consumes* wrong Y1 in a separate diagnostic receiver;
   # only afterwards does physical origin compute the correct E2 label.
   diag=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite')
   diag.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,consumed_label TEXT,production INT)')
   diag.execute('INSERT INTO effects VALUES(?,?,?)',('SQL:WRONG',lab1,0));diag.commit();diag.close()
   c.execute('INSERT INTO wrong VALUES(?,?,?,?,?,?)',('SQL:WRONG','SQL:E1','SQL:E2',lab1,None,0))
   event(c,'DIAGNOSTIC_WRONG_CONSUMED',{'id':'SQL:WRONG','wrong':lab1,'production':False})
   lab2,p2=worker.evaluate(c,'SQL:E2',E2,'E2')
   ck(lab2=='DENY' and old(E1)==old(E2)=='ALLOW','CAUSAL_SIGNATURE_COLLISION')
   c.execute('UPDATE wrong SET actual=? WHERE id=?',(lab2,'SQL:WRONG'))
   event(c,'DIAGNOSTIC_DELTA_CONFIRMED',{'id':'SQL:WRONG','wrong':lab1,'actual':lab2})
   # Recorded legal snapshots. CP3 changes only request demand; CP2 must reprepare.
   c.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?,?)',('SQL:CP2',2,'SQL:E1',worker.epoch,dg(E1),E1['requested']))
   c.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?,?)',('SQL:CP3',3,'SQL:E1',worker.epoch,p1['prepared_sha'],E1['requested']))
   change3={**E1,'requested':9}
   lab3,_=worker.evaluate(c,'SQL:CP3:PAID',change3,'CP3_REQUESTED_CHANGE',3,prepared=p1)
   change2={**E1,'locked':5}
   norm=http_call(worker.url,'normalize',{'id':'SQL:CP2:NORM','q':change2})
   lab4,_=worker.evaluate(c,'SQL:CP2:PAID',change2,'CP2_LOCKED_CHANGE',2,normal_sha=norm['normal_sha'])
   observations=[(E1,lab1),(E2,lab2),(change3,lab3),(change2,lab4)]
   for i in range(2):
    hs=candidates(observations);pt=choose(hs,observations);ck(pt is not None,'PROBE_MISSING_'+str(i))
    y,_=worker.evaluate(c,f'SQL:PROBE:{i}',pt,'ADAPTIVE')
    observations.append((pt,y))
   hs1=candidates(observations);ck(len(hs1)==2,'FIRST_REV_TWO_H')
   addfamily(c,1,None,hs1,[x for x in ('SQL:E1','SQL:E2','SQL:CP3:PAID','SQL:CP2:PAID','SQL:PROBE:0','SQL:PROBE:1')],'REV1_2H_PUBLISHED')
   ca=certify(c,1,ALLOW_BOX,'ALLOW',CODE_SHA,EPOCH,hs1)
   cd=certify(c,1,DENY_BOX,'DENY',CODE_SHA,EPOCH,hs1)
   allowpt={'stock':15,'reserved':2,'locked':1,'requested':5}
   denypending={'stock':11,'reserved':3,'locked':5,'requested':8}
   issue(c,'SQL:ALLOW_R1',allowpt,1,ca);ck(deliver(c,'SQL:ALLOW_R1')=='CREATED','DELIVERY_ALLOW');ck(deliver(c,'SQL:ALLOW_R1')=='RECONCILED','IDEMPOTENT_ALLOW')
   issue(c,'SQL:OLD_PENDING',denypending,1,cd)
   probe=choose(hs1,observations);ck(probe is not None,'DISPUTE_NOT_FOUND');y,_=worker.evaluate(c,'SQL:DISPUTE',probe,'PHYSICAL_FAMILY_DISPUTE');observations.append((probe,y))
   hs2=candidates(observations);ck(len(hs2)==1 and hs2[0]['a']==1 and hs2[0]['t']==0,'REV2_UNIQUE_H')
   # Fresh paid prospective validations happen BEFORE the new H is activated.
   val1={'stock':12,'reserved':2,'locked':2,'requested':8};val2={'stock':10,'reserved':3,'locked':5,'requested':7}
   for i,q in enumerate((val1,val2)):
    y,_=worker.evaluate(c,'SQL:VALIDATE:'+str(i),q,'PAID_H_VALIDATION')
    ck(pred(hs2[0],q)==y,'VALIDATION_FALSE')
   addfamily(c,2,1,hs2,['SQL:DISPUTE','SQL:VALIDATE:0','SQL:VALIDATE:1'],'REV2_NEW_FAMILY_AND_CANCEL_OLD')
   ck(c.execute("SELECT status FROM issues WHERE id='SQL:OLD_PENDING'").fetchone()[0]=='CANCELLED','PENDING_CANCELLED')
   ck(c.execute("SELECT status FROM certificates WHERE id=?",(ca,)).fetchone()[0]=='REVOKED','OLD_CERT_REVOKED')
   cb=certify(c,2,DENY_BOX,'DENY',CODE_SHA,EPOCH,hs2)
   cp=certify(c,2,ALLOW_BOX,'ALLOW',CODE_SHA,EPOCH,hs2)
   issue(c,'SQL:DENY_R2',denypending,2,cb);ck(deliver(c,'SQL:DENY_R2')=='CREATED','DENY_DELIVERY')
   # Rev1 was already delivered and must not be retroactively removed.
   ck(c.execute("SELECT count(*) FROM receiver").fetchone()[0]==2,'TWO_DURABLE')
   # Paid origin after durable delivery independently checks the issued result.
   for id,q in (('SQL:ALLOW_R1',allowpt),('SQL:DENY_R2',denypending)):
    y,_=worker.evaluate(c,'SQL:POST:'+id,q,'PAID_POST_ISSUE')
    ck(c.execute('SELECT label FROM receiver WHERE id=?',(id,)).fetchone()[0]==y,'POST_MISMATCH')
   # No reuse with stale certificate and no side effects from a denied issuance.
   try:issue(c,'SQL:STALE',{'stock':15,'reserved':1,'locked':0,'requested':5},1,ca)
   except RuntimeError: event(c,'EXPECTED_STALE_DENIAL',{'revision':1})
   else:raise RuntimeError('STOP_C6C_STALE_ALLOWED')
   event(c,'COMPLETE',{'rev1':2,'rev2':1,'receiver':2})
   report={'status':'PASS_LOCAL_C6C_SQL_SECOND_DOMAIN','physical_sql_origins':c.execute('SELECT count(*) FROM origin').fetchone()[0],
    'http_events':len((work/'HTTP_SQL.jsonl').read_text().splitlines()),'cp_stages':[2,3],
    'families':[2,1],'certs':4,'new_deliveries':2,'post_checks':2,
    'diagnostic_wrong_consumptions':1,'old_pending_cancelled':True,'source_sha256':CODE_SHA,'epoch':EPOCH,
    'limits':['GRAPH_C6B_PARENT_IMMUTABLE_NOT_REEXECUTED_IN_C6C','ONE_NEW_SQL_WORKFLOW','BOUNDED_H_OPERATOR_LIBRARY',
    'KNOWN_PINNED_SQL_POLICY_CERTIFIER','LOCAL_TRUSTED_HOST','NOT_ONE_GENERIC_CROSS_DOMAIN_BINARY',
    'NO_DISTRIBUTED_OR_REMOTE_ATTESTATION','NOT_FULL_P1','NO_CAPABILITY_SUPERIORITY_PROVEN']}
   (work/'RUN_REPORT_C6C.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
   print(js(report),flush=True)
  finally:worker.stop()
 finally:c.close()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
 q=a.parse_args();main(q.work,q.code)
