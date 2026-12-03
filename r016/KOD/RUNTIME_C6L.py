"""Attach to existing C6K physical services and continue one durable ledger.
Original sources are not patched. Rebinding source permissions is explicit.
Only the certifier consumes signed contract generation; learner never does.
"""
from __future__ import annotations
import json,os,sqlite3
from pathlib import Path
from KERNEL_C6D import conn,require,js,dg,sha,event,txn
from GUARD_C6J import BlindKernel,Guard
from ADAPTERS_C6D import Graph,SQL
from ADAPTER_C6K import MultiJoin
from CPBRIDGE_C6H import Bridge
from CP_C5R import source_catalog
from RUN_M3B import HTTP,Pipeline

class DurableGuard(Guard):
 def __init__(self,k):
  exists=k.c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='blind_monitor'").fetchone()
  if not exists:super().__init__(k)
  else:
   self.k=k;r=k.c.execute('SELECT ticket FROM blind_monitor ORDER BY armed_event DESC LIMIT 1').fetchone();self.current=r['ticket'] if r else None
 def quarantine(self,reason):
  row=self.k.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
  require(row and row['state']=='MISMATCH','C6L_QUARANTINE_REQUIRES_PAID_CONTRADICTION')
  def f():
   n=self.k.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'").rowcount
   # Reconcile durable remote effects before quarantine. No uncertain outbox can be cancelled.
   require(not self.k.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','REMOTE')").fetchone(),'C6L_RECOVER_OUTBOX_FIRST')
   x=self.k.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND status='PENDING'").rowcount
   self.k.c.execute("UPDATE blind_monitor SET state='QUARANTINED' WHERE ticket=?",(self.current,))
   event(self.k.c,'JOINT','C6L_LOCAL_QUARANTINE',{'ticket':self.current,'physical_id':row['physical_id'],'certs':n,'pending':x,'reason':reason})
   return n,x
  return txn(self.k.c,f)

class DurableKernel(BlindKernel):
 def __init__(self,path,create=False):
  if create:super().__init__(path)
  else:
   self.db=Path(path);self.c=conn(path)
   require(self.c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','C6L_DB_INTEGRITY')
  self.guard=DurableGuard(self)

def schema(c):
 c.executescript('''
 CREATE TABLE l_state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE l_inbox(id TEXT PRIMARY KEY,coord TEXT NOT NULL,state TEXT NOT NULL,attempt INTEGER NOT NULL DEFAULT 0,result TEXT);
 CREATE TABLE l_repairs(id TEXT PRIMARY KEY,stage TEXT NOT NULL,data TEXT NOT NULL);
 CREATE TABLE l_subsets(job TEXT NOT NULL,mask TEXT NOT NULL,paid_id TEXT NOT NULL,coord TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(job,mask));
 CREATE TABLE l_io(id TEXT PRIMARY KEY,state TEXT NOT NULL,mode TEXT NOT NULL);
 CREATE TABLE l_decisions(seq INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,body TEXT NOT NULL);
 CREATE TABLE l_outbox(id TEXT PRIMARY KEY,request_id TEXT NOT NULL,state TEXT NOT NULL,payload TEXT NOT NULL,response TEXT,revision INTEGER NOT NULL,source_id TEXT NOT NULL);
 CREATE TABLE l_diagnostic(id TEXT PRIMARY KEY,expected TEXT NOT NULL,coord TEXT NOT NULL,actual TEXT,production INTEGER NOT NULL CHECK(production=0));
 CREATE TABLE l_boots(id INTEGER PRIMARY KEY AUTOINCREMENT,pid INTEGER NOT NULL,state_sha TEXT NOT NULL);
 ''')

def get(c,key,default=None):
 r=c.execute('SELECT value FROM l_state WHERE key=?',(key,)).fetchone();return json.loads(r['value']) if r else default

def put(c,key,value):
 s=js(value)
 if c.execute('SELECT 1 FROM l_state WHERE key=?',(key,)).fetchone():c.execute('UPDATE l_state SET value=? WHERE key=?',(s,key))
 else:c.execute('INSERT INTO l_state VALUES(?,?)',(key,s))

def record(c,kind,body):c.execute('INSERT INTO l_decisions(kind,body) VALUES(?,?)',(kind,js(body)))

def _atomic_json(path,obj):
 path=Path(path);tmp=path.with_name(path.name+'.new')
 with tmp.open('w') as f:f.write(js(obj)+'\n');f.flush();os.fsync(f.fileno())
 os.replace(tmp,path)

def save_runtime(work,g,s,j):
 _atomic_json(Path(work)/'LIVE_RUNTIME.json',{
  'graph_events':g.http.events,'graph_records':g.records,'graph_source':g.source,
  'sql_records':s.records,'sql_e1':s.e1_prepared,'join_records':j.records})

def join_code_identity(code):return sha((Path(code)/'JOIN_SERVICE_C6K.py').read_bytes())

class ProofJoin(MultiJoin):
 def bind_signed(self,k,paid_id):
  r=k.c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(paid_id,)).fetchone()
  require(r and r['epoch']==self.epoch,'C6L_PROOF_BOUND_TO_PHYSICAL')
  rec=json.loads(r['receipt']);p=rec['join_receipt']['phase'];require(type(p) is int and p in (0,1,2),'C6L_KNOWN_CONTRACT_ONLY')
  self.phase=p
  self.admin_receipt={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':paid_id,'phase':p,'receipt_sha':r['receipt_sha']}
  self.admin_receipts[p]=self.admin_receipt
  put(k.c,'certifier_binding',self.admin_receipt)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  # Existing C6K proof is recomputed, not replaced by a vote from H.
  ref={0:1,1:3,2:5}[self.phase]
  p=super().make_proof(box,label,epoch,ref,hsha,anchor)
  p['revision']=revision;p['original_certifier_revision']=ref
  return p

def attach(code,work,k):
 code=Path(code);work=Path(work);saved=json.loads((work/'LIVE_RUNTIME.json').read_text())
 g=object.__new__(Graph);g.code=code;g.work=work/'LIVE_GRAPH';g.ready=json.loads((g.work/'GRAPH_READY.json').read_text())
 g.epoch=g.ready['session_nonce'];g.source_sha=sha((code/'SERVICE_C5H.py').read_bytes());g.proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
 g.http=HTTP(g.ready);g.http.events=saved['graph_events'];g.pipe=Pipeline(g.http,g.proto,g.ready)
 g.records=saved['graph_records'];g.source=saved['graph_source'];g.trace=[]
 s=object.__new__(SQL);s.code=code;s.work=work/'LIVE_SQL';s.ready=json.loads((s.work/'SQL_READY.json').read_text())
 s.epoch=s.ready['epoch'];s.source_sha=sha((code/'SERVICE_SQL_C6C.py').read_bytes());s.records=saved['sql_records'];s.e1_prepared=saved['sql_e1']
 j=object.__new__(ProofJoin);j.code=code;j.work=work/'LIVE_JOIN';j.graph=g;j.sql=s;j.k=k
 j.ready=json.loads((j.work/'JOIN_READY_C6G.json').read_text());j.ready.pop('control_token',None)
 j.epoch=j.ready['epoch'];j.source_sha=join_code_identity(code);j.records=saved['join_records'];j.admin_receipts={}
 binding=get(k.c,'certifier_binding');j.phase=binding['phase'] if binding else 0;j.admin_receipt=binding
 if binding:j.admin_receipts[j.phase]=binding
 for d,a in [('GRAPH',g),('SQL',s),('JOINT',j)]:
  r=k.c.execute('SELECT epoch,source_sha,status FROM epochs WHERE domain=?',(d,)).fetchone()
  require(r and r['epoch']==a.epoch and r['source_sha']==a.source_sha and r['status']=='ACTIVE','C6L_ATTACH_EPOCH_'+d)
 return g,s,j

class EpisodeBridge(Bridge):
 def __init__(self,j,g,s,code,work,tag):
  super().__init__(j,g,s,code,work);self.tag=tag
 def prepare(self,id,q):
  g=self.graph;s=self.sql;start=len(g.http.events)
  req=g.pipe.request('MESH_2',self.tag+':SOURCE',tuple(q['graph'][k] for k in ('balance','credit','amount','vip')))
  pre,states=g.pipe.before_origin(req,save_cp=True);answer,_=g.pipe.paid(req,pre)
  rc=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  gr={'id':self.tag+':G:E1','coord':q['graph'],'label':answer['result'],'epoch':g.epoch,'mode':'FULL','cp_stage':0,'request':req,'prepared_sha':dg(pre),'origin_receipt':rc,'wire_start':start+1,'wire_end':len(g.http.events),'source_sha':g.source_sha}
  g.records.append(gr)
  gs={'id':req['request_id'],'source_id':req['request_id'],'tenant':'MESH_2','epoch_id':g.epoch,'request':req,'prepared':pre,'states':states}
  ident=self.tag+':S:E1';norm=s._call('normalize',ident,q['sql']);sp=s._call('prepare',ident,q['sql'],normal_sha=norm['normal_sha']);raw=s._call('origin',ident,q['sql'],prepared=sp['prepared'],prepared_sha=sp['prepared_sha'])
  sr={'id':ident,'coord':q['sql'],'label':raw['label'],'epoch':s.epoch,'mode':'FULL','cp_stage':0,'origin_receipt':raw,'prepared_sha':sp['prepared_sha'],'source_sha':s.source_sha}
  s.records.append(sr)
  ss={'q':q['sql'],'normal':norm,'prepared':sp,'epoch':s.epoch,'source_id':ident}
  self.src={'point':q,'graph':gr,'sql':sr,'graph_source':gs,'sql_source':ss,'graph_catalog':source_catalog(gs,g.epoch,{i:self.tag+':CP'+str(i) for i in (1,2,3)})}
  jr=self.j._request_join(id,q,gr,sr,gr['label'],sr['label'])
  rec={'id':id,'coord':q,'label':jr['label'],'epoch':self.j.epoch,'mode':'C6L_SOURCE','cp_stage':0,'graph_label':gr['label'],'sql_label':sr['label'],'graph_receipt':gr,'sql_receipt':sr,'join_receipt':jr,'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr),'source_sha':self.j.source_sha}
  self.j.records.append(rec)
  return jr['label'],rec
 def physical(self,id,q,mode,source):
  if mode=='C6L_SOURCE':return self.prepare(id,q)
  return super().physical(id,q,mode,source)
