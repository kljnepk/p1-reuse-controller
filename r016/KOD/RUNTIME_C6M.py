"""C6L runtime extension. Existing kernel, Guard, CP and outbox remain active.
Only the trusted certifier knows the new bounded JOIN policies. Learner sees
paid q/y only. Original source modules are never edited or monkey-patched.
"""
from __future__ import annotations
import json,subprocess,sys,time
from pathlib import Path
from KERNEL_C6D import require,js,dg,sha
from RUNTIME_C6L import DurableKernel,EpisodeBridge,save_runtime,get,put,record
from ADAPTERS_C6D import Graph,SQL,ek_flow,build_graph
from RUN_M3B import HTTP,Pipeline
from ADAPTER_C6K import MultiJoin
from LANGUAGE_C6M import predict

class ProofJoin(MultiJoin):
 def __init__(self,code,work,graph,sql,k):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.graph=graph;self.sql=sql;self.k=k;self.phase=0
  self.log=(self.work/'JOIN_SERVICE.log').open('xb')
  self.proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'JOIN_SERVICE_C6M.py'),'--work',str(self.work)],cwd=str(code),stdout=self.log,stderr=subprocess.STDOUT)
  end=time.monotonic()+25
  while not (self.work/'JOIN_READY_C6G.json').is_file():
   require(self.proc.poll() is None and time.monotonic()<end,'C6M_JOIN_NOT_READY');time.sleep(.03)
  self.ready=json.loads((self.work/'JOIN_READY_C6G.json').read_text());self.epoch=self.ready['epoch'];self.source_sha=sha((self.code/'JOIN_SERVICE_C6M.py').read_bytes())
  self.records=[];self.admin_receipt=None;self.admin_receipts={}
 def predict(self,h,q):return predict(h,q) if self.component_unanimity(q) else 'DENY'
 def bind_signed(self,k,paid_id):
  r=k.c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(paid_id,)).fetchone()
  require(r and r['epoch']==self.epoch,'C6M_PROOF_PAID_BIND')
  rec=json.loads(r['receipt']);phase=rec['join_receipt']['phase']
  require(type(phase) is int and 0<=phase<=4,'C6M_CERTIFIER_KNOWN_CONTRACT')
  self.phase=phase;self.admin_receipt={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':paid_id,'phase':phase,'receipt_sha':r['receipt_sha']}
  self.admin_receipts[phase]=self.admin_receipt;put(k.c,'certifier_binding',self.admin_receipt)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  require(self._active_parent(box),'C6M_PARENT_NOT_ACTIVE')
  points=list(self.box_points(box));require(0<len(points)<=250,'C6M_PROOF_BOUND')
  protocol=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
  for q in points:
   require(self.contains(q,box),'C6M_PROOF_G1');g,s=q['graph'],q['sql']
   flow=ek_flow(build_graph(spec,g));base=(g['vip'] and flow>=g['amount'] and g['balance']>=65 and g['balance']+g['credit']-g['amount']>=61 and s['stock']-s['reserved']-s['locked']>=s['requested'] and g['amount']-s['requested']==23)
   if self.phase==0:allowed=base
   elif self.phase in (1,2):allowed=base and g['credit']-s['locked']>=27+self.phase
   elif self.phase==3:allowed=base and g['credit']-s['locked']>=31-s['reserved']
   else:allowed=base and (s['reserved']+s['locked'])%2==1
   require(('ALLOW' if allowed else 'DENY')==label,'C6M_PROOF_FALSE')
  return {'kind':'C6M_TRUSTED_PRIVATE_JOIN_CONTRACT','source_sha':self.source_sha,'parent_bindings':self.parent_binding(),
   'phase':self.phase,'phase_control_sha':dg(self.admin_receipt),'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,'anchor_sha':anchor,'points':len(points)}

def schema(c):
 c.executescript('''
 CREATE TABLE m_languages(job TEXT PRIMARY KEY,source_language TEXT NOT NULL,fields TEXT NOT NULL,derivation TEXT NOT NULL,models TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT NOT NULL);
 CREATE TABLE m_transitions(seq INTEGER PRIMARY KEY AUTOINCREMENT,job TEXT,kind TEXT NOT NULL,body TEXT NOT NULL);
 ''')

def attach(code,work,k):
 code=Path(code);work=Path(work);saved=json.loads((work/'LIVE_RUNTIME.json').read_text())
 g=object.__new__(Graph);g.code=code;g.work=work/'LIVE_GRAPH';g.ready=json.loads((g.work/'GRAPH_READY.json').read_text());g.epoch=g.ready['session_nonce'];g.source_sha=sha((code/'SERVICE_C5H.py').read_bytes());g.proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
 g.http=HTTP(g.ready);g.http.events=saved['graph_events'];g.pipe=Pipeline(g.http,g.proto,g.ready);g.records=saved['graph_records'];g.source=saved['graph_source'];g.trace=[]
 s=object.__new__(SQL);s.code=code;s.work=work/'LIVE_SQL';s.ready=json.loads((s.work/'SQL_READY.json').read_text());s.epoch=s.ready['epoch'];s.source_sha=sha((code/'SERVICE_SQL_C6C.py').read_bytes());s.records=saved['sql_records'];s.e1_prepared=saved['sql_e1']
 j=object.__new__(ProofJoin);j.code=code;j.work=work/'LIVE_JOIN';j.graph=g;j.sql=s;j.k=k;j.ready=json.loads((j.work/'JOIN_READY_C6G.json').read_text());j.ready.pop('control_token',None)
 j.epoch=j.ready['epoch'];j.source_sha=sha((code/'JOIN_SERVICE_C6M.py').read_bytes());j.records=saved['join_records'];j.admin_receipts={}
 binding=get(k.c,'certifier_binding');j.phase=binding['phase'] if binding else 0;j.admin_receipt=binding
 if binding:j.admin_receipts[j.phase]=binding
 for d,a in [('GRAPH',g),('SQL',s),('JOINT',j)]:
  r=k.c.execute('SELECT epoch,source_sha,status FROM epochs WHERE domain=?',(d,)).fetchone()
  require(r and r['epoch']==a.epoch and r['source_sha']==a.source_sha and r['status']=='ACTIVE','C6M_ATTACH_EPOCH_'+d)
 return g,s,j
