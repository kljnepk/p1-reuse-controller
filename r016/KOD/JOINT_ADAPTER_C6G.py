"""C6G JOIN adapter: uses original C6E component witnesses and parent fencing.
The structural oracle/policy is owned only by the separately launched service;
learned hypotheses are provided by GRAMMAR_C6G without origin imports.
"""
from __future__ import annotations
import hashlib,hmac,http.client,itertools,json,signal,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit
from JOINT_C6E import Joint,join_scope,bounded_pair
from KERNEL_C6D import require,js,dg,sha
from ADAPTERS_C6D import ek_flow,build_graph
from GRAMMAR_C6G import old_models,predict,agreement

class StructuralJoin(Joint):
 domain='JOINT'
 g0={'balance':68,'credit':28,'amount':28,'vip':True}
 s0={'stock':14,'reserved':1,'locked':0,'requested':5}
 e1=bounded_pair(g0,s0)
 e2=bounded_pair({**g0,'credit':27},{**s0,'locked':1})
 # Both parent ALLOW regions are live in C6D's unchanged source.
 allow0={'graph':{'balance':[68,69],'credit':[28,29],'amount':[28,28],'vip':True},
         'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,1],'requested':[5,5]}}
 allow1={'graph':{'balance':[68,69],'credit':[29,29],'amount':[28,28],'vip':True},
         'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,1],'requested':[5,5]}}
 deny1={'graph':{'balance':[68,69],'credit':[28,28],'amount':[28,28],'vip':True},
        'sql':{'stock':[14,15],'reserved':[1,2],'locked':[1,1],'requested':[5,5]}}
 def __init__(self,code,work,graph,sql,k):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.graph=graph;self.sql=sql;self.k=k;self.phase=0
  self.log=(self.work/'JOIN_SERVICE.log').open('xb')
  self.proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'JOIN_SERVICE_C6G.py'),'--work',str(self.work)],
    cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
  ready=self.work/'JOIN_READY_C6G.json';deadline=time.monotonic()+20
  while not ready.exists():
   require(self.proc.poll() is None and time.monotonic()<deadline,'JOIN_C6G_PROCESS_START');time.sleep(.03)
  self.ready=json.loads(ready.read_text());self.epoch=self.ready['epoch'];self.source_sha=sha((self.code/'JOIN_SERVICE_C6G.py').read_bytes())
  self.records=[];self.admin_receipt=None
 def stop(self):
  if self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=10)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
  self.log.close();(self.work/'JOIN_RECORDS_C6G.jsonl').write_text('\n'.join(js(x) for x in self.records)+'\n')
 def _call(self,endpoint,req):
  u=urlsplit(self.ready['url']);c=http.client.HTTPConnection('127.0.0.1',u.port,timeout=15)
  try:
   b=js(req).encode();c.request('POST',endpoint,b,headers={'Content-Type':'application/json'})
   r=c.getresponse();raw=r.read();require(r.status==200,'JOIN_C6G_HTTP_'+str(r.status)+'_'+raw.decode()[:100]);return json.loads(raw)
  finally:c.close()
 def flip(self):
  require(self.phase==0,'ALREADY_FLIPPED')
  response=self._call('/control/flip',{'admin_token':self.ready['control_token'],'reason':'C6G_ADMIN_CONTROLLED_STRUCTURAL_CHANGE'})
  require(response['phase']==1 and response['epoch']==self.epoch,'FLIP_ACK')
  self.phase=1;self.admin_receipt=response;return response
 def _request_join(self,id,q,gr,sr,gl,sl):
  req={'id':id,'coord':q,'graph_label':gl,'sql_label':sl,'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr)}
  reply=self._call('/join',req)
  require(reply['id']==id and reply['epoch']==self.epoch and reply['coord']==q and
          reply['graph_receipt_sha']==dg(gr) and reply['sql_receipt_sha']==dg(sr),'JOIN_RECEIPT_BIND')
  return reply
 def initial(self):return old_models()
 def predict(self,h,q):
  # Never predict positive if the certified parents are inconsistent.
  return 'DENY' if not self.component_unanimity(q) else predict(h,q)
 def consensus(self,models,q):
  if not models:return None
  ys={self.predict(h,q) for h in models}
  return next(iter(ys)) if len(ys)==1 else None
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  require(self._active_parent(box),'PARENT_SCOPE_OFF')
  require(revision==(1 if self.phase==0 else 3),'PROOF_REVISION_POLICY_BIND')
  points=list(self.box_points(box));require(0<len(points)<=250,'FINITE_BOX_BOUND')
  protocol=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text())
  spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
  for q in points:
   require(self.contains(q,box),'BOX_NOT_IN_G1')
   g,s=q['graph'],q['sql'];f=ek_flow(build_graph(spec,g))
   gy='ALLOW' if g['vip'] and f>=g['amount'] and g['balance']>=65 and g['balance']+g['credit']-g['amount']>=61 else 'DENY'
   sy='ALLOW' if s['stock']-s['reserved']-s['locked']>=s['requested'] else 'DENY'
   true='ALLOW' if gy==sy=='ALLOW' and g['amount']-s['requested']==23 and (self.phase==0 or g['credit']-s['locked']>=28) else 'DENY'
   require(true==label,'FALSE_SCOPE_PROOF')
  return {'kind':'TRUSTED_PINNED_STRUCTURAL_JOIN_FINITE','source_sha':self.source_sha,
   'parent_bindings':self.parent_binding(),'phase':self.phase,'phase_control_sha':dg(self.admin_receipt) if self.admin_receipt else None,
   'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,'anchor_sha':anchor,'points':len(points)}
 def verify_proof(self,p,box,label,epoch,revision,hsha,anchor):
  try:return p==self.make_proof(box,label,epoch,revision,hsha,anchor)
  except Exception:return False
