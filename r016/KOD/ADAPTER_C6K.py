"""C6K: new multi-generation JOIN; original frozen C6J sources unchanged.
Adapter supplies domain model/proofs; core BlindKernel keeps all P1 fencing.
"""
from __future__ import annotations
import hashlib,hmac,http.client,itertools,json,signal,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit
from JOINT_ADAPTER_C6G import StructuralJoin
from JOINT_C6E import bounded_pair
from KERNEL_C6D import require,js,dg,sha
from ADAPTERS_C6D import build_graph,ek_flow

class MultiJoin(StructuralJoin):
 domain='JOINT'
 allow2={'graph':{'balance':[68,69],'credit':[29,29],'amount':[28,28],'vip':True},
  'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,0],'requested':[5,5]}}
 deny2={'graph':{'balance':[68,69],'credit':[28,28],'amount':[28,28],'vip':True},
  'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,0],'requested':[5,5]}}
 def __init__(self,code,work,graph,sql,k):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.graph=graph;self.sql=sql;self.k=k;self.phase=0
  self.log=(self.work/'JOIN_SERVICE.log').open('xb')
  self.proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'JOIN_SERVICE_C6K.py'),'--work',str(self.work)],
       cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
  ready=self.work/'JOIN_READY_C6G.json';end=time.monotonic()+25
  while not ready.is_file():
   require(self.proc.poll() is None and time.monotonic()<end,'JOIN_SERVICE_NOT_READY');time.sleep(.03)
  self.ready=json.loads(ready.read_text());self.epoch=self.ready['epoch'];self.source_sha=sha((self.code/'JOIN_SERVICE_C6K.py').read_bytes())
  self.records=[];self.admin_receipt=None;self.admin_receipts={}
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  require(self._active_parent(box),'PARENT_NOT_ACTIVE')
  phase_by_revision={1:0,3:1,5:2};require(revision in phase_by_revision and phase_by_revision[revision]==self.phase,'PROOF_REQUIRES_POST_DETECTION_PHASE')
  points=list(self.box_points(box));require(0<len(points)<=250,'PROOF_RANGE')
  protocol=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text())
  spec=protocol['profile_definitions'][protocol['tenants']['MESH_2']]
  for q in points:
   require(self.contains(q,box),'PROOF_BAD_G1');g,s=q['graph'],q['sql']
   f=ek_flow(build_graph(spec,g))
   gy='ALLOW' if (g['vip'] and f>=g['amount'] and g['balance']>=65 and g['balance']+g['credit']-g['amount']>=61) else 'DENY'
   sy='ALLOW' if s['stock']-s['reserved']-s['locked']>=s['requested'] else 'DENY'
   allowed=gy==sy=='ALLOW' and g['amount']-s['requested']==23 and (self.phase==0 or g['credit']-s['locked']>=(28 if self.phase==1 else 29))
   require(('ALLOW' if allowed else 'DENY')==label,'PROOF_FALSE_LABEL')
  return {'kind':'C6K_TRUSTED_PINNED_GENERATION_SCOPE','source_sha':self.source_sha,
      'parent_bindings':self.parent_binding(),'phase':self.phase,'phase_control_sha':dg(self.admin_receipt) if self.admin_receipt else None,
      'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,'anchor_sha':anchor,'points':len(points)}
 def lease_from_paid(self,k,id):
  r=k.c.execute("SELECT receipt,epoch,domain FROM paid WHERE id=?",(id,)).fetchone()
  require(r and r['domain']=='JOINT' and r['epoch']==self.epoch,'LEASE_NOT_FROM_PAID_JOIN')
  record=json.loads(r['receipt'])
  require(record['join_receipt']['id']==id and record['join_receipt']['lease']['monitor_id']==id,'LEASE_BIND_TO_MONITOR')
  return record['join_receipt']['lease']
 def remote_commit(self,id,q,label,cert_sha,source_sha,lease):
  host=urlsplit(self.ready['url']);require(host.hostname=='127.0.0.1','COMMIT_LOCAL_HOST')
  conn=http.client.HTTPConnection('127.0.0.1',host.port,timeout=15)
  payload={'id':id,'coord':q,'label':label,'cert_sha':cert_sha,'source_sha':source_sha,'lease':lease}
  try:
   conn.request('POST','/effect/commit',js(payload).encode(),headers={'Content-Type':'application/json'})
   result=conn.getresponse();data=result.read()
  finally:conn.close()
  require(result.status in (200,409),'REMOTE_COMMIT_UNEXPECTED_HTTP_'+str(result.status))
  reply=json.loads(data)
  require(reply['id']==id and reply['epoch']==self.epoch,'REMOTE_COMMIT_ID_EPOCH')
  return result.status,reply,payload
