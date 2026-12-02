"""Two ACTUAL local origins feeding the same KERNEL_C6D controller.
Domain-specific prepare/proof/learner functions are deliberately separate.
Never elevate a learned H to a proof. Trusted source and host are explicit.
"""
from __future__ import annotations
import hashlib,itertools,json,os,signal,sqlite3,subprocess,sys,time,http.client
from pathlib import Path
from urllib.parse import urlsplit
from KERNEL_C6D import js,dg,sha,require
from COMMON_C5P import G1,AX,graph as build_graph
from RUN_M3B import HTTP,Pipeline
from CP_C5R import source_catalog,execute
from CORE_C6C import AX as SQL_AX, g1 as sql_g1, pred as sql_pred, candidates as sql_candidates,choose as sql_choose

def ek_flow(g):
 n=g['n'];s=g['source'];t=g['sink'];res=[{} for _ in range(n)]
 for u,v,cap in g['edges']:
  res[u][v]=res[u].get(v,0)+cap;res[v].setdefault(u,0)
 total=0
 while True:
  prev={s:None};queue=[s]
  for u in queue:
   for v,cap in res[u].items():
    if cap>0 and v not in prev:
     prev[v]=u;queue.append(v)
   if t in prev:break
  if t not in prev:break
  v=t;push=10**15
  while v!=s:
   u=prev[v];push=min(push,res[u][v]);v=u
  v=t
  while v!=s:
   u=prev[v];res[u][v]-=push;res[v][u]=res[v].get(u,0)+push;v=u
  total+=push
 return total

def graph_pred(h,q):return 'ALLOW' if (q['vip'] is True and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t']) else 'DENY'
def graph_g1(q):return type(q) is dict and q.get('vip') is True and set(q)=={'balance','credit','amount','vip'} and all(type(q[k]) is int and G1[k][0]<=q[k]<=G1[k][1] for k in AX)
def graph_scope(box):
 for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
  yield {'balance':b,'credit':c,'amount':a,'vip':True}

class Graph:
 domain='GRAPH'
 e1={'balance':65,'credit':28,'amount':29,'vip':True}
 e2={'balance':63,'credit':22,'amount':30,'vip':True}
 allow={'balance':[68,69],'credit':[28,29],'amount':[28,29],'vip':True}
 deny={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
 def __init__(self,code,work):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.log=(self.work/'GRAPH_SERVICE.log').open('xb')
  self.proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'SERVICE_C5H.py'),
   '--native-src',str(self.code/'native_src'),'--protocol',str(self.code/'INPUTS/PROTOCOL_M3B.json'),
   '--certificates',str(self.work/'GRAPH_ORIGIN.jsonl'),'--ready',str(self.work/'GRAPH_READY.json')],
   cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
  limit=time.monotonic()+25
  while not (self.work/'GRAPH_READY.json').exists():
   require(self.proc.poll() is None and time.monotonic()<limit,'GRAPH_SERVICE_READY');time.sleep(.03)
  self.ready=json.loads((self.work/'GRAPH_READY.json').read_text());self.epoch=self.ready['session_nonce']
  self.source_sha=sha((self.code/'SERVICE_C5H.py').read_bytes())
  self.proto=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text())
  self.http=HTTP(self.ready);self.pipe=Pipeline(self.http,self.proto,self.ready)
  self.source=None;self.records=[];self.trace=[]
 def stop(self):
  if self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=8)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
  self.log.close()
  (self.work/'GRAPH_HTTP.jsonl').write_text('\n'.join(js(x) for x in self.http.events)+'\n')
  (self.work/'GRAPH_RECORDS.jsonl').write_text('\n'.join(js(x) for x in self.records)+'\n')
 def physical(self,id,q,mode,source):
  require(graph_g1(q),'GRAPH_G1');start=len(self.http.events)
  if mode=='CP2':
   require(self.source is not None and source=='GRAPH:E1','GRAPH_SOURCE_CP2')
   from RUN_M3B import digest
   src=self.source;cp={'source_id':src['source_id'],'tenant':'MESH_2','epoch_id':self.epoch,
    'legal':1,'stage':2,'state_json':js(src['states'][1][1]),'state_sha':digest(src['states'][1][1])}
   req,pre,y,ev,seqs=self.pipe.resume(cp,src,q,id);label=y['result'];stage=2
  elif mode=='CP3':
   require(self.source is not None and source=='GRAPH:E1','GRAPH_SOURCE_CP3')
   src=self.source;tickets={i:'C6D:GRAPH:CP'+str(i) for i in (1,2,3)}
   catalog=source_catalog(src,self.epoch,tickets)
   require({k for k in AX if q[k]!=self.e1[k]}=={'amount'},'GRAPH_CP3_AMOUNT_ONLY')
   selection,out=execute(self.proto,src,catalog,['amount'],{'amount':q['amount']},'NONE',self.http)
   require(out is not None and out['stage']==3,'GRAPH_NATIVE_CP3_SELECT')
   label=out['label'];req=out['prepared']['request'];pre=out['prepared'];stage=3
  else:
   req=self.pipe.request('MESH_2',id,tuple(q[k] for k in (*AX,'vip')))
   pre,states=self.pipe.before_origin(req,save_cp=(id=='GRAPH:E1'))
   y,_=self.pipe.paid(req,pre);label=y['result'];stage=0
   if id=='GRAPH:E1':
    self.source={'id':req['request_id'],'source_id':req['request_id'],'tenant':'MESH_2','epoch_id':self.epoch,
       'request':req,'states':states,'prepared':pre,'origin_event':self.http.events[-1]['seq']}
  certs=(self.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines();origin=json.loads(certs[-1]);require(origin['final_label']==label,'GRAPH_PAID_RECEIPT')
  receipt={'id':id,'coord':q,'label':label,'epoch':self.epoch,'mode':mode,'cp_stage':stage,
   'request':req,'prepared_sha':dg(pre),'origin_receipt':origin,'wire_start':start+1,
   'wire_end':len(self.http.events),'source_sha':self.source_sha}
  self.records.append(receipt)
  return label,receipt
 def cp_source(self):
  require(self.source is not None,'GRAPH_CP_NOT_READY')
  return [{'stage':i,'source':'GRAPH:E1','source_sha':dg(self.source['request']),
   'stage_state_sha':dg(self.source['states'][i-1][1] if i<=2 else self.source['prepared'])}
   for i in (1,2,3)]
 def initial(self):return [{'id':f'R_{b}_{t}','b':b,'t':t} for b in range(63,69) for t in range(57,70)]
 def predict(self,h,q):return graph_pred(h,q)
 def fit(self,hs,obs):return [h for h in hs if all(self.predict(h,q)==y for q,y in obs)]
 def domain_points(self):return graph_scope(G1)
 def select(self,hs,obs):return choose_generic(hs,obs,self.domain_points,self.predict,tuple(AX))
 def consensus(self,hs,q):return consensus_generic(hs,q,self.predict)
 def box_points(self,box):return graph_scope(box)
 def contains(self,q,box):return graph_g1(q) and box.get('vip') is True and all(box[k][0]<=q[k]<=box[k][1] for k in AX)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  require(label in ('ALLOW','DENY'),'GRAPH_PROOF_LABEL')
  spec=self.proto['profile_definitions'][self.proto['tenants']['MESH_2']]
  policy={'fixture_id':'RELATIONAL_N27_HIDDEN_R001','balance_floor':65,'combined_floor':61,'requires_vip':True}
  counts=[]
  for q in self.box_points(box):
   require(self.contains(q,box),'GRAPH_PROOF_G1')
   flow=ek_flow(build_graph(spec,q));y='ALLOW' if (flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61) else 'DENY'
   require(y==label,'GRAPH_PROOF_INCORRECT');counts.append(flow)
  require(len(counts)>0,'GRAPH_PROOF_NONEMPTY')
  return {'kind':'KNOWN_GRAPH_POLICY_FINITE','domain':'GRAPH','code_sha':self.source_sha,
   'protocol_sha':sha((self.code/'INPUTS/PROTOCOL_M3B.json').read_bytes()),'policy_sha':dg(policy),
   'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,
   'source_receipt_sha':anchor,'count':len(counts),'min_flow':min(counts),'max_flow':max(counts)}
 def verify_proof(self,p,box,label,epoch,revision,hsha,anchor):
  try:return self.make_proof(box,label,epoch,revision,hsha,anchor)==p
  except Exception:return False

class SQL:
 domain='SQL'
 e1={'stock':14,'reserved':3,'locked':1,'requested':7}
 e2={'stock':14,'reserved':3,'locked':6,'requested':7}
 allow={'stock':[14,16],'reserved':[1,2],'locked':[0,1],'requested':[4,6]}
 deny={'stock':[10,11],'reserved':[3,4],'locked':[5,6],'requested':[7,9]}
 def __init__(self,code,work):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.log=(self.work/'SQL_SERVICE.log').open('xb');self.proc=subprocess.Popen([
   sys.executable,'-I','-B','-S',str(self.code/'SERVICE_SQL_C6C.py'),'--db',str(self.work/'SQL_ORIGIN.sqlite'),
   '--ready',str(self.work/'SQL_READY.json'),'--trace',str(self.work/'SQL_HTTP.jsonl'),
   '--key-out',str(self.work/'SQL_EXPIRED_KEY.json')],stdout=self.log,stderr=subprocess.STDOUT)
  deadline=time.monotonic()+20
  while not (self.work/'SQL_READY.json').exists():
   require(self.proc.poll() is None and time.monotonic()<deadline,'SQL_SERVICE_READY');time.sleep(.03)
  self.ready=json.loads((self.work/'SQL_READY.json').read_text());self.epoch=self.ready['epoch']
  self.source_sha=sha((self.code/'SERVICE_SQL_C6C.py').read_bytes());self.records=[];self.e1_prepared=None
 def stop(self):
  if self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=8)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
  self.log.close()
  (self.work/'SQL_RECORDS.jsonl').write_text('\n'.join(js(x) for x in self.records)+'\n')
 def _call(self,kind,id,q,**other):
  u=urlsplit(self.ready['url']);c=http.client.HTTPConnection('127.0.0.1',u.port,timeout=10)
  try:
   body=js({'id':id,'q':q,**other}).encode();c.request('POST','/'+kind,body,headers={'Content-Type':'application/json'})
   r=c.getresponse();data=r.read();require(r.status==200,'SQL_HTTP_'+kind+'_'+data.decode()[:100]);return json.loads(data)
  finally:c.close()
 def physical(self,id,q,mode,source):
  require(sql_g1(q),'SQL_G1')
  if mode=='CP3':
   require(source=='SQL:E1' and self.e1_prepared is not None,'SQL_CP3_SOURCE')
   require(all(q[k]==self.e1[k] for k in ('stock','reserved','locked')),'SQL_CP3_SCOPE')
   pre=self.e1_prepared
  else:
   # CP2 replays the deterministic normalized state locally; only prepare/origin are physical.
   normal={'normal_sha':dg(q)} if mode=='CP2' else self._call('normalize',id,q)
   pre=self._call('prepare',id,q,normal_sha=normal['normal_sha'])
  reply=self._call('origin',id,q,prepared=pre['prepared'],prepared_sha=pre['prepared_sha'])
  if id=='SQL:E1':self.e1_prepared=pre
  require(reply['epoch']==self.epoch and reply['request_id']==id,'SQL_ORIGIN_ID')
  label=reply['label'];receipt={'id':id,'coord':q,'label':label,'epoch':self.epoch,'mode':mode,
    'cp_stage':3 if mode=='CP3' else 2 if mode=='CP2' else 0,
    'origin_receipt':reply,'prepared_sha':pre['prepared_sha'],'source_sha':self.source_sha}
  self.records.append(receipt);return label,receipt
 def cp_source(self):
  require(self.e1_prepared is not None,'SQL_E1_SOURCE_MISSING')
  return [{'stage':2,'source':'SQL:E1','prepared_state_sha':dg(self.e1)},
          {'stage':3,'source':'SQL:E1','prepared_state_sha':self.e1_prepared['prepared_sha']}]
 def initial(self):return [{'id':f'linear_{a}_{t}','a':a,'t':t} for a in (0,1,2) for t in range(-4,5)]
 def predict(self,h,q):return sql_pred(h,q)
 def fit(self,hs,obs):return [h for h in hs if all(self.predict(h,q)==y for q,y in obs)]
 def domain_points(self):
  from CORE_C6C import domain
  return domain()
 def select(self,hs,obs):return choose_generic(hs,obs,self.domain_points,self.predict,SQL_AX)
 def consensus(self,hs,q):return consensus_generic(hs,q,self.predict)
 def box_points(self,box):
  return ({'stock':s,'reserved':r,'locked':l,'requested':q} for s,r,l,q in itertools.product(*(range(box[k][0],box[k][1]+1) for k in SQL_AX)))
 def contains(self,q,box):return sql_g1(q) and all(box[k][0]<=q[k]<=box[k][1] for k in SQL_AX)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  counts=[]
  for q in self.box_points(box):
   if not sql_g1(q):continue
   y='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   require(label==y,'SQL_PROOF_WRONG');counts.append(q['stock']-q['reserved']-q['locked']-q['requested'])
  require(len(counts)>0,'SQL_PROOF_EMPTY')
  return {'kind':'KNOWN_SQL_CONTRACT_FINITE','domain':'SQL','code_sha':self.source_sha,
   'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,
   'source_receipt_sha':anchor,'count':len(counts),'min_margin':min(counts),'max_margin':max(counts)}
 def verify_proof(self,p,box,label,epoch,revision,hsha,anchor):
  try:return self.make_proof(box,label,epoch,revision,hsha,anchor)==p
  except Exception:return False

def choose_generic(hs,obs,domain,predict,fields):
 seen={tuple(q[k] for k in fields) for q,_ in obs};best=None
 for q in domain():
  k=tuple(q[f] for f in fields)
  if k in seen:continue
  a=sum(predict(h,q)=='ALLOW' for h in hs);b=len(hs)-a
  if not a or not b:continue
  rank=(-min(a,b),-a*b,k)
  if best is None or rank<best[0]:best=(rank,q)
 return best[1] if best else None

def consensus_generic(hs,q,predict):
 if not hs:return None
 vals={predict(h,q) for h in hs}
 return next(iter(vals)) if len(vals)==1 else None
