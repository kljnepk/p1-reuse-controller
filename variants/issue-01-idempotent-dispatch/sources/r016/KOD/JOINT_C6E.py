"""C6E joint adapter + atomic cross-domain fencing on C6D's original kernel.
The two independent domain authorities and mathematical proof anchors are NOT
substituted by model unanimity. Learning never imports join-service source.
"""
import copy,hashlib,hmac,http.client,itertools,json,signal,sqlite3,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit
from KERNEL_C6D import Kernel,event,txn,require,js,dg,sha
from ADAPTERS_C6D import graph_g1,sql_g1,graph_pred,sql_pred,Graph,SQL,ek_flow,build_graph

JOIN_OFFSET=23

def bridge_pred(h,q,gl='ALLOW',sl='ALLOW'):
 if gl!='ALLOW' or sl!='ALLOW':return 'DENY'
 diff=q['graph']['amount']-q['sql']['requested']
 return 'ALLOW' if (h['offset']<=diff<=h['offset']+h['width']) else 'DENY'

def bounded_pair(g,s):return {'graph':copy.deepcopy(g),'sql':copy.deepcopy(s)}

def join_scope(box):
 g=box['graph'];s=box['sql']
 graph_points=({'balance':b,'credit':c,'amount':a,'vip':True} for b,c,a in itertools.product(*(range(g[k][0],g[k][1]+1) for k in ('balance','credit','amount'))))
 sql_points=[{'stock':st,'reserved':r,'locked':l,'requested':q} for st,r,l,q in itertools.product(*(range(s[k][0],s[k][1]+1) for k in ('stock','reserved','locked','requested')))]
 for gp in graph_points:
  for sp in sql_points:yield bounded_pair(gp,sp)

class Joint:
 domain='JOINT'
 # Both component origins return ALLOW at E1 and E2; ONLY the cross relation changes.
 g0={'balance':68,'credit':28,'amount':28,'vip':True}
 s0={'stock':14,'reserved':1,'locked':0,'requested':5}
 e1=bounded_pair(g0,s0)
 e2=bounded_pair(g0,{**s0,'requested':4})
 allow={'graph':{'balance':[68,69],'credit':[28,29],'amount':[28,28],'vip':True},
        'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,1],'requested':[5,5]}}
 deny={'graph':{'balance':[68,69],'credit':[28,29],'amount':[28,28],'vip':True},
       'sql':{'stock':[14,15],'reserved':[1,2],'locked':[0,1],'requested':[4,4]}}
 def __init__(self,code,work,graph,sql,k):
  self.code=Path(code);self.work=Path(work);self.work.mkdir(parents=True,exist_ok=False)
  self.graph=graph;self.sql=sql;self.k=k
  self.log=(self.work/'JOIN_SERVICE.log').open('xb')
  self.proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'JOIN_SERVICE_C6E.py'),
   '--ready',str(self.work/'JOIN_READY.json'),'--trace',str(self.work/'JOIN_HTTP.jsonl'),
   '--expired-key',str(self.work/'JOIN_EXPIRED_KEY.json')],cwd=str(self.code),stdout=self.log,stderr=subprocess.STDOUT)
  t=time.monotonic()+20
  while not (self.work/'JOIN_READY.json').is_file():
   require(self.proc.poll() is None and time.monotonic()<t,'JOINT_SERVICE_READY');time.sleep(.03)
  self.ready=json.loads((self.work/'JOIN_READY.json').read_text());self.epoch=self.ready['epoch']
  self.source_sha=sha((self.code/'JOIN_SERVICE_C6E.py').read_bytes());self.records=[]
 def stop(self):
  if self.proc.poll() is None:
   self.proc.send_signal(signal.SIGINT)
   try:self.proc.wait(timeout=8)
   except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=4)
  self.log.close();(self.work/'JOINT_RECORDS.jsonl').write_text('\n'.join(js(x) for x in self.records)+'\n')
 def _request_join(self,id,q,gr,sr,gl,sl):
  u=urlsplit(self.ready['url']);c=http.client.HTTPConnection('127.0.0.1',u.port,timeout=10)
  try:
   req={'id':id,'coord':q,'graph_label':gl,'sql_label':sl,
        'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr)}
   b=js(req).encode();c.request('POST','/join',b,headers={'Content-Type':'application/json'})
   r=c.getresponse();raw=r.read();require(r.status==200,'JOIN_HTTP_'+str(r.status));return json.loads(raw)
  finally:c.close()
 def physical(self,id,q,mode,source):
  require(self.valid(q),'JOINT_G1')
  # The actual two physical origins are paid independently. No labels fabricated.
  gl,gr=self.graph.physical('JOIN-G:'+id,q['graph'],'FULL',None)
  sl,sr=self.sql.physical('JOIN-S:'+id,q['sql'],'FULL',None)
  jr=self._request_join(id,q,gr,sr,gl,sl)
  require(jr['id']==id and jr['epoch']==self.epoch and jr['coord']==q,'JOIN_RECEIPT_BIND')
  receipt={'id':id,'coord':q,'label':jr['label'],'epoch':self.epoch,'mode':mode,'cp_stage':0,
       'graph_label':gl,'sql_label':sl,'graph_receipt':gr,'sql_receipt':sr,'join_receipt':jr,
       'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr),'source_sha':self.source_sha}
  self.records.append(receipt)
  return jr['label'],receipt
 def valid(self,q):return type(q) is dict and set(q)=={'graph','sql'} and graph_g1(q['graph']) and sql_g1(q['sql'])
 def component_certificates(self):
  return {'GRAPH':'C6D:GRAPH:2:ALLOW','SQL':'C6D:SQL:2:ALLOW'}
 def _active_parent(self,box):
  ids=self.component_certificates()
  for d in ids:
   r=self.k.c.execute('SELECT * FROM certificates WHERE id=?',(ids[d],)).fetchone()
   e=self.k.c.execute('SELECT * FROM epochs WHERE domain=?',(d,)).fetchone()
   f=self.k.c.execute('SELECT * FROM family WHERE domain=? AND revision=2',(d,)).fetchone()
   if not (r and e and f and r['status']=='ACTIVE' and e['status']=='ACTIVE' and f['status']=='ACTIVE' and r['domain']==d and r['revision']==2 and r['epoch']==e['epoch'] and r['label']=='ALLOW'):return False
   # Every pair point must be within the per-domain certified region.
   rb=json.loads(r['box']);sub=box['graph' if d=='GRAPH' else 'sql']
   if not all(rb[k][0]<=sub[k][0]<=sub[k][1]<=rb[k][1] for k in sub if k!='vip'):return False
  return True
 def parent_binding(self):
  ids=self.component_certificates();out=[]
  for d in ('GRAPH','SQL'):
   r=self.k.c.execute('SELECT * FROM certificates WHERE id=?',(ids[d],)).fetchone()
   require(r is not None,'JOINT_PARENT_ABSENT')
   out.append({'domain':d,'id':ids[d],'epoch':r['epoch'],'revision':r['revision'],'proof_sha':dg(json.loads(r['proof'])),'source':r['source']})
  return out
 def component_unanimity(self,q):
  for d,pt in (('GRAPH',q['graph']),('SQL',q['sql'])):
   row=self.k.c.execute('SELECT models FROM family WHERE domain=? AND revision=2',(d,)).fetchone()
   if not row:return False
   models=json.loads(row['models']);prediction=(graph_pred if d=='GRAPH' else sql_pred)
   if not models or any(prediction(h,pt)!='ALLOW' for h in models):return False
  return True
 def initial(self):return [{'id':f'JOIN_{off}_{width}','offset':off,'width':width} for off in range(20,28) for width in (0,1)]
 def predict(self,h,q):return bridge_pred(h,q,'ALLOW' if self.component_unanimity(q) else 'DENY','ALLOW')
 def consensus(self,models,q):
  if not models:return None
  ys={self.predict(h,q) for h in models};return next(iter(ys)) if len(ys)==1 else None
 def contains(self,q,box):
  return self.valid(q) and all(box[n][k][0]<=q[n][k]<=box[n][k][1] for n in ('graph','sql') for k in box[n] if k!='vip') and box['graph'].get('vip') is True
 def box_points(self,box):return join_scope(box)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  require(self._active_parent(box),'JOINT_PARENT_FENCE')
  require(label in ('ALLOW','DENY'),'JOINT_LABEL')
  n=0;deltas=set();counts={'ALLOW':0,'DENY':0}
  # Trusted local certifier can check bounded joint program, not arbitrary opacity.
  from COMMON_C5P import graph as native_graph
  prot=json.loads((self.code/'INPUTS/PROTOCOL_M3B.json').read_text())
  spec=prot['profile_definitions'][prot['tenants']['MESH_2']]
  for point in self.box_points(box):
   require(self.contains(point,box),'JOINT_OUTSIDE_G1')
   g=point['graph'];s=point['sql'];flow=ek_flow(native_graph(spec,g))
   gy='ALLOW' if (flow>=g['amount'] and g['balance']>=65 and g['balance']+g['credit']-g['amount']>=61) else 'DENY'
   sy='ALLOW' if s['stock']-s['reserved']-s['locked']>=s['requested'] else 'DENY'
   delta=g['amount']-s['requested'];y='ALLOW' if gy==sy=='ALLOW' and delta==JOIN_OFFSET else 'DENY'
   require(y==label,'JOINT_MATH_PROOF_INCORRECT')
   counts[y]+=1;n+=1;deltas.add(delta)
  require(n and n<=250,'JOINT_FINITE_BUDGET')
  return {'kind':'JOINT_PINNED_CONTRACT_FINITE','domain':'JOINT','source_sha':self.source_sha,
   'parent_bindings':self.parent_binding(),'box':box,'label':label,'epoch':epoch,
   'revision':revision,'h_sha':hsha,'source_receipt_sha':anchor,
   'join_policy_sha':dg({'join_offset':JOIN_OFFSET,'rule':'both_allow_and_equal'}),
   'count':n,'deltas':sorted(deltas)}
 def verify_proof(self,p,box,label,epoch,revision,hsha,anchor):
  try:return self.make_proof(box,label,epoch,revision,hsha,anchor)==p
  except Exception:return False

class JointKernel(Kernel):
 def cross_issue(self,adapter,id,q,revision,cert):
  d='JOINT';require(adapter.domain==d,'CROSS_DOMAIN')
  def fn():
   er=self.c.execute('SELECT * FROM epochs WHERE domain=?',(d,)).fetchone()
   row=self.c.execute('SELECT * FROM family WHERE domain=? AND revision=?',(d,revision)).fetchone()
   cr=self.c.execute('SELECT * FROM certificates WHERE domain=? AND id=?',(d,cert)).fetchone()
   require(er and er['status']=='ACTIVE' and row and row['status']=='ACTIVE' and cr and cr['status']=='ACTIVE','CROSS_FENCE')
   require(cr['epoch']==er['epoch'] and cr['revision']==revision,'CROSS_STALE')
   box=json.loads(cr['box']);models=json.loads(row['models'])
   require(adapter.contains(q,box) and adapter.consensus(models,q)==cr['label'],'CROSS_SCOPE_H')
   proof=json.loads(cr['proof']);src=self.c.execute('SELECT * FROM paid WHERE id=?',(cr['source'],)).fetchone()
   require(src and adapter.verify_proof(proof,box,cr['label'],er['epoch'],revision,dg(models),src['receipt_sha']),'CROSS_BAD_PROOF_OR_PARENT')
   existing=self.c.execute('SELECT * FROM issues WHERE id=? AND domain=?',(id,d)).fetchone()
   if existing:
    require((existing['revision'],existing['epoch'],existing['coord'],existing['label'],existing['certificate'])==
            (revision,er['epoch'],js(q),cr['label'],cert),'CROSS_ID_CONFLICT')
    require(existing['status']=='PENDING','CROSS_ID_NOT_PENDING')
    return 'REUSED_PENDING'
   require(not self.c.execute('SELECT 1 FROM paid WHERE domain=? AND coord=?',(d,js(q))).fetchone(),'CROSS_ALREADY_PAID')
   self.c.execute('INSERT INTO issues VALUES(?,?,?,?,?,?,?,?)',(id,d,revision,er['epoch'],js(q),cr['label'],cert,'PENDING'))
   event(self.c,d,'CROSS_PENDING',{'id':id,'rev':revision,'cert':cert,'coord':q,'label':cr['label']})
   return 'CREATED'
  # The caller may own one transaction that also persists authorization, outbox,
  # and inbox state. Never commit the authorization separately from that intent.
  return fn() if self.c.in_transaction else txn(self.c,fn)
 def cross_deliver(self,adapter,id):
  def fn():
   r=self.c.execute('SELECT * FROM issues WHERE id=? AND domain=?',(id,'JOINT')).fetchone()
   require(r is not None,'CROSS_MISSING')
   if r['status']=='ACKED':return 'RECONCILED'
   require(r['status']=='PENDING','CROSS_CANCELLED')
   f=self.c.execute('SELECT * FROM family WHERE domain=? AND revision=?',('JOINT',r['revision'])).fetchone()
   c=self.c.execute('SELECT * FROM certificates WHERE id=?',(r['certificate'],)).fetchone()
   e=self.c.execute('SELECT * FROM epochs WHERE domain=?',('JOINT',)).fetchone()
   require(f and f['status']=='ACTIVE' and c and c['status']=='ACTIVE' and e and e['status']=='ACTIVE','CROSS_DELIVERY_FENCE')
   models=json.loads(f['models']);box=json.loads(c['box']);q=json.loads(r['coord'])
   src=self.c.execute('SELECT * FROM paid WHERE id=?',(c['source'],)).fetchone()
   require(src and adapter.verify_proof(json.loads(c['proof']),box,r['label'],e['epoch'],r['revision'],dg(models),src['receipt_sha']) and adapter.consensus(models,q)==r['label'],'CROSS_DELIVERY_DEPENDENCY')
   receipt=dg({'id':id,'domain':'JOINT','revision':r['revision'],'epoch':r['epoch'],'label':r['label'],'coord':q,'cert':r['certificate']})
   self.c.execute('INSERT INTO receiver VALUES(?,?,?,?)',(id,'JOINT',r['label'],receipt))
   self.c.execute("UPDATE issues SET status='ACKED' WHERE id=?",(id,))
   event(self.c,'JOINT','DURABLE_ACK',{'id':id,'receipt_sha':receipt})
   return 'CREATED'
  return txn(self.c,fn)
 def revoke_parent(self,domain):
  require(domain in ('SQL','GRAPH'),'REVOKE_NON_PARENT')
  def fn():
   n=self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain=? AND status='ACTIVE'",(domain,)).rowcount
   self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'")
   self.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND status='PENDING'")
   event(self.c,domain,'TRUST_PARENT_REVOKED',{'domain':domain,'certificates':n})
   event(self.c,'JOINT','CASCADE_OFF',{'parent':domain,'pending_cancelled':True})
  txn(self.c,fn)
