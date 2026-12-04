"""Schema-native physical bridge and observation authority for the shared kernel."""
import hashlib,hmac,http.client,json,secrets
from pathlib import Path
from KERNEL_C6D import require,js,dg,sha,event,txn
from RUNTIME_C6L import get,put
from SCHEMA_C70 import Schema,clone
from RELATIONS_C6Z import value,g1_ok
class NoCheckpoint(RuntimeError):pass

class StaleReplayPlan(RuntimeError):
 def __init__(self, body, reply):
  self.ident=body['id']
  self.call_sha=dg(body)
  self.reply=reply
  super().__init__('R005_STALE_REPLAY_PLAN')

def request_binding(ready,path,body,nonce):
 return {'method':'POST','path':path,'body':body,'role':ready['role'],'epoch':ready['epoch'],'nonce':nonce}

def dispatch_binding(ready,body):
 return {'method':'POST','path':'/commit','body':body,'role':ready['role'],'epoch':ready['epoch'],'outcome':'COMMITTED'}

def _controller_material(ready):
 key=ready.get('_controller_key');dispatch=ready.get('_dispatch_key')
 if key is None and ready.get('controller_auth'):
  auth=json.loads(Path(ready['controller_auth']).read_text())
  key=auth['controller_keys'][ready['role']];dispatch=auth.get('dispatch_key')
 return key,dispatch

def auth_headers(ready,path,body):
 headers={'Content-Type':'application/json'}
 if path not in ('/origin','/commit') or not (ready.get('_controller_key') or ready.get('controller_auth')):
  return headers
 key,dispatch=_controller_material(ready);nonce=secrets.token_hex(24)
 require(type(key) is str and len(key)==64,'R014_CONTROLLER_CREDENTIAL')
 headers.update({'X-P1-Controller-Nonce':nonce,'X-P1-Controller-MAC':hmac.new(
     key.encode(),js(request_binding(ready,path,body,nonce)).encode(),hashlib.sha256).hexdigest()})
 if path=='/commit':
  require(type(dispatch) is str and len(dispatch)==64,'R014_DISPATCH_CREDENTIAL')
  headers['X-P1-Dispatch-MAC']=hmac.new(dispatch.encode(),js(dispatch_binding(ready,body)).encode(),hashlib.sha256).hexdigest()
 return headers


def call(ready,path,body):
 c=http.client.HTTPConnection('127.0.0.1',ready['port'],timeout=20)
 try:
  c.request('POST',path,js(body).encode(),auth_headers(ready,path,body))
  r=c.getresponse();reply=json.loads(r.read())
  if r.status==409 and path=='/origin' and 'checkpoint' in body and reply in (
      {'error':'KERNEL_C6D_70_CHECKPOINT_VERSION_CONTEXT'},
      {'error':'KERNEL_C6D_R005_FRESH_B_CONTEXT'}):
   raise StaleReplayPlan(body,reply)
  require(r.status==200,'70_HTTP_'+str(r.status)+'_'+str(reply));return reply
 finally:c.close()
def current(work):return {r:call(json.loads((Path(work)/('LIVE_'+r)/'READY.json').read_text()),'/status',{}) for r in ('A','B')}
def choose_checkpoint(saved,schema,status,updates):
 candidates=[]
 for cp in saved:
  b=cp['body'];require(dg(b)==cp['digest'] and b['schema_sha']==schema.digest,'70_CHECKPOINT_HASH_SCHEMA')
  if b['context']==schema.spec['context'] and set(updates)<=set(b['mutable']) and all(status[r]['version']==v and status[r]['epoch']==b['epochs'][r] and status[r]['context']==b['context'] for r,v in b['versions'].items()):candidates.append(cp)
 if not candidates:raise NoCheckpoint('70_NO_LEGAL_ORIGINAL_CHECKPOINT')
 return max(candidates,key=lambda cp:cp['body']['stage'])

class ParentAuthority:
 def __init__(self,role,adapter):self.role=role;self.domain='PREP_'+role;self.owner=adapter;self.epoch=adapter.ready[role]['epoch'];self.schema=adapter.schema
 def physical(self,id,q,mode,source):
  rec=source;require(rec['coord']==q and rec['label']=='ALLOW' and rec['epoch']==self.epoch,'70_PREP_ANCHOR');return rec['label'],rec
 def predict(self,h,q):return 'ALLOW' if h=={'kind':'DECLARED_INPUT_SCHEMA','schema_sha':self.schema.digest} and self.schema.valid(q) else 'DENY'
 def consensus(self,hs,q):return 'ALLOW' if hs and all(self.predict(h,q)=='ALLOW' for h in hs) else None
 def contains(self,q,b):return self.schema.contains(q,b)
 def box_points(self,b):return self.schema.box_points(b)
 def make_proof(self,b,label,epoch,revision,hsha,anchor):
  require(epoch==self.epoch and label=='ALLOW' and all(self.schema.valid(q) for q in self.box_points(b)),'70_PARENT_PUBLIC_DOMAIN')
  return {'kind':'PUBLIC_PREPARATION_INPUT_CONTRACT','schema_sha':self.schema.digest,'role':self.role,'box':b,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,'anchor_sha':anchor}
 def verify_proof(self,*args):
  try:return args[0]==self.make_proof(*args[1:])
  except Exception:return False

class Adapter:
 domain='JOINT'
 def __init__(self,code,work,k,contract):
  self.code=Path(code);self.work=Path(work);self.k=k;self.schema=Schema(contract['schema']);self.contract=contract;self.ready={r:json.loads((self.work/('LIVE_'+r)/'READY.json').read_text()) for r in ('A','B','TARGET')};self.epoch=self.ready['TARGET']['epoch'];self.source_sha=sha((self.code/'SERVICE_C71.py').read_bytes());self.phase=1
  require(all(r['schema_sha']==self.schema.digest for r in self.ready.values()),'70_ATTACH_SCHEMA')
  protected=[r.get('controller_auth') for r in self.ready.values()]
  if any(protected):
   require(all(protected) and len(set(protected))==1,'R014_CONTROLLER_AUTH_PATH')
   auth=json.loads(Path(protected[0]).read_text())
   require(set(auth)=={'controller_keys','dispatch_key'} and set(auth['controller_keys'])==set(self.ready),'R014_CONTROLLER_AUTH_FILE')
   for role in self.ready:self.ready[role]['_controller_key']=auth['controller_keys'][role]
   self.ready['TARGET']['_dispatch_key']=auth['dispatch_key']
 def valid(self,q):return self.schema.valid(q)
 def predict(self,h,q):return self.schema.hypothesis(h,q)
 def consensus(self,hs,q):return self.schema.consensus(hs,q)
 def contains(self,q,b):return self.schema.contains(q,b)
 def box_points(self,b):return self.schema.box_points(b)
 def fresh_b_id(self,ident):return ident+'/B'
 def prepare(self,id,q,mode):
  c=self.k.c;existing=c.execute('SELECT body,digest FROM c70_calls WHERE id=?',(id,)).fetchone()
  if existing:
   body=json.loads(existing['body']);require(dg(body)==existing['digest'] and body['id']==id and body['coord']==q and body['mode']==mode,'70_CALL_PLAN_BIND')
   if body.get('checkpoint'):
    original=self.original();cp=next((v for v in original['checkpoints'] if v['body']['id']==body['checkpoint']['id']),None)
    require(cp and cp['digest']==body['checkpoint']['digest'] and self.schema.patch(cp['body']['request'],body['patch'])==q and self.schema.coherent(q,body['prepared']),'70_SAVED_REPLAY_BIND')
  else:
   body={'id':id,'coord':q,'mode':mode}
   if mode in ('DELTA_SUBSET','ACTIVE_CHECKPOINT'):
    original=self.original();updates={p:value(q,p) for p in self.schema.delta(original['coord'],q)};status=current(self.work);cp=choose_checkpoint(original['checkpoints'],self.schema,status,updates);b=cp['body']
    # Both request and prepared representations are changed in a trial copy.
    trial=clone(b);trial['request']=self.schema.patch(b['request'],updates);trial['prepared']=self.schema.prepared(q,('A',) if b['stage']==1 else ('A','B'))
    body.update(checkpoint={'id':b['id'],'digest':cp['digest']},patch=updates,prepared=self.schema.prepared(q))
    if b['stage']==1:body['fresh_b']=call(self.ready['B'],'/origin',{'id':self.fresh_b_id(id),'coord':q,'mode':mode,'prior_prepared':trial['prepared']})
    record={'id':id,'source':original['id'],'source_binding_sha':dg(original),'checkpoint':body['checkpoint'],'stage':b['stage'],'versions_checked':status,'patch':updates,'trial_state':trial,'coord':q}
    replay_record=record
   else:
    a=call(self.ready['A'],'/origin',{'id':id+'/A','coord':q,'mode':mode});b=call(self.ready['B'],'/origin',{'id':id+'/B','coord':q,'mode':mode,'prior_prepared':a['prepared']});body.update(upstream={'A':a,'B':b},prepared={**a['prepared'],**b['prepared']})
   def save():
    if mode in ('DELTA_SUBSET','ACTIVE_CHECKPOINT'):
     c.execute('INSERT INTO c70_replays VALUES(?,?,?)',(id,js(replay_record),dg(replay_record)));event(c,'JOINT','70_REPLAY_PLANNED',{'id':id,'record_sha':dg(replay_record),'stage':replay_record['stage']})
    c.execute('INSERT INTO c70_calls VALUES(?,?,?)',(id,js(body),dg(body)))
   txn(c,save)
  return body
 def physical(self,id,q,mode,source):
  body=self.prepare(id,q,mode)
  receipt=call(self.ready['TARGET'],'/origin',body)
  require(receipt['id']==id and receipt['coord']==q and receipt['epoch']==self.epoch and receipt['schema_sha']==self.schema.digest,'70_TARGET_RECEIPT')
  return receipt['label'],{'id':id,'coord':q,'label':receipt['label'],'epoch':self.epoch,'mode':mode,'join_receipt':receipt,'request_sha':dg(body),'source_sha':self.source_sha}
 def original(self):
  row=self.k.c.execute('SELECT body,digest FROM c70_original WHERE id=1').fetchone();require(row and dg(json.loads(row['body']))==row['digest'],'70_ORIGINAL_BINDING')
  b=json.loads(row['body']);paid=self.k.c.execute('SELECT * FROM paid WHERE id=?',(b['id'],)).fetchone()
  require(paid and paid['coord']==js(b['coord']) and paid['label']==b['label'] and paid['receipt_sha']==b['receipt_sha'] and json.loads(paid['receipt'])['join_receipt']['checkpoints']==b['checkpoints'],'70_ORIGINAL_PHYSICAL_SOURCE')
  for cp in b['checkpoints']:
   r=self.k.c.execute('SELECT details,source,stage FROM checkpoints WHERE id=?',(cp['body']['id'],)).fetchone();require(r and r['details']==js(cp) and r['source']==b['id'] and r['stage']==cp['body']['stage'],'70_ORIGINAL_CP_STORE')
  return b
 def lease_from_paid(self,k,id):return json.loads(k.c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone()[0])['join_receipt']['lease']
 def remote_commit(self,id,q,label,cert_sha,source_sha,lease):
  body={'id':id,'coord':q,'label':label,'cert_sha':cert_sha,'source_sha':source_sha,'lease':lease};return 200,call(self.ready['TARGET'],'/commit',body),None
 def parents(self):
  result=[]
  for role in ('A','B'):
   d='PREP_'+role;r=self.k.c.execute('SELECT * FROM certificates WHERE id=?',('C6D:'+d+':1:ALLOW',)).fetchone();e=self.k.c.execute('SELECT * FROM epochs WHERE domain=?',(d,)).fetchone();f=self.k.c.execute('SELECT * FROM family WHERE domain=? AND revision=1',(d,)).fetchone()
   require(r and e and f and r['status']=='ACTIVE' and f['status']=='ACTIVE' and e['status']=='ACTIVE' and e['epoch']==r['epoch']==self.ready[role]['epoch'],'70_PARENT_SCOPE_OFF')
   result.append({'domain':d,'epoch':e['epoch'],'certificate':r['id'],'proof_sha':dg(json.loads(r['proof']))})
  return result
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  c=self.k.c;parents=self.parents();family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(revision,)).fetchone();require(family and family['status']=='ACTIVE' and epoch==self.epoch,'70_PROOF_FAMILY')
  hs=json.loads(family['models']);evidence=json.loads(family['evidence']);require(hs and dg(hs)==hsha and evidence and len(set(evidence))==len(evidence),'70_PROOF_NONEMPTY')
  paid=[]
  for ident in evidence:
   r=c.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone();require(r and r['epoch']==epoch and r['receipt_sha']==dg(json.loads(r['receipt'])) and all(self.predict(h,json.loads(r['coord']))==r['label'] for h in hs),'70_PROOF_EVIDENCE');raw=json.loads(r['receipt']);require(raw['coord']==json.loads(r['coord']) and raw['label']==r['label'] and raw['join_receipt']['schema_sha']==self.schema.digest and raw['join_receipt']['phase']==1,'70_PROOF_CONTEXT');paid.append({'id':ident,'receipt_sha':r['receipt_sha']})
  jobs=[(r,json.loads(r['data'])) for r in c.execute('SELECT * FROM l_repairs')];jobs=[(r,b) for r,b in jobs if b.get('revision')==revision];require(len(jobs)==1,'70_PROOF_REPAIR');job,data=jobs[0]
  require(job['stage'] in ('CERTIFY','DONE') and data['models']==hs and data['evidence']==evidence,'70_PROOF_REPAIR_BIND')
  required={js(q) for q in self.schema.points(data['source']['coord'],True) if self.consensus(hs,q) is not None};checks=list(c.execute('SELECT * FROM u_checks WHERE job=?',(job['id'],)));require(required and required=={r['coord'] for r in checks},'70_PROOF_COMPLETE_GRID')
  for r in checks:
   p=c.execute('SELECT * FROM paid WHERE id=?',(r['id'],)).fetchone();require(p and p['mode']=='PROSPECTIVE_GRID_VALIDATION' and p['id'] in evidence and p['coord']==r['coord'] and p['label']==r['actual']==self.consensus(hs,json.loads(r['coord'])),'70_PROOF_GRID_BIND')
  require(set(data['validations'])=={'ALLOW','DENY'},'70_PROOF_ANCHORS')
  for lab,s in data['validations'].items():
   p=c.execute('SELECT * FROM paid WHERE id=?',(s['id'],)).fetchone();require(p and p['id'] in evidence and p['mode']=='PROSPECTIVE_VALIDATION' and p['label']==lab and p['coord']==js(s['coord']),'70_PROOF_VALIDATION_BIND')
  src=c.execute('SELECT * FROM paid WHERE id=?',(data['validations'][label]['id'],)).fetchone();require(src['receipt_sha']==anchor and self.contains(json.loads(src['coord']),box),'70_PROOF_ANCHOR_BIND')
  points=list(self.box_points(box));require(points and all(g1_ok(q,self.schema.g1) and self.consensus(hs,q)==label for q in points),'70_PROOF_UNANIMITY_G1')
  return {'kind':'SCHEMA_LIFECYCLE_CONSENSUS_OBSERVATION_AUTHORITY','schema_sha':self.schema.digest,'parent_bindings':parents,'phase':1,'epoch':epoch,'revision':revision,'box':box,'label':label,'h_sha':hsha,'anchor_sha':anchor,'evidence_sha':dg(paid),'grid_sha':dg([dict(r) for r in checks]),'points':len(points),'universal_equivalence_claim':False}
 def verify_proof(self,*args):
  try:return args[0]==self.make_proof(*args[1:])
  except Exception:return False

def lifecycle_schema(c):
 c.executescript('''
 CREATE TABLE IF NOT EXISTS v_policy(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS v_clarifications(job TEXT PRIMARY KEY,request_id TEXT NOT NULL,paid_id TEXT NOT NULL,old_revision INTEGER NOT NULL,before_h TEXT NOT NULL,after_h TEXT NOT NULL,event_seq INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS v_disputes(request_id TEXT PRIMARY KEY,paid_id TEXT NOT NULL UNIQUE,revision INTEGER NOT NULL,h_sha TEXT NOT NULL,state TEXT NOT NULL);
 ''')

def policy(c,mode):
 require(mode in ('ACTIVE','CONSENSUS'),'V_UNKNOWN_QUERY_POLICY')
 row=c.execute('SELECT mode FROM v_policy WHERE id=1').fetchone()
 if row:require(row['mode']==mode,'V_QUERY_POLICY_CHANGED')
 else:
  c.execute('INSERT INTO v_policy VALUES(1,?)',(mode,));event(c,'JOINT','V_QUERY_POLICY_BOUND',{'mode':mode})
 return mode

def plan_dispute(c,request_id,sc):
 rev=get(c,'revision');family=c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(rev,)).fetchone();request=c.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone()
 require(family and request and request['state']=='FALLBACK','V_DISPUTE_PLAN_STATE')
 models=json.loads(family[0]);require(len(models)>1 and sc.consensus(models,json.loads(request['coord'])) is None,'V_DISPUTE_PLAN_DISAGREEMENT')
 expected=(request_id,request_id+':FALLBACK',rev,dg(models),'PLANNED');existing=c.execute('SELECT * FROM v_disputes WHERE request_id=?',(request_id,)).fetchone()
 if existing:require(tuple(existing)==expected,'V_DISPUTE_PLAN_CONFLICT')
 else:
  def save():
   c.execute('INSERT INTO v_disputes VALUES(?,?,?,?,?)',expected);event(c,'JOINT','V_DISPUTE_PLANNED',{'request_id':request_id,'paid_id':expected[1],'revision':rev,'h_sha':dg(models)})
  txn(c,save)

def clarify(c,request_id,paid_id,sc):
 def apply():
  rev=get(c,'revision');family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()
  require(get(c,'mode')=='READY' and family and family['status']=='ACTIVE','V_CLARIFY_INACTIVE')
  before=json.loads(family['models']);paid=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(paid_id,)).fetchone();request=c.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone()
  plan=c.execute('SELECT * FROM v_disputes WHERE request_id=?',(request_id,)).fetchone();require(plan and tuple(plan)==(request_id,paid_id,rev,dg(before),'PLANNED'),'V_CLARIFY_DURABLE_PLAN')
  require(paid and request and request['state']=='DONE' and paid['coord']==request['coord'] and paid['mode']=='PAID_FALLBACK','V_CLARIFY_PHYSICAL_FALLBACK')
  require(json.loads(request['result'])=={'mode':'PHYSICAL_FALLBACK','label':paid['label'],'physical_id':paid_id} and paid['receipt_sha']==dg(json.loads(paid['receipt'])),'V_CLARIFY_RETURN_BIND')
  q=json.loads(paid['coord']);require(len(before)>=2 and sc.consensus(before,q) is None,'V_CLARIFY_REQUIRES_DISAGREEMENT')
  after=[h for h in before if sc.hypothesis(h,q)==paid['label']];require(0<len(after)<len(before),'V_CLARIFY_STRICT_ELIMINATION')
  evidence=json.loads(family['evidence'])+[paid_id]
  phases={json.loads(c.execute('SELECT receipt FROM paid WHERE id=?',(i,)).fetchone()[0])['join_receipt']['phase'] for i in evidence}
  require(len(phases)==1,'V_CLARIFY_CONTEXT_CHANGED')
  require(not c.execute("SELECT 1 FROM l_outbox WHERE state IN ('SENDING','REMOTE')").fetchone(),'V_CLARIFY_RECONCILE_FIRST')
  pending=list(c.execute("SELECT * FROM issues WHERE domain='JOINT' AND status='PENDING'"));intents=list(c.execute("SELECT * FROM l_outbox WHERE state='INTENT'"))
  require({r['id'] for r in pending}=={r['id'] for r in intents} and all(r['revision']==rev for r in pending+intents),'V_CLARIFY_PENDING_BIND')
  require(not any(c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(r['id'],)).fetchone() for r in intents),'V_CLARIFY_NEVER_SENT')
  certs=[r['id'] for r in c.execute("SELECT id FROM certificates WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(rev,))]
  require(certs,'V_CLARIFY_CERTIFICATES_MISSING')
  c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND revision=?",(rev,))
  seq=event(c,'JOINT','V_FAMILY_REVOKED',{'paid_id':paid_id,'old_revision':rev,'revoked':certs,'cancelled':[r['id'] for r in intents]})
  for row in intents:
   c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',(row['id'],row['request_id'],rev,dg(json.loads(row['payload'])),paid_id,seq))
   c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(row['id'],));c.execute("UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(row['id'],));c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['request_id'],))
  previous=[json.loads(r['data']) for r in c.execute('SELECT data FROM l_repairs')]
  source=next((d['source'] for d in reversed(previous) if d.get('revision')==rev and d.get('source')),None)
  require(source,'V_CLARIFY_ORIGINAL_REPAIR_SOURCE_MISSING')
  fields=sc.delta(source['coord'],q);job='REPAIR:'+str(len(previous)+1)
  data={'tag':job,'request':request_id,'resume_state':'DONE','e2':q,'e2_id':paid_id,'e2_label':paid['label'],'old_revision':rev,'reference':get(c,'reference'),'source_trials':0,'evidence':evidence,'models':after,'model_counts':[len(before),len(after)],'source':source,'remaining':[],'delta_fields':fields,'total_nonempty':0,'subset_budget_exhaustive':False,'validations':{},'probes':0,'v_clarification':True}
  c.execute('INSERT INTO l_repairs VALUES(?,?,?)',(job,'VALIDATE',js(data)))
  c.execute('INSERT INTO v_clarifications VALUES(?,?,?,?,?,?,?)',(job,request_id,paid_id,rev,js(before),js(after),seq))
  c.execute("UPDATE v_disputes SET state='APPLIED' WHERE request_id=?",(request_id,))
  put(c,'mode','REPAIR');put(c,'job',job)
  event(c,'JOINT','V_PAID_DISAGREEMENT_REDUCED',{'job':job,'paid_id':paid_id,'before_h_sha':dg(before),'after_h_sha':dg(after),'before_count':len(before),'after_count':len(after)})
  return job
 return txn(c,apply)
