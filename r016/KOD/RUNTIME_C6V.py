"""Evidence-bound multi-H clarification, with transactional unsent cancellation."""
import json
from KERNEL_C6D import require,js,dg,event,txn
from RUNTIME_C6L import get,put,record
from LANGUAGE_C6T import fit,agreement
from CONTROLLER_C6L import delta

def schema(c):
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

def plan_dispute(c,request_id):
 rev=get(c,'revision');family=c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(rev,)).fetchone();request=c.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone()
 require(family and request and request['state']=='FALLBACK','V_DISPUTE_PLAN_STATE')
 models=json.loads(family[0]);require(len(models)>1 and agreement(models,json.loads(request['coord'])) is None,'V_DISPUTE_PLAN_DISAGREEMENT')
 expected=(request_id,request_id+':FALLBACK',rev,dg(models),'PLANNED');existing=c.execute('SELECT * FROM v_disputes WHERE request_id=?',(request_id,)).fetchone()
 if existing:require(tuple(existing)==expected,'V_DISPUTE_PLAN_CONFLICT')
 else:
  def save():
   c.execute('INSERT INTO v_disputes VALUES(?,?,?,?,?)',expected);event(c,'JOINT','V_DISPUTE_PLANNED',{'request_id':request_id,'paid_id':expected[1],'revision':rev,'h_sha':dg(models)})
  txn(c,save)

def clarify(c,request_id,paid_id):
 def apply():
  rev=get(c,'revision');family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()
  require(get(c,'mode')=='READY' and family and family['status']=='ACTIVE','V_CLARIFY_INACTIVE')
  before=json.loads(family['models']);paid=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(paid_id,)).fetchone();request=c.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone()
  plan=c.execute('SELECT * FROM v_disputes WHERE request_id=?',(request_id,)).fetchone();require(plan and tuple(plan)==(request_id,paid_id,rev,dg(before),'PLANNED'),'V_CLARIFY_DURABLE_PLAN')
  require(paid and request and request['state']=='DONE' and paid['coord']==request['coord'] and paid['mode']=='PAID_FALLBACK','V_CLARIFY_PHYSICAL_FALLBACK')
  require(json.loads(request['result'])=={'mode':'PHYSICAL_FALLBACK','label':paid['label'],'physical_id':paid_id} and paid['receipt_sha']==dg(json.loads(paid['receipt'])),'V_CLARIFY_RETURN_BIND')
  q=json.loads(paid['coord']);require(len(before)>=2 and agreement(before,q) is None,'V_CLARIFY_REQUIRES_DISAGREEMENT')
  after=fit(before,[(q,paid['label'])]);require(0<len(after)<len(before),'V_CLARIFY_STRICT_ELIMINATION')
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
  fields=delta(source['coord'],q);job='REPAIR:'+str(len(previous)+1)
  data={'tag':job,'request':request_id,'resume_state':'DONE','e2':q,'e2_id':paid_id,'e2_label':paid['label'],'old_revision':rev,'reference':get(c,'reference'),'source_trials':0,'evidence':evidence,'models':after,'model_counts':[len(before),len(after)],'source':source,'remaining':[],'delta_fields':fields,'total_nonempty':2**len(fields)-1,'subset_budget_exhaustive':True,'validations':{},'probes':0,'v_clarification':True}
  c.execute('INSERT INTO l_repairs VALUES(?,?,?)',(job,'VALIDATE',js(data)))
  c.execute('INSERT INTO v_clarifications VALUES(?,?,?,?,?,?,?)',(job,request_id,paid_id,rev,js(before),js(after),seq))
  c.execute("UPDATE v_disputes SET state='APPLIED' WHERE request_id=?",(request_id,))
  put(c,'mode','REPAIR');put(c,'job',job)
  event(c,'JOINT','V_PAID_DISAGREEMENT_REDUCED',{'job':job,'paid_id':paid_id,'before_h_sha':dg(before),'after_h_sha':dg(after),'before_count':len(before),'after_count':len(after)})
  return job
 return txn(c,apply)
