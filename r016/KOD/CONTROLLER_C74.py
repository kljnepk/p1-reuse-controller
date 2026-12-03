"""P1 continuous controller: avoid repeated grid calls after H narrows.
Source discovery, synthesis, fresh anchors, routing, canaries, postchecks,
late correction and durable effects retain C73 behavior.
"""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C73 import Controller as Parent
import REPAIR_SCOPE_R009 as scope
import AUTHORITY_R010 as authority
from RUNTIME_C74 import Adapter
from RUNTIME_C71 import call
from EVIDENCE_C74 import schema,physical,context_of,reuse_body,reused
from KERNEL_C6D import require,js,dg,sha,event,txn
from RUNTIME_C6L import get,put
class Controller(Parent):
 def __init__(self,code,work,fault=None):
  super().__init__(code,work,fault)
  try:
   schema(self.c);binding={n:sha((self.code/n).read_bytes()) for n in ('CONTROLLER_C74.py','RUNTIME_C74.py','EVIDENCE_C74.py')};old=self.c.execute('SELECT * FROM c74_binding WHERE id=1').fetchone()
   if old:require(old['body']==js(binding) and old['digest']==dg(binding),'74_RESTART_CODE')
   else:self.c.execute('INSERT INTO c74_binding VALUES(1,?,?)',(js(binding),dg(binding)));event(self.c,'JOINT','74_GRID_REUSE_BOUND',binding)
   self.j=Adapter(self.code,self.work,self.k,self.spec);self.sc=self.j.schema;self.checked_context={}
   self.c.execute('INSERT INTO c74_boots VALUES(?,?,?)',(os.getpid(),'OPEN',binding['CONTROLLER_C74.py']))
  except BaseException:
   self.guard_active=False;sys.setprofile(None);self.k.close();self.owner.close();raise
 def close(self):
  self.c.execute("UPDATE c74_boots SET state='CLOSED' WHERE pid=?",(os.getpid(),));super().close()
 def context_gate(self,job,stage,data):
  key=(job,stage)
  if key in self.checked_context:return self.checked_context[key]
  statuses={r:call(self.j.ready[r],'/status',{'c74_context':job+'/'+str(os.getpid())+'/'+stage}) for r in ('A','B','TARGET')}
  original=self.j.original();p,raw,body=physical(self.c,original['id']);expected=context_of(raw,body)
  def record():
   seq=event(self.c,'JOINT','74_VALIDATION_CONTEXT',{'job':job,'stage':stage,'boot':os.getpid(),'body':statuses,'matches_source':statuses==expected})
   cur=self.c.execute('INSERT INTO c74_context(job,boot,stage,body,digest,event_seq) VALUES(?,?,?,?,?,?)',(job,os.getpid(),stage,js(statuses),dg(statuses),seq));return cur.lastrowid
  ident=txn(self.c,record)
  if statuses!=expected:
   def stop():
    require(not self.c.execute("SELECT 1 FROM l_outbox WHERE state IN ('INTENT','SENDING','REMOTE')").fetchone(),'74_CONTEXT_REQUIRES_RECONCILIATION')
    self.c.execute("UPDATE family SET status='OFF' WHERE domain='JOINT'");self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT'")
    data['off_reason']='VALIDATION_CONTEXT_CHANGED';self.c.execute("UPDATE l_repairs SET stage='OFF_CONTEXT',data=? WHERE id=?",(js(data),job));put(self.c,'mode','SAFE_FALLBACK')
    self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',('DONE' if data['resume_state']=='DONE' else 'FALLBACK',data['request']))
    event(self.c,'JOINT','74_CONTEXT_REUSE_REFUSED',{'job':job,'context_id':ident,'h_sha':dg(data['models']),'models_retained':len(data['models'])})
   txn(self.c,stop);return None
  self.checked_context[key]=ident;return ident
 def certificate_region(self,job,data,lab):
  paired=scope.paired(self.c,job,self.sc,data)
  return authority.region(self.sc,data,lab,paired)
 def request_step(self,row):
  if row['state']=='READY' and authority.legacy_certificates(self.c,get(self.c,'revision')):
   self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['id'],))
   return
  super().request_step(row)
 def send_outbox(self,row):
  if row['state']=='INTENT' and authority.legacy_certificates(self.c,row['revision']):
   def cancel():
    item=self.c.execute('SELECT * FROM issues WHERE id=?',(row['id'],)).fetchone()
    require(item and item['status']=='PENDING' and not self.c.execute('SELECT 1 FROM u_dispatch WHERE id=?',(row['id'],)).fetchone(),'R009_CANCEL_ONLY_UNSENT')
    seq=event(self.c,'JOINT','R010_UNSENT_PREVIOUS_AUTHORITY',{'id':row['id'],'revision':row['revision']})
    self.c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',(row['id'],row['request_id'],row['revision'],dg(json.loads(row['payload'])),row['source_id'],seq))
    self.c.execute("UPDATE issues SET status='CANCELLED' WHERE id=?",(row['id'],))
    self.c.execute("UPDATE l_outbox SET state='CANCELLED' WHERE id=?",(row['id'],))
    self.c.execute("UPDATE l_inbox SET state='FALLBACK' WHERE id=?",(row['request_id'],))
   txn(self.c,cancel)
   return
  super().send_outbox(row)
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(job,)).fetchone();data=json.loads(row['data']);stage=row['stage']
  if stage not in ('VALIDATE','PUBLISH','CERTIFY'):return super().repair_step()
  context_id=self.context_gate(job,stage,data)
  if context_id is None:return
  if stage in ('PUBLISH','CERTIFY'):
   reason = None
   if not scope.is_relational(data['models']):
    reason = 'R010_RELATION_REQUIRES_TWO_FIELDS'
   elif stage=='CERTIFY' and authority.legacy_certificates(self.c,data['revision']):
    reason = 'R010_PARTIALLY_CERTIFIED_PREVIOUS_REVISION'
   if reason:
    data['off_reason']=reason
    self.c.execute("UPDATE l_repairs SET stage='OFF',data=? WHERE id=?",(js(data),job))
    return
   return super().repair_step()
  hs=data['models'];require(hs,'74_NO_VACUOUS_VALIDATION');carried=list(self.c.execute('SELECT coord FROM c74_reused_checks WHERE job=?',(job,)))
  done={r[0] for r in self.c.execute('SELECT coord FROM u_checks WHERE job=?',(job,))};require(not done&{r['coord'] for r in carried},'74_DUPLICATE_COVERAGE');done|={r['coord'] for r in carried}
  both=scope.paired(self.c,job,self.sc,data)
  if both and scope.next_side(self,job,row,data):
   return
  points=scope.grid(self.sc,data,both);q=next((q for q in points if self.sc.consensus(hs,q) is not None and js(q) not in done),None)
  def save(next_stage):
   self.c.execute('UPDATE l_repairs SET stage=?,data=? WHERE id=?',(next_stage,js(data),job));event(self.c,'JOINT','74_REPAIR_STEP',{'job':job,'from':stage,'to':next_stage,'h_sha':dg(data['models'])})
  if q is not None:
   if data['old_revision']>1 and not both:
    for check in self.c.execute("SELECT u.* FROM u_checks u JOIN l_repairs j ON j.id=u.job WHERE u.coord=? AND j.stage='DONE' ORDER BY u.rowid",(js(q),)).fetchall():
     # Only existing, inherited observations qualify; a corrupt candidate is
     # rejected by the gate rather than silently treated as trusted cache data.
     if check['id'] not in data['evidence']:continue
     b=reuse_body(self.c,self.sc,job,data,check,context_id)
     def commit_reuse():
      self.c.execute('INSERT INTO c74_reused_checks VALUES(?,?,?,?)',(job,js(q),js(b),dg(b)));event(self.c,'JOINT','74_GRID_EVIDENCE_REUSED',{'job':job,'coord':q,'record_sha':dg(b),'paid_id':b['paid_id']});save('VALIDATE')
     txn(self.c,commit_reuse);self.pause('REUSED_GRID_DURABLE',{'job':job,'paid_id':b['paid_id']});return
   expected=self.sc.consensus(hs,q);ident=job+'/GRID/'+str(len(done));y=self.paid(ident,q,'PROSPECTIVE_GRID_VALIDATION');after=[h for h in hs if self.sc.hypothesis(h,q)==y]
   def commit_fresh():
    self.c.execute('INSERT INTO u_checks VALUES(?,?,?,?,?,?,?)',(ident,job,js(q),expected,y,js(hs),js(after)));data['evidence'].append(ident);data['models']=after
    if y!=expected:data['validations']={}
    if not after:data['off_reason']='EMPTY_SURVIVING_H_DURING_VALIDATION'
    save('VALIDATE' if after else 'OFF')
   txn(self.c,commit_fresh);return
  wanted=next((y for y in ('ALLOW','DENY') if y not in data['validations']),None)
  if wanted:
   q=next((q for q in points if self.sc.consensus(hs,q)==wanted),None)
   if q is None:data['off_reason']='NO_TWO_LABEL_VALIDATION_ANCHORS';save('OFF');return
   ident=job+'/VALIDATE/'+wanted;y=self.paid(ident,q,'PROSPECTIVE_VALIDATION');require(y==wanted,'74_FRESH_ANCHOR');data['evidence'].append(ident);data['validations'][wanted]={'id':ident,'coord':q};save('VALIDATE');return
  if not scope.is_relational(hs):
   data['off_reason']='R010_RELATION_REQUIRES_TWO_FIELDS'
   save('OFF')
   return
  save('PUBLISH')
def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
if __name__=='__main__':main()
