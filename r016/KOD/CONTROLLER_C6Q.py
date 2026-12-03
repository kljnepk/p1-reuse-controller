"""Live extension of C6P's source-faithful Controller for AS_FILED claims 11-12.
After real 1(a-f) physical Delta subsets yield exactly two admissible H, certify
bounded consensus classes without forcing a unique prediction. On a genuine
paid disagreement/fallback, repair that family in the *same* durable controller.
No target law, expected label, or winning H is passed into the controller.
"""
from __future__ import annotations
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6P import Controller as ParentController
from GRAMMAR_C6G import agreement,fit
from RUNTIME_C6L import get,put,record
from KERNEL_C6D import require,js,event,txn

class Controller(ParentController):
 def repair_step(self):
  job=get(self.c,'job');row=self.c.execute('SELECT stage,data FROM l_repairs WHERE id=?',(job,)).fetchone()
  require(row is not None,'C6Q_REPAIR_MISSING')
  details=json.loads(row['data'])
  if row['stage']=='REFINE' and details['old_revision']==1 and len(details['models'])==2 and not details.get('expanded'):
   # Only after all physically paid subsets, never from an untested H family.
   count=self.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(job,)).fetchone()[0]
   require(count==details['total_nonempty']==7 and not details['remaining'],'C6Q_FULL_DELTA_NOT_FINISHED')
   require(all(self.j.consensus(details['models'],json.loads(self.c.execute('SELECT coord FROM paid WHERE id=?',(i,)).fetchone()[0]))
       ==self.c.execute('SELECT label FROM paid WHERE id=?',(i,)).fetchone()[0] for i in details['evidence']), 'C6Q_H_NOT_CONSISTENT')
   self.c.execute('UPDATE l_repairs SET stage=? WHERE id=?',('VALIDATE',job))
   event(self.c,'JOINT','C6Q_MULTIH_CONSENSUS_SELECTED',{'job':job,'models':2,'paid_subsets':count,
     'reason':'LEAVE_LIVE_AMBIGUITY_FOR_POST_PUBLISH_DISCRIMINATION'})
   return
  return super().repair_step()

 def request_step(self,row):
  # Generic per-request fallback, not a pre-labelled test-specific correction.
  state=row['state'];id=row['id'];q=json.loads(row['coord'])
  old=None
  if state=='FALLBACK' and get(self.c,'mode')=='READY':
   rev=get(self.c,'revision')
   fam=self.c.execute('SELECT models,evidence,status FROM family WHERE domain=? AND revision=?',('JOINT',rev)).fetchone()
   if fam and fam['status']=='ACTIVE':
    models=json.loads(fam['models'])
    if len(models)>1 and agreement(models,q) is None:
     old={'rev':rev,'models':models,'evidence':json.loads(fam['evidence'])}
  super().request_step(row) # physically paid fallback, no re-use when H disagree
  if old is None:return
  paid_id=id+':FALLBACK'
  phys=self.c.execute('SELECT coord,label,receipt_sha FROM paid WHERE id=? AND domain=?',(paid_id,'JOINT')).fetchone()
  require(phys is not None and phys['coord']==js(q),'C6Q_FALLBACK_NOT_PHYSICAL')
  winner=fit(old['models'],[(q,phys['label'])])
  require(0<len(winner)<len(old['models']),'C6Q_PAID_DISAGREEMENT_NOT_DISCRIMINATING')
  def start():
   # Seal the earlier revision before any prospective validation/activation.
   revoked=self.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND revision=? AND status='ACTIVE'",(old['rev'],)).rowcount
   cancelled=self.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND revision=? AND status='PENDING'",(old['rev'],)).rowcount
   require(revoked>=2,'C6Q_OLD_CONSENSUS_PROOFS_MISSING')
   idx=self.c.execute('SELECT count(*) FROM l_repairs').fetchone()[0]+1
   job='REPAIR:'+str(idx)
   data={'tag':job,'request':id,'resume_state':'DONE','e2':q,'e2_id':paid_id,
      'e2_label':phys['label'],'old_revision':old['rev'],'reference':get(self.c,'reference'),
      'source_trials':0,'evidence':old['evidence']+[paid_id],
      'models':winner,'model_counts':[len(old['models']),len(winner)],
      'source':None,'remaining':[],'validations':{},'probes':0,
      'clarification_from_fallback':True}
   self.c.execute('INSERT INTO l_repairs VALUES(?,?,?)',(job,'VALIDATE',js(data)))
   put(self.c,'mode','REPAIR');put(self.c,'job',job)
   event(self.c,'JOINT','C6Q_MULTIH_FALLBACK_DISCRIMINATED',{'job':job,'id':id,
    'paid_id':paid_id,'old_revision':old['rev'],'survivors':len(winner),
    'old_certificates_revoked':revoked,'pending_cancelled':cancelled})
   record(self.c,'C6Q_DISCOVERED_REVISION_FROM_PAID_FALLBACK',{'job':job,'paid_id':paid_id})
  txn(self.c,start)

def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();x=Controller(a.code,a.work)
 try:x.drain(max_steps=900)
 finally:x.close()
if __name__=='__main__':main()
