"""Runtime-independent kernel tests. Fresh SQLite each run, no network.
The two actual physical origins and independent audit are separate tests.
"""
from __future__ import annotations
import argparse,json,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import Kernel,js,dg,conn

class Fake:
 def __init__(self,domain='GRAPH'):
  self.domain=domain;self.epoch='EPOCH_'+domain;self.source_sha='a'*64
 def physical(self,id,q,mode,source):
  label='ALLOW' if q['a']>=5 else 'DENY'
  return label,{'id':id,'coord':q,'label':label,'epoch':self.epoch}
 def predict(self,h,q):return 'ALLOW' if q['a']>=h['t'] else 'DENY'
 def consensus(self,hs,q):
  v={self.predict(h,q) for h in hs};return next(iter(v)) if len(v)==1 else None
 def box_points(self,b):return ({'a':x} for x in range(b['a'][0],b['a'][1]+1))
 def contains(self,q,b):return set(q)=={'a'} and b['a'][0]<=q['a']<=b['a'][1]
 def make_proof(self,b,label,ep,rev,hs,anchor):
  if any(('ALLOW' if q['a']>=5 else 'DENY')!=label for q in self.box_points(b)):raise ValueError('NOT_PROVED')
  return {'box':b,'label':label,'ep':ep,'rev':rev,'h':hs,'anchor':anchor}
 def verify_proof(self,p,b,label,ep,rev,hs,anchor):
  try:return p==self.make_proof(b,label,ep,rev,hs,anchor)
  except ValueError:return False

def run():
 tests=[]
 def yes(name,condition):
  if not condition:raise AssertionError('SELFTEST_C6D_'+name)
  tests.append(name)
 def denied(name,fn):
  try:fn()
  except (AssertionError,sqlite3.IntegrityError,ValueError):tests.append(name)
  else:raise AssertionError('SELFTEST_C6D_NO_REFUSAL_'+name)
 with tempfile.TemporaryDirectory(prefix='P1_C6D_SELFTEST_') as tmp:
  k=Kernel(Path(tmp)/'db.sqlite');a=Fake();b=Fake('SQL')
  try:
   k.epoch('GRAPH',a.epoch,a.source_sha);k.epoch('SQL',b.epoch,b.source_sha)
   yes('TWO_DOMAINS',k.c.execute('SELECT count(*) FROM epochs').fetchone()[0]==2)
   denied('DUPLICATE_DOMAIN',lambda:k.epoch('GRAPH',a.epoch,a.source_sha))
   k.paid(a,'G:A',{'a':6});k.paid(a,'G:B',{'a':4});k.paid(b,'S:A',{'a':6})
   yes('GRAPH_PAID_ALLOW',k.c.execute('SELECT label FROM paid WHERE id=?',('G:A',)).fetchone()[0]=='ALLOW')
   yes('GRAPH_PAID_DENY',k.c.execute('SELECT label FROM paid WHERE id=?',('G:B',)).fetchone()[0]=='DENY')
   yes('SQL_ISOLATED',k.c.execute('SELECT domain FROM paid WHERE id=?',('S:A',)).fetchone()[0]=='SQL')
   h=[{'id':'true','t':5}]
   denied('EMPTY_FAMILY',lambda:k.publish(a,1,[],['G:A']))
   denied('UNPAID_EVIDENCE',lambda:k.publish(a,1,h,['X:NONPAID']))
   denied('FOREIGN_EVIDENCE',lambda:k.publish(a,1,h,['S:A']))
   denied('WRONG_MODEL',lambda:k.publish(a,1,[{'id':'bad','t':7}],['G:A']))
   k.publish(a,1,h,['G:A','G:B'])
   yes('REV1_ACTIVE',k.c.execute('SELECT status FROM family WHERE domain=? AND revision=1',('GRAPH',)).fetchone()[0]=='ACTIVE')
   denied('DUPLICATE_ROOT',lambda:k.publish(a,1,h,['G:A']))
   denied('STALE_PARENT',lambda:k.publish(a,2,h,['G:A'],parent=5))
   ca=k.certify(a,1,{'a':[5,8]},'ALLOW','G:A')
   denied('UNPROVED_BOX',lambda:k.certify(a,1,{'a':[4,8]},'ALLOW','G:A'))
   denied('NO_PAID_ANCHOR',lambda:k.certify(a,1,{'a':[5,8]},'ALLOW','G:B'))
   denied('OUTSIDE_CERT_SCOPE',lambda:k.issue(a,'G:OUT',{'a':4},1,ca))
   denied('PAID_EXACT_NOT_NEW',lambda:k.issue(a,'G:EXACT',{'a':6},1,ca))
   k.issue(a,'G:ALLOW',{'a':7},1,ca)
   yes('ISSUE_PENDING',k.c.execute('SELECT status FROM issues WHERE id=?',('G:ALLOW',)).fetchone()[0]=='PENDING')
   denied('DUPLICATE_ISSUE',lambda:k.issue(a,'G:ALLOW',{'a':8},1,ca))
   yes('DELIVERY_CREATED',k.deliver('G:ALLOW')=='CREATED')
   yes('DELIVERY_IDEMPOTENT',k.deliver('G:ALLOW')=='RECONCILED')
   yes('RECEIVER_ONCE',k.c.execute('SELECT count(*) FROM receiver').fetchone()[0]==1)
   k.issue(a,'G:PENDING',{'a':8},1,ca)
   k.publish(a,2,h,['G:A','G:B'],parent=1)
   yes('PARENT_REVOKED',k.c.execute('SELECT status FROM family WHERE domain=? AND revision=1',('GRAPH',)).fetchone()[0]=='OFF')
   yes('CERT_REVOKED',k.c.execute('SELECT status FROM certificates WHERE id=?',(ca,)).fetchone()[0]=='REVOKED')
   yes('PENDING_CANCELLED',k.c.execute('SELECT status FROM issues WHERE id=?',('G:PENDING',)).fetchone()[0]=='CANCELLED')
   denied('DELIVER_CANCELLED',lambda:k.deliver('G:PENDING'))
   denied('ISSUE_STALE_REVISION',lambda:k.issue(a,'G:STALE',{'a':8},1,ca))
   denied('CERT_ANCHOR_OTHER_DOMAIN',lambda:k.certify(b,1,{'a':[5,8]},'ALLOW','G:A'))
   yes('GRAPH_DELIVERED_NOT_REVOKED',k.c.execute('SELECT status FROM issues WHERE id=?',('G:ALLOW',)).fetchone()[0]=='ACKED')
   k.shutdown()
   yes('EPOCHS_OFF',k.c.execute('SELECT count(*) FROM epochs WHERE status=?',('OFF',)).fetchone()[0]==2)
   denied('PAID_AFTER_OFF',lambda:k.paid(a,'G:AFTER',{'a':6}))
   denied('PUBLISH_AFTER_OFF',lambda:k.publish(a,3,h,['G:A'],parent=2))
   denied('CERTIFY_AFTER_OFF',lambda:k.certify(a,2,{'a':[5,8]},'ALLOW','G:A'))
   denied('DELIVER_AFTER_OFF',lambda:k.deliver('G:PENDING'))
   yes('EVENTS_HASHED',len(list(k.c.execute('SELECT digest FROM events')))>10)
   yes('TOTAL_AT_LEAST_28',len(tests)>=28)
  finally:k.close()
 print(js({'status':'PASS_SELFTEST_C6D','count':len(tests),'cases':tests}),flush=True)
 return {'status':'PASS_SELFTEST_C6D','count':len(tests),'cases':tests}
if __name__=='__main__':run()
