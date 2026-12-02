"""Test pure invariants without physical HTTP. Live runs are audited separately."""
import sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CORE_C6C import *
from AUDIT_C6C import independent,candidate,choose as independent_choose

def check():
 passed=[]
 def ck(tag,ok):
  if not ok:raise AssertionError('SELFTEST_C6C_'+tag)
  passed.append(tag)
 E1={'stock':14,'reserved':3,'locked':1,'requested':7};E2={**E1,'locked':6}
 ck('E1_ALLOW',truth(E1)=='ALLOW');ck('E2_DENY',truth(E2)=='DENY')
 ck('OLD_SIGNATURE_COLLISION',old(E1)==old(E2)=='ALLOW')
 ck('E2_WITHIN_G1',g1(E2));ck('BOUNDARY_INVALID',not g1({**E2,'stock':8}))
 ck('NON_BOOL_INTEGER',not g1({**E2,'locked':True}))
 obs=[(E1,'ALLOW'),(E2,'DENY')];ck('H_CONTRAST_REMOVES_OLD',all(h['a']!=0 for h in candidates(obs)))
 ck('NO_EMPTY_CONSENSUS',consensus([],E1) is None)
 cp3={**E1,'requested':9};cp2={**E1,'locked':5}
 for v in (cp3,cp2):obs.append((v,truth(v)))
 models=candidates(obs);ck('POST_CP_SEVEN',len(models)==7)
 for i in range(3):
  q=choose(models,obs);ck('PROBE_'+str(i),q is not None and independent_choose(models,obs)==q)
  obs.append((q,truth(q)));models=candidates(obs)
  if i==1:ck('TWO_H_REMAIN',len(models)==2)
  if i==2:ck('ONE_H_REMAINS',len(models)==1 and models[0]['id']=='linear_1_0')
 ck('INDEPENDENT_CANDIDATES',models==candidate(obs))
 allow={'stock':[14,16],'reserved':[1,2],'locked':[0,1],'requested':[4,6]}
 deny={'stock':[10,11],'reserved':[3,4],'locked':[5,6],'requested':[7,9]}
 p1=proof(allow,'ALLOW','abcd','epoch',1);p2=proof(deny,'DENY','abcd','epoch',2)
 ck('ALLOW_PROOF_VALID',verify_proof(p1,'abcd','epoch',1))
 ck('DENY_PROOF_VALID',verify_proof(p2,'abcd','epoch',2))
 ck('STALE_EPOCH_REJECTED',not verify_proof(p1,'abcd','epoch2',1))
 ck('STALE_REVISION_REJECTED',not verify_proof(p2,'abcd','epoch',1))
 ck('WRONG_CODE_REJECTED',not verify_proof(p1,'ffff','epoch',1))
 ck('PROOF_NO_G1_WIDEN',all(g1(q) for q in domain() if contained(q,allow)))
 bad={**allow,'requested':[5,9],'locked':[0,8]}
 try:proof(bad,'ALLOW','abcd','epoch',1)
 except AssertionError:passed.append('FALSE_CERTIFICATE_REFUSED')
 else:raise AssertionError('FALSE_CERTIFICATE_ACCEPTED')
 ck('DOMAIN_NONEMPTY',sum(1 for _ in domain())>100)
 ck('NONEXACT_HAS_DISTINCT_Q',E1!=dict(stock=15,reserved=2,locked=1,requested=5))
 ck('CP2_MUTATION_CHANGES_PREPARED',{k:cp2[k] for k in ('stock','reserved','locked')}!={k:E1[k] for k in ('stock','reserved','locked')})
 ck('CP3_REQUEST_ONLY',{k:cp3[k] for k in ('stock','reserved','locked')}=={k:E1[k] for k in ('stock','reserved','locked')})
 print(json.dumps({'status':'PASS_SELFTEST_C6C','count':len(passed),'cases':passed},sort_keys=True));return passed
if __name__=='__main__':check()
