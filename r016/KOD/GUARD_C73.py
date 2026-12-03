"""Equivalent C71 call guard with bounded process-local code classification.
No decision-result, hypothesis, receipt, or physical-answer cache is introduced.
Keys are code-object identity (not code-object equality); references prevent id reuse.
"""
from pathlib import Path
class CallGuard:
 def __init__(self,oracle_guard,capacity=8192):
  if type(capacity) is not int or capacity<0:raise ValueError('73_GUARD_CAPACITY')
  self.oracle_guard=oracle_guard;self.capacity=capacity;self.cache={};self.hits=0;self.misses=0;self.calls=0
 def __call__(self,frame,what,arg):
  if what!='call':return
  self.calls+=1;code=frame.f_code;key=id(code);entry=self.cache.get(key)
  if entry is not None and entry[0] is code:
   self.hits+=1;oracle,service70,service71=entry[1]
  else:
   self.misses+=1
   # The legacy oracle uses the slash basename; C71 uses pathlib's basename.
   # Preserve that distinction and forward live oracle policy/counters unchanged.
   oracle=code.co_name in ('make_proof','truth','label');service70=code.co_filename.rsplit('/',1)[-1]=='SERVICE_C70.py';service71=Path(code.co_filename).name=='SERVICE_C71.py'
   if len(self.cache)<self.capacity:self.cache[key]=(code,(oracle,service70,service71))
  if oracle:self.oracle_guard(frame,what,arg)
  if service70:raise RuntimeError('STOP_C70_PRIVATE_WORKER_CODE_CALL')
  if service71:raise RuntimeError('STOP_C71_PRIVATE_WORKER_CODE_CALL')
 def snapshot(self):return {'calls':self.calls,'hits':self.hits,'misses':self.misses,'entries':len(self.cache),'capacity':self.capacity,'key':'CODE_OBJECT_IDENTITY','private_oracle_blocked':self.oracle_guard.blocked_calls}
