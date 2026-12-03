"""C6X controller with observation-only scope authority and oracle-call guard."""
import argparse,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6X import Controller as Parent
from OBSERVATION_SCOPE_C6Y import replace_transport
from KERNEL_C6D import require,js,event,txn

BLOCKED_MODULES={'RUNTIME_C6T.py','RUNTIME_C6M.py','RUNTIME_C6L.py','ADAPTER_C6K.py','JOINT_ADAPTER_C6G.py','JOINT_C6E.py','JOIN_SERVICE_C6T.py','JOIN_SERVICE_C6K.py','JOIN_SERVICE_C6G.py'}
class OracleCallGuard:
 def __init__(self):self.allowed_calls=0;self.blocked_calls=0
 def __call__(self,frame,what,arg):
  if what!='call':return
  name=frame.f_code.co_name;module=frame.f_code.co_filename.rsplit('/',1)[-1]
  if name in ('make_proof','truth','label') and module in BLOCKED_MODULES:
   self.blocked_calls+=1;raise RuntimeError('STOP_C6Y_PRIVATE_ORACLE_CALL:'+module+':'+name)
  if module=='OBSERVATION_SCOPE_C6Y.py' and name=='make_proof':self.allowed_calls+=1

class Controller(Parent):
 def __init__(self,code,work,fault=None):
  self.oracle_guard=OracleCallGuard();sys.setprofile(self.oracle_guard)
  try:
   super().__init__(code,work,fault)
   contract=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text());require(contract.get('scope_authority')=='OBSERVATION_VALIDATED_HYPOTHESES','Y_EXPLICIT_AUTHORITY_PROFILE')
   self.j=replace_transport(self.j)
   self.c.execute('CREATE TABLE IF NOT EXISTS y_boots(pid INTEGER PRIMARY KEY,controller_sha TEXT,authority_sha TEXT,guard TEXT,state TEXT,observation_checks INTEGER)')
   self.pid=__import__('os').getpid();body={'pid':self.pid,'controller_sha':hashlib.sha256((self.code/'CONTROLLER_C6Y.py').read_bytes()).hexdigest(),'authority_sha':hashlib.sha256((self.code/'OBSERVATION_SCOPE_C6Y.py').read_bytes()).hexdigest(),'guard':'PRIVATE_ORACLE_CALLS_FORBIDDEN'}
   def arm():
    self.c.execute('INSERT INTO y_boots VALUES(?,?,?,?,?,?)',(self.pid,body['controller_sha'],body['authority_sha'],body['guard'],'ARMED',0));event(self.c,'JOINT','Y_OBSERVATION_AUTHORITY_ARMED',body)
   txn(self.c,arm)
  except BaseException:sys.setprofile(None);raise
 def close(self):
  try:
   require(sys.getprofile() is self.oracle_guard and self.oracle_guard.blocked_calls==0,'Y_ORACLE_GUARD_STILL_ARMED')
   self.c.execute("UPDATE y_boots SET state='CLOSED',observation_checks=? WHERE pid=?",(self.oracle_guard.allowed_calls,self.pid))
  finally:
   sys.setprofile(None);super().close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault',choices=['CONTEXT_BEFORE_FENCE','CONTEXT_FENCE_DURABLE','INTENT_DURABLE','SUBSET_DURABLE','ACTIVE_QUERY_DURABLE','LANGUAGE_EXPANDED_DURABLE','CHECKPOINT_STOP_DURABLE','PENDING_DISAGREEMENT','DISPUTE_PAID_DURABLE','CLARIFICATION_DURABLE','ACK_BEFORE_POST','QUARANTINE_DURABLE','EMPTY_DURABLE','REMOTE_COMMIT','SEND_STARTED_DURABLE'])
 a=p.parse_args();c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
