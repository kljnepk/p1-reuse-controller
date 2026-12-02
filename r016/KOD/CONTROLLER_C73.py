"""C71 P1 behavior, unchanged, with equivalent cached call classification."""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C71 import Controller as Parent
from GUARD_C73 import CallGuard
from KERNEL_C6D import require,js,dg,sha,event
class Controller(Parent):
 def __init__(self,code,work,fault=None):
  super().__init__(code,work,fault)
  try:
   self.c.executescript('CREATE TABLE IF NOT EXISTS c73_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE IF NOT EXISTS c73_boots(pid INTEGER PRIMARY KEY,state TEXT,controller_sha TEXT,guard_sha TEXT,stats TEXT);')
   binding={n:sha((self.code/n).read_bytes()) for n in ('CONTROLLER_C73.py','GUARD_C73.py')};old=self.c.execute('SELECT * FROM c73_binding WHERE id=1').fetchone()
   if old:require(old['body']==js(binding) and old['digest']==dg(binding),'73_RESTART_CODE')
   else:self.c.execute('INSERT INTO c73_binding VALUES(1,?,?)',(js(binding),dg(binding)));event(self.c,'JOINT','73_EQUIVALENT_GUARD_BOUND',binding)
   self.profile_guard=CallGuard(self.oracle_guard);sys.setprofile(self.profile_guard)
   self.c.execute('INSERT INTO c73_boots VALUES(?,?,?,?,?)',(os.getpid(),'OPEN',binding['CONTROLLER_C73.py'],binding['GUARD_C73.py'],None))
  except BaseException:
   self.guard_active=False;sys.setprofile(None);self.k.close();self.owner.close();raise
 def close(self):
  require(sys.getprofile() is self.profile_guard and isinstance(self.profile_guard,CallGuard),'73_GUARD_STILL_ARMED')
  self.c.execute("UPDATE c73_boots SET state='CLOSED',stats=? WHERE pid=?",(js(self.profile_guard.snapshot()),os.getpid()))
  super().close()
def main():
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');a=p.parse_args();spec=json.loads((Path(a.work)/'PUBLIC_CONTRACT.json').read_text());require(spec.get('profile')=='SCHEMA_LIFECYCLE_C71','73_DECLARED_PROFILE');c=Controller(a.code,a.work,a.fault)
 try:c.drain()
 finally:c.close()
if __name__=='__main__':main()
