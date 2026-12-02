"""C6N fail-closed preflight regression; no new origin or mutated parent."""
from __future__ import annotations
import argparse,json,sqlite3,sys,tempfile,shutil,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6L import DurableKernel
from RESTART_C6N import preflight

def main(parent):
 db=Path(parent)/'MACHINE.sqlite';cases=[];original_sha=hashlib.sha256(db.read_bytes()).hexdigest()
 def check(name,ok):
  if not ok:raise AssertionError('SELFTEST_C6N_'+name)
  cases.append(name)
 with tempfile.TemporaryDirectory(prefix='P1_C6N_PREFLIGHT_TEST_') as td:
  dest=Path(td)/'MACHINE.sqlite';shutil.copy2(db,dest)
  k=DurableKernel(dest)
  try:
   preflight(k);cases.append('ORIGINAL_PARENT_PRECHECK')
   c=k.c
   q=[('EPOCH_ACTIVE',"UPDATE epochs SET status='ACTIVE' WHERE domain='JOINT'"),
      ('CERT_ACTIVE',"UPDATE certificates SET status='ACTIVE' WHERE id=(SELECT id FROM certificates LIMIT 1)"),
      ('UNKNOWN_REMOTE',"UPDATE l_outbox SET state='REMOTE' WHERE id=(SELECT id FROM l_outbox LIMIT 1)"),
      ('PENDING_ISSUE',"UPDATE issues SET status='PENDING' WHERE id=(SELECT id FROM issues LIMIT 1)"),
      ('UNFINISHED_REPAIR',"UPDATE l_repairs SET stage='SOURCE' WHERE id=(SELECT id FROM l_repairs LIMIT 1)"),
      ('JOIN_UNSAFE_ON',"UPDATE family SET status='ACTIVE' WHERE domain='JOINT' AND revision=4")]
   for name,stmt in q:
    c.execute('SAVEPOINT pre')
    try:
     c.execute(stmt)
     try:preflight(k)
     except AssertionError as e:
      check(name+'_REFUSED',str(e).startswith('KERNEL_C6D_'))
     else:raise AssertionError('SELFTEST_C6N_FALSE_PASS_'+name)
    finally:c.execute('ROLLBACK TO pre');c.execute('RELEASE pre')
   check('PARENT_THREE_EPOCHS',c.execute('SELECT count(*) FROM epochs').fetchone()[0]==3)
   check('PARENT_HISTORY_PRESENT',c.execute('SELECT count(*) FROM events').fetchone()[0]>=220)
   check('ALL_EPOCHS_OFF',c.execute("SELECT count(*) FROM epochs WHERE status='OFF'").fetchone()[0]==3)
   check('NO_ACTIVE_JOIN_H',c.execute("SELECT count(*) FROM family WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0)
   check('GRAPH_FINAL_MODEL_SINGLE',len(json.loads(c.execute("SELECT models FROM family WHERE domain='GRAPH' ORDER BY revision DESC LIMIT 1").fetchone()[0]))==1)
   check('SQL_FINAL_MODEL_SINGLE',len(json.loads(c.execute("SELECT models FROM family WHERE domain='SQL' ORDER BY revision DESC LIMIT 1").fetchone()[0]))==1)
   check('EMPTY_H_EXPLICIT',c.execute("SELECT count(*) FROM m_languages WHERE state='EXHAUSTED'").fetchone()[0]==1)
   check('NO_ACTIVE_CERTIFICATES',c.execute("SELECT count(*) FROM certificates WHERE status='ACTIVE'").fetchone()[0]==0)
   check('ALL_REPAIRS_TERMINAL',c.execute("SELECT count(*) FROM l_repairs WHERE stage NOT IN ('DONE','OFF_FINAL')").fetchone()[0]==0)
   check('OLD_ACKS_PRESENT',c.execute("SELECT count(*) FROM l_outbox WHERE state='ACKED'").fetchone()[0]==7)
   check('OLD_RECEIVERS_PRESENT',c.execute('SELECT count(*) FROM receiver').fetchone()[0]>=11)
   check('NO_UNCERTAIN_EFFECTS',c.execute("SELECT count(*) FROM l_outbox WHERE state IN ('REMOTE','INTENT')").fetchone()[0]==0)
   check('NO_PENDING_ISSUE',c.execute("SELECT count(*) FROM issues WHERE status='PENDING'").fetchone()[0]==0)
   check('NO_DATA_MUTATION_BY_SELFTEST',hashlib.sha256(db.read_bytes()).hexdigest()==original_sha)
  finally:k.close()
 print(json.dumps({'status':'PASS_SELFTEST_C6N','count':len(cases),'cases':cases},sort_keys=True),flush=True)
 return len(cases)
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--parent',required=True);q=a.parse_args();main(q.parent)
