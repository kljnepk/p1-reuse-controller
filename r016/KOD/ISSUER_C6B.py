"""Verified preflight held across a revision rotation, late COMMIT fence.
This tests stale preflight explicitly; the primary issuer remains RUN_C6A.issue.
"""
from __future__ import annotations
import argparse,json,os,time,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from DELIVERY_C5S import connect,event
from RUN_C6A import legacy,js,dg
from SYNTH_C5Z import consensus
from PROVE_C5Y import verify

def main():
 p=argparse.ArgumentParser()
 for n in ('db','code','plan','ready','go','result'):p.add_argument('--'+n,required=True)
 a=p.parse_args();o=json.loads(Path(a.plan).read_text());c=connect(a.db)
 try:
  f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
  assert tuple(f)==(o['epoch'],o['revision'],'ACTIVE'),'PREFLIGHT_FENCE'
  cert=c.execute('SELECT * FROM a_cert WHERE id=?',(o['cert'],)).fetchone()
  assert cert and cert['status']=='ACTIVE','PREFLIGHT_CERT'
  child=c.execute('SELECT * FROM a_child WHERE id=?',(cert['child_id'],)).fetchone()
  fam=c.execute('SELECT * FROM a_family WHERE id=?',(child['family_id'],)).fetchone()
  hs=json.loads(fam['models']);pr=json.loads(cert['proof'])
  s=c.execute('SELECT * FROM a_paid WHERE id=?',(pr['source_id'],)).fetchone()
  src={'id':s['id'],'coord':json.loads(s['coord']),'label':s['label'],'payload':json.loads(s['payload']),
       'receipt_sha':s['receipt_sha'],'policy_sha':json.loads(s['payload'])['origin_receipt']['policy_sha256']}
  from RUN_C6A import PARENT_PIN
  spec=json.loads((Path(a.code)/'INPUTS/PROTOCOL_M3B.json').read_text())['profile_definitions']['MESH_2']
  verify(pr,Path(a.code)/'SERVICE_C5Y.py',legacy(hs),src,spec,o['epoch'],o['revision'],PARENT_PIN)
  assert dg(pr)==o['cert'] and consensus(hs,o['coord'])==o['label'],'PREFLIGHT_PROOF_H'
  Path(a.ready).write_text(js({'stage':'PROOF_VERIFIED_PREFLIGHT','pid':os.getpid(),'revision':o['revision']})+'\n')
  deadline=time.monotonic()+40
  while not Path(a.go).exists():
   if time.monotonic()>deadline:raise RuntimeError('STOP_C6B_ISSUER_GATE_TIMEOUT')
   time.sleep(.01)
  c.execute('BEGIN IMMEDIATE')
  now=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
  status=c.execute('SELECT status FROM a_cert WHERE id=?',(o['cert'],)).fetchone()[0]
  if tuple(now)!=(o['epoch'],o['revision'],'ACTIVE') or status!='ACTIVE':
   event(c,'B_LATE_ISSUE_DENIED',o['rid'],{'reason':'REVISION_CHANGED_SINCE_PREFLIGHT','preflight_epoch':o['epoch'],'preflight_revision':o['revision']})
   decision='DENIED_STALE_AFTER_PREFLIGHT'
  else:
   raise RuntimeError('STOP_C6B_ISSUER_RACE_FAILED_TO_ROTATE')
  c.execute('COMMIT')
  res={'status':decision,'pid':os.getpid(),'rid':o['rid'],'preflight_revision':o['revision'],'final_revision':now['revision']}
  Path(a.result).write_text(js(res)+'\n');print(js(res),flush=True)
 finally:
  if c.in_transaction:c.execute('ROLLBACK')
  c.close()
if __name__=='__main__':main()
