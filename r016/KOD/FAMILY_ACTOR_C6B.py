"""Independent process running the original C6A create_family transaction.
Two processes attempt publishing rev22 against the same rev21 parent.
"""
from __future__ import annotations
import argparse,json,os,time,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUN_C6A import create_family
from DELIVERY_C5S import connect,event

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'))

def main():
 p=argparse.ArgumentParser()
 for n in ('db','plan','name','ready','go','result'):p.add_argument('--'+n,required=True)
 a=p.parse_args()
 plan=json.loads(Path(a.plan).read_text())
 Path(a.ready).write_text(js({'pid':os.getpid(),'proposal':a.name,'stage':'PREFLIGHT'})+'\n')
 end=time.monotonic()+30
 while not Path(a.go).exists():
  if time.monotonic()>end:raise SystemExit('STOP_C6B_RACE_START_TIMEOUT')
  time.sleep(.005)
 class Capsule:pass
 w=Capsule();w.epoch=plan['epoch'];w.code_sha=plan['code_sha']
 c=connect(a.db)
 try:
  try:
   fam=create_family(c,w,22,plan['models'],plan['observations'],f'CAS_RACE_{a.name}',plan['parent'])
   result={'status':'PUBLISHED','family_id':fam,'reason':f'CAS_RACE_{a.name}','pid':os.getpid()}
  except RuntimeError as exc:
   if str(exc)!='STOP_C5Y_FAMILY_PARENT_ACTIVE':raise
   result={'status':'REJECTED_STALE','family_id':None,'reason':'FAMILY_PARENT_ACTIVE','pid':os.getpid()}
   event(c,'B_FAMILY_RACE_REJECTED',a.name,{'reason':'STALE_PARENT_REV21','pid':os.getpid()})
  Path(a.result).write_text(js(result)+'\n')
  print(js(result),flush=True)
 finally:c.close()
if __name__=='__main__':main()
