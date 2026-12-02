"""Experiment administrator, distinct process; never sends phase/receipt to
controller or learner. Result is written to a sealed audit-only file. Not an
arbitrary unknown external mutation; harness still specifies one controlled flip.
"""
import argparse,hashlib,http.client,json,os
from pathlib import Path
from urllib.parse import urlsplit

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--ready',required=True);p.add_argument('--record',required=True)
 a=p.parse_args();ready=json.loads(Path(a.ready).read_text());url=urlsplit(ready['url'])
 assert url.scheme=='http' and url.hostname=='127.0.0.1'
 c=http.client.HTTPConnection('127.0.0.1',url.port,timeout=20)
 req={'admin_token':ready['control_token'],'reason':'HIDDEN_C6J_ADMIN_POLICY_FLIP_NOT_NOTIFIED_TO_P1_MONITOR'}
 try:
  c.request('POST','/control/flip',js(req).encode(),headers={'Content-Type':'application/json'})
  r=c.getresponse();b=r.read();assert r.status==200,(r.status,b[:200]);reply=json.loads(b)
 finally:c.close()
 assert reply['phase']==1 and reply['epoch']==ready['epoch']
 out={'status':'CONTROL_FLIPPED_IN_ADMIN_ONLY_PROCESS','reply':reply,'admin_pid':os.getpid(),
      'not_delivered_to_controller':True,'learner_observations_only':True}
 target=Path(a.record)
 with target.open('x') as f:f.write(js(out)+'\n');f.flush();os.fsync(f.fileno())
 print('ADMIN_CONTROL_EXIT=0',flush=True) # Only constant, not a phase or a policy value.
