"""Only the experiment administrator holds control token. It does not inform P1
monitor of phase/threshold; that is discovered by physical canary labels.
"""
from __future__ import annotations
import argparse,hashlib,http.client,json,os
from pathlib import Path
from urllib.parse import urlsplit

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--ready',required=True);p.add_argument('--record',required=True);p.add_argument('--tag',required=True)
 a=p.parse_args();ready=json.loads(Path(a.ready).read_text());url=urlsplit(ready['url'])
 assert url.scheme=='http' and url.hostname=='127.0.0.1'
 c=http.client.HTTPConnection('127.0.0.1',url.port,timeout=15)
 req={'admin_token':ready['control_token'],'reason':'EXTERNAL_CONTROLLED_UNANNOUNCED_ADVANCE_'+a.tag}
 try:
  c.request('POST','/control/advance',js(req).encode(),headers={'Content-Type':'application/json'})
  r=c.getresponse();b=r.read();assert r.status==200,(r.status,b[:100]);reply=json.loads(b)
 finally:c.close()
 target=Path(a.record)
 with target.open('x') as f:
  f.write(js({'kind':'ADMIN_ONLY_FLIP','reply':reply,'admin_pid':os.getpid(),
   'not_delivered_to_guard_or_learner':True,'tag':a.tag})+'\n');f.flush();os.fsync(f.fileno())
 print('C6K_ADMIN_ADVANCE_COMPLETE',flush=True)
