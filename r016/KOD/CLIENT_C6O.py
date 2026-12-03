"""Crash worker: preserves durable REMOTE outbox, executes real remote commit,
then receives a signed response but dies with SIGKILL before local ACK."""
from __future__ import annotations
import argparse,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUNTIME_C6L import DurableKernel
from REMOTE_C6O import attempt
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for arg in ('db','url','key','id'):p.add_argument('--'+arg,required=True)
 a=p.parse_args();k=DurableKernel(a.db)
 try:
  attempt(k,a.url,a.key,a.id,kill_controller_after_reply=True)
  raise SystemExit('STOP_C6O_TEST_WORKER_DID_NOT_DIE')
 finally:k.close()
