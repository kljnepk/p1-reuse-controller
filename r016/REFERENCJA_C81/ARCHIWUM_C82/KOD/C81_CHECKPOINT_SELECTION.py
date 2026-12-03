"""Unchanged choose_checkpoint function extracted from frozen RUNTIME_C71.py."""
from KERNEL_C6D import require,dg
class NoCheckpoint(RuntimeError):pass

def choose_checkpoint(saved,schema,status,updates):
 candidates=[]
 for cp in saved:
  b=cp['body'];require(dg(b)==cp['digest'] and b['schema_sha']==schema.digest,'70_CHECKPOINT_HASH_SCHEMA')
  if b['context']==schema.spec['context'] and set(updates)<=set(b['mutable']) and all(status[r]['version']==v and status[r]['epoch']==b['epochs'][r] and status[r]['context']==b['context'] for r,v in b['versions'].items()):candidates.append(cp)
 if not candidates:raise NoCheckpoint('70_NO_LEGAL_ORIGINAL_CHECKPOINT')
 return max(candidates,key=lambda cp:cp['body']['stage'])
