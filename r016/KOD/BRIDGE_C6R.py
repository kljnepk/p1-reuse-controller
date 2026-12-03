"""Replay the exact retained E1 catalog, including original checkpoint IDs."""
import json
from RUNTIME_C6L import EpisodeBridge
from CP_C5R import execute
from KERNEL_C6D import require,dg

class OriginalBridge(EpisodeBridge):
 def _graph_replay(self,id,q,fields):
  g=self.graph;source=self.src['graph_source'];start=len(g.http.events)
  catalog=self.src['graph_catalog']
  selection,out=execute(g.proto,source,catalog,sorted(fields),{f:q[f] for f in fields},'NONE',g.http)
  require(out is not None,'R_NO_LEGAL_ORIGINAL_CHECKPOINT')
  require(out['checkpoint_id'] in {c['checkpoint_id'] for c in catalog},'R_CP_ID_NOT_ORIGINAL')
  require(out['prepared']['opaque_payload']==q,'R_GRAPH_REBOUND')
  receipt=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  rec={'id':'C6H:G:'+id,'coord':q,'label':out['label'],'epoch':g.epoch,
       'mode':'CP'+str(out['stage']),'cp_stage':out['stage'],
       'request':out['prepared']['request'],'prepared_sha':dg(out['prepared']),
       'origin_receipt':receipt,'wire_start':start+1,'wire_end':len(g.http.events),'source_sha':g.source_sha}
  g.records.append(rec)
  return rec,selection
