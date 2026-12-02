"""Persistent retrieved copies of the original E1 checkpoints.
Selection uses current adapter metadata and the immutable original E1 seal.
No fixture names or expected stages are inputs to this runtime module.
"""
import copy
from CP_C5R import GuardedFlowAdapter,Configuration,MemoryStore,WireBridge,core,AX
from KERNEL_C6D import require,js,dg,event

class NoLegalCheckpoint(Exception):
 def __init__(self,ident):self.ident=ident;super().__init__('NO_LEGAL_E1_CHECKPOINT')

def schema(c):
 c.executescript('''CREATE TABLE IF NOT EXISTS s_checkpoint_store(
 source_id TEXT PRIMARY KEY, binding_sha TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS s_checkpoint_attempts(
 id TEXT PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL, result TEXT);''')

def initialize(c,bound):
 schema(c)
 row=c.execute('SELECT * FROM s_checkpoint_store').fetchall()
 if row:
  require(len(row)==1 and row[0]['source_id']==bound['source_id'] and row[0]['binding_sha']==dg(bound),'S_STORE_BINDING')
  return
 catalog=bound['bridge']['src']['graph_catalog']
 c.execute('INSERT INTO s_checkpoint_store VALUES(?,?,?,?)',(bound['source_id'],dg(bound),js(catalog),dg(catalog)))
 event(c,'JOINT','S_CHECKPOINT_STORE_CREATED',{'source_id':bound['source_id'],'binding_sha':dg(bound),'catalog_sha':dg(catalog)})

def retrieved(c,bound):
 rows=c.execute('SELECT * FROM s_checkpoint_store').fetchall()
 require(len(rows)==1,'S_STORE_COUNT');r=rows[0];catalog=__import__('json').loads(r['body'])
 require(r['source_id']==bound['source_id'] and r['binding_sha']==dg(bound) and r['digest']==dg(catalog),'S_STORE_SEAL')
 originals=bound['bridge']['src']['graph_catalog']
 require(type(catalog) is list and len(catalog)==len(originals) and
   [x['checkpoint_id'] for x in catalog]==[x['checkpoint_id'] for x in originals],'S_STORE_IDENTITY')
 return catalog

class RetainedAdapter(GuardedFlowAdapter):
 def __init__(self,originals,**kwargs):
  super().__init__(**kwargs);self.originals={p['checkpoint_id']:p for p in originals}
 def check(self,cp,branch,source,fields):
  reasons=super().check(cp,branch,source,fields)
  req=cp.get('state',{}).get('request',{})
  if req.get('node_version')!=self.cfg.p['version']:reasons.append('CURRENT_VERSION_MISMATCH')
  if req.get('execution_context')!=self.cfg.context(source['tenant']):reasons.append('CURRENT_CONTEXT_MISMATCH')
  if cp!=self.originals.get(cp.get('checkpoint_id')):reasons.append('ORIGINAL_E1_BYTES_MISMATCH')
  return sorted(set(reasons))

def plan(protocol,source,originals,catalog,fields,http):
 require(fields and len(fields)==len(set(fields)) and set(fields)<=set(AX),'S_FIELDS')
 store=MemoryStore(catalog);cfg=Configuration(protocol)
 env={'node_version':protocol['version'],'tenant_id':source['tenant'],
  'execution_context':cfg.context(source['tenant']),'side_effect_signature':protocol['side_effect_signature'],
  'numeric_ranges':{k:[0,10000] for k in AX},'vip_domain':[True,True]}
 branch={'id':'CURRENT_E1_BRANCH','envelope':env}
 adapter=RetainedAdapter(originals,cfg=cfg,endpoints=core.b.WorkflowEndpoints('normalize','context','prepare','opaque_origin'),store=store,client=WireBridge(http))
 selected=None;error=None
 try:selected=adapter.select(branch,source,fields)
 except core.Refusal as exc:
  require(str(exc)=='NO_LEGAL_E1_CHECKPOINT','S_UNEXPECTED_REFUSAL');error=str(exc)
 require(len(store.events)==1,'S_SELECTION_EVENT')
 rec={**store.events[0]['detail'],'catalog':copy.deepcopy(catalog),
  'envelope':env,'engine':'FROZEN_SELECT_PROBE_WITH_ORIGINAL_E1_SEAL','error':error}
 return adapter,branch,selected,rec
