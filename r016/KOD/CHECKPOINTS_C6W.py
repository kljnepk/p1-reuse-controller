"""Rebind original checkpoint evidence at the last boundary before replay I/O."""
import json
from BRIDGE_C6S import RetainedBridge
from CHECKPOINTS_C6S import retrieved
from KERNEL_C6D import require,js,dg,event,txn

def schema(c):
 c.executescript('''CREATE TABLE IF NOT EXISTS w_replay_guards(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS w_checkpoint_stops(job TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS w_implementation(id INTEGER PRIMARY KEY CHECK(id=1),source_sha TEXT NOT NULL);''')

def execution_guard(bridge,ident,q,fields):
 require(bridge.planned is not None,'W_NO_CHECKPOINT_PLAN')
 pid,whole,adapter,branch,selected,selection=bridge.planned
 require(pid==ident and whole['graph']==q and fields==set(selection['required_fields']),'W_PLAN_REQUEST_BIND')
 current=retrieved(bridge.c,bridge.bound)
 require(current==selection['catalog'],'W_CATALOG_CHANGED_AFTER_SELECTION')
 require(dg(bridge.graph.proto)==bridge.planned_protocol_sha==dg(adapter.cfg.p),'W_PROTOCOL_CHANGED_AFTER_SELECTION')
 require(selected==next((x for x in current if x['checkpoint_id']==selection['selected']),None),'W_SELECTED_BYTES_CHANGED')
 require(not adapter.check(selected,branch,bridge.src['graph_source'],list(fields)),'W_CHECKPOINT_NO_LONGER_LEGAL')
 attempt=bridge.c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(ident,)).fetchone()
 require(attempt and attempt['state']=='PLANNED' and attempt['digest']==dg(json.loads(attempt['body'])),'W_ATTEMPT_NOT_PLANNED')
 saved=json.loads(attempt['body'])
 require(saved['selection']==selection and saved['coord']==whole and saved['source_id']==bridge.bound['source_id'] and saved['binding_sha']==dg(bridge.bound),'W_ATTEMPT_BIND')
 body={'id':ident,'source_id':bridge.bound['source_id'],'binding_sha':dg(bridge.bound),'catalog_sha':dg(current),'selected':selected['checkpoint_id'],'selected_sha':dg(selected),'envelope_sha':dg(selection['envelope']),'protocol_sha':bridge.planned_protocol_sha,'coord':whole,'fields':sorted(fields),'before':bridge.counts()}
 def write():
  require(not bridge.c.execute('SELECT 1 FROM w_replay_guards WHERE id=?',(ident,)).fetchone(),'W_REPLAY_ALREADY_STARTED')
  seq=event(bridge.c,'JOINT','W_CHECKPOINT_EXECUTION_BOUND',body)
  bridge.c.execute('INSERT INTO w_replay_guards VALUES(?,?,?,?)',(ident,js(body),dg(body),seq))
 txn(bridge.c,write);return body

class RecheckedBridge(RetainedBridge):
 def preflight(self,ident,q):
  self.planned_protocol_sha=dg(self.graph.proto)
  return super().preflight(ident,q)
 def _graph_replay(self,ident,q,fields):
  execution_guard(self,ident,q,fields)
  return super()._graph_replay(ident,q,fields)
