"""Preflight before any GRAPH, SQL or JOIN call in an original-E1 trial."""
import json
from BRIDGE_C6R import OriginalBridge
from CHECKPOINTS_C6S import retrieved,plan,NoLegalCheckpoint
from KERNEL_C6D import require,js,dg,event

class RetainedBridge(OriginalBridge):
 def bind(self,c,bound):self.c=c;self.bound=bound;self.planned=None
 def counts(self):return {'graph_wire':len(self.graph.http.events),'sql_origins':len(self.sql.records),'join_origins':len(self.j.records)}
 def preflight(self,ident,q):
  fields=sorted(k for k in ('balance','credit','amount') if q['graph'][k]!=self.src['point']['graph'][k])
  if not fields:return
  catalog=retrieved(self.c,self.bound);originals=self.src['graph_catalog'];source=self.src['graph_source']
  adapter,branch,selected,selection=plan(self.graph.proto,source,originals,catalog,fields,self.graph.http)
  body={'id':ident,'coord':q,'source_id':self.bound['source_id'],'binding_sha':dg(self.bound),
   'fields':fields,'selection':selection,'before':self.counts()}
  old=self.c.execute('SELECT * FROM s_checkpoint_attempts WHERE id=?',(ident,)).fetchone()
  if old:require(old['body']==js(body) and old['digest']==dg(body) and old['state']=='PLANNED','S_ATTEMPT_REPLAY_CONFLICT')
  else:
   self.c.execute('INSERT INTO s_checkpoint_attempts VALUES(?,?,?,?,NULL)',(ident,js(body),dg(body),'PLANNED' if selected else 'REFUSED'))
   event(self.c,'JOINT','S_CHECKPOINT_SELECTED' if selected else 'S_CHECKPOINT_REFUSED',{'id':ident,'body_sha':dg(body),'selected':selection['selected'],'before':body['before']})
  if not selected:raise NoLegalCheckpoint(ident)
  self.planned=(ident,q,adapter,branch,selected,selection)

 def _graph_replay(self,ident,q,fields):
  require(self.planned is not None,'S_NO_PREFLIGHT')
  pid,whole,adapter,branch,selected,selection=self.planned
  require(pid==ident and whole['graph']==q and fields==set(selection['required_fields']),'S_PREFLIGHT_BIND')
  g=self.graph;start=len(g.http.events);source=self.src['graph_source']
  prepared,label,seqs=adapter.probe(selected['checkpoint_id'],branch,source,{f:q[f] for f in fields},mode='C6S_PAID_PROBE')
  require(prepared['opaque_payload']==q and all(prepared['request'][k]==v for k,v in q.items()),'S_DUAL_AFTER_RESUME')
  receipt=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  record={'id':'C6H:G:'+ident,'coord':q,'label':label,'epoch':g.epoch,'mode':'CP'+str(selected['stage_index']),
   'cp_stage':selected['stage_index'],'request':prepared['request'],'prepared_sha':dg(prepared),
   'origin_receipt':receipt,'wire_start':start+1,'wire_end':len(g.http.events),'source_sha':g.source_sha}
  g.records.append(record)
  result={'prepared':prepared,'label':label,'seqs':seqs,'graph_record_sha':dg(record)}
  self.c.execute("UPDATE s_checkpoint_attempts SET state='GRAPH_DONE',result=? WHERE id=?",(js(result),ident))
  return record,selection
