"""C6H: E1-sourced, independently paid checkpoint replays for GRAPH + SQL.
The old, frozen FlowAdapter selects the *latest legal* graph checkpoint.
The service JOIN is invoked once with two actual source receipts; an unchanged
component reuses the same E1 physical evidence, never a synthetic new label.
No trusted ground truth is injected into the hypothesis learner.
"""
from __future__ import annotations
import json
from pathlib import Path
from KERNEL_C6D import js,dg,sha,require
from CP_C5R import source_catalog,execute,plan
from COMMON_C5P import AX

class Bridge:
 domain='JOINT'
 def __init__(self,j,graph,sql,code,work):
  self.j=j;self.graph=graph;self.sql=sql;self.code=Path(code);self.work=Path(work)
  self.src=None;self.entries=[]
 def _graph_source(self,q):
  g=self.graph;start=len(g.http.events)
  req=g.pipe.request('MESH_2','C6H:SRC:E1',tuple(q[k] for k in ('balance','credit','amount','vip')))
  pre,states=g.pipe.before_origin(req,save_cp=True)
  val,_=g.pipe.paid(req,pre)
  receipt=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  record={'id':'C6H:GRAPH:E1','coord':q,'label':val['result'],'epoch':g.epoch,'mode':'FULL',
    'cp_stage':0,'request':req,'prepared_sha':dg(pre),'origin_receipt':receipt,
    'wire_start':start+1,'wire_end':len(g.http.events),'source_sha':g.source_sha}
  g.records.append(record)
  return record,{'id':req['request_id'],'source_id':req['request_id'],'tenant':'MESH_2',
    'epoch_id':g.epoch,'request':req,'states':states,'prepared':pre}
 def _sql_source(self,q):
  s=self.sql;ident='C6H:SQL:E1'
  normal=s._call('normalize',ident,q)
  pre=s._call('prepare',ident,q,normal_sha=normal['normal_sha'])
  raw=s._call('origin',ident,q,prepared=pre['prepared'],prepared_sha=pre['prepared_sha'])
  record={'id':ident,'coord':q,'label':raw['label'],'epoch':s.epoch,'mode':'FULL','cp_stage':0,
          'origin_receipt':raw,'prepared_sha':pre['prepared_sha'],'source_sha':s.source_sha}
  s.records.append(record)
  return record,{'q':q,'normal':normal,'prepared':pre,'epoch':s.epoch,'source_id':ident}
 def _graph_replay(self,id,q,fields):
  g=self.graph;source=self.src['graph_source'];start=len(g.http.events)
  catalog=source_catalog(source,g.epoch,{i:f'C6H:GRAPH:E1:CP{i}' for i in (1,2,3)})
  selection,out=execute(g.proto,source,catalog,list(fields),{f:q[f] for f in fields},'NONE',g.http)
  require(out is not None and out['stage']==(3 if fields=={'amount'} else 2),'GRAPH_LEGAL_SELECTED')
  require(out['prepared']['opaque_payload']==q and out['label'] in ('ALLOW','DENY'),'GRAPH_REBOUND')
  receipt=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  record={'id':'C6H:G:'+id,'coord':q,'label':out['label'],'epoch':g.epoch,
   'mode':'CP'+str(out['stage']),'cp_stage':out['stage'],
   'request':out['prepared']['request'],'prepared_sha':dg(out['prepared']),
   'origin_receipt':receipt,'wire_start':start+1,'wire_end':len(g.http.events),'source_sha':g.source_sha}
  g.records.append(record)
  return record,selection
 def _sql_replay(self,id,q,fields):
  s=self.sql;pre=self.src['sql_source']['prepared'];ident='C6H:S:'+id
  if fields=={'requested'}:
   require(all(q[k]==self.src['sql_source']['q'][k] for k in ('stock','reserved','locked')),'SQL_CP3_CHANGED_DEPENDENCY')
   stage=3
  else:
   # In the trusted SQL adapter normalize is a deterministic SHA of the full
   # request, so a CP2 replay can recompute that pure token locally, then call
   # physical prepare and physical origin. Neither decision is inferred here.
   pre=s._call('prepare',ident,q,normal_sha=dg(q));stage=2
  raw=s._call('origin',ident,q,prepared=pre['prepared'],prepared_sha=pre['prepared_sha'])
  record={'id':ident,'coord':q,'label':raw['label'],'epoch':s.epoch,'mode':'CP'+str(stage),
    'cp_stage':stage,'origin_receipt':raw,'prepared_sha':pre['prepared_sha'],'source_sha':s.source_sha}
  s.records.append(record)
  return record,{'stage':stage,'request_id':self.src['sql_source']['source_id'],'epoch':s.epoch,
    'stage_state_sha':pre['prepared_sha']}
 def physical(self,id,q,mode,source):
  require(self.j.valid(q),'JOINT_G1')
  if self.src is None:
   require(mode=='SOURCE' and q==self.j.e1,'E1_SOURCE_REQUIRED')
   gr,gs=self._graph_source(q['graph']);sr,ss=self._sql_source(q['sql'])
   self.src={'point':q,'graph':gr,'sql':sr,'graph_source':gs,'sql_source':ss,
     'graph_catalog':source_catalog(gs,self.graph.epoch,{i:f'C6H:GRAPH:E1:CP{i}' for i in (1,2,3)})}
   gd=sd={};gstage=sstage=0
  else:
   require(mode=='DELTA_SUBSET' and source=='C6H:JOIN:E1','DELTA_SOURCE_FENCE')
   old=self.src['point'];gd={k for k in ('balance','credit','amount') if q['graph'][k]!=old['graph'][k]}
   sd={k for k in ('stock','reserved','locked','requested') if q['sql'][k]!=old['sql'][k]}
   require(gd or sd,'EMPTY_DELTA_IN_BRIDGE')
   gr,gs=(self._graph_replay(id,q['graph'],gd) if gd else (self.src['graph'],{'stage':0,'reason':'SAME_E1_PHYSICAL_SOURCE'}))
   sr,ss=(self._sql_replay(id,q['sql'],sd) if sd else (self.src['sql'],{'stage':0,'reason':'SAME_E1_PHYSICAL_SOURCE'}))
   gstage,sstage=gr['cp_stage'],sr['cp_stage']
  jr=self.j._request_join(id,q,gr,sr,gr['label'],sr['label'])
  rec={'id':id,'coord':q,'label':jr['label'],'epoch':self.j.epoch,'mode':mode,
   'cp_stage':0,'graph_label':gr['label'],'sql_label':sr['label'],
   'graph_receipt':gr,'sql_receipt':sr,'join_receipt':jr,
   'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr),'source_sha':self.j.source_sha}
  self.j.records.append(rec)
  entry={'id':id,'coord':q,'label':jr['label'],'graph_fields':sorted(gd),'sql_fields':sorted(sd),
    'graph_stage':gstage,'sql_stage':sstage,'graph_source_id':gr['id'],'sql_source_id':sr['id'],
    'graph_selected':gs,'sql_selected':ss,'graph_receipt_sha':dg(gr),'sql_receipt_sha':dg(sr),
    'join_receipt_sha':dg(jr),'origin_mode':mode}
  self.entries.append(entry)
  return jr['label'],rec
