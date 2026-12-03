"""Bounded adapter bridge: ORIGINAL FlowAdapter.select/check/probe remain unmodified.
Metadata come from the known flow adapter, not origin's hidden decision rule.
Fault fixtures only corrupt local checkpoint copies and never change the origin.
"""
from __future__ import annotations
import copy,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'native_src'/'frozen'))
from FLOW_ADAPTER_R060C import FlowAdapter,Configuration,core
from COMMON_C5P import js,dg,AX
RAW=(*AX,'vip')
FIXTURES={'NONE','CP2_OLD_VERSION','ALL_BAD_CONTEXT'}

def require(ok,why):
    if not ok:raise ValueError('CP_C5R_'+why)

def source_catalog(source,epoch,tickets):
    result=[]
    for stage in (1,2,3):
        state=copy.deepcopy(source['states'][stage-1][1] if stage<3 else source['prepared'])
        trace=[{'stage_index':i,'stage_name':('normalize','context','pre_origin')[i-1],
                'network_service_invocation':True,'side_effect_free':True,
                'mutable_fields':list(RAW) if i<3 else ['amount']} for i in range(1,stage+1)]
        result.append({'checkpoint_id':tickets[stage],'request_id':source['request']['request_id'],
          'epoch':epoch,'stage_index':stage,'stage_name':trace[-1]['stage_name'],'state':state,
          'trace':trace,'safe':True,'state_sha256':dg(state),'mutable_fields':trace[-1]['mutable_fields']})
    return result

class MemoryStore:
    def __init__(self,catalog):self.catalog=copy.deepcopy(catalog);self.events=[]
    def checkpoints_for_request(self,ident):return [c for c in self.catalog if c['request_id']==ident]
    def get_checkpoint(self,ident):return next(c for c in self.catalog if c['checkpoint_id']==ident)
    def emit(self,op,detail,claim):self.events.append({'op':op,'detail':detail,'claim':claim})

class WireBridge:
    def __init__(self,http):self.http=http
    @property
    def wire(self):return self.http.events
    def post(self,url,payload,*,mode,service):return self.http.call(service,payload)

class GuardedFlowAdapter(FlowAdapter):
    def check(self,cp,branch,source,fields):
        if type(cp.get('stage_index')) is not int or cp['stage_index'] not in (1,2,3):return ['INVALID_STAGE']
        reasons=super().check(cp,branch,source,fields)
        if cp.get('epoch')!=source.get('epoch_id'):reasons.append('STALE_EPOCH')
        if cp.get('state_sha256')!=dg(cp['state']):reasons.append('STATE_HASH')
        if not set(fields)<=set(cp.get('mutable_fields',[])):reasons.append('DECLARED_FIELDS')
        for i,t in enumerate(cp['trace'],1):
            if t.get('mutable_fields')!=(list(RAW) if i<3 else ['amount']):reasons.append('TRACE_FIELD_METADATA')
        if cp.get('stage_name')!=('normalize','context','pre_origin')[cp['stage_index']-1]:reasons.append('STAGE_NAME')
        return sorted(set(reasons))

def plan(protocol,source,catalog,required,changes,fixture='NONE',http=None):
    require(type(required) is list and bool(required) and len(required)==len(set(required)) and set(required)<=set(AX),'REQUIRED_FIELDS')
    require(type(changes) is dict and bool(changes) and set(changes)<=set(required),'CHANGES_SCOPE')
    require(all(type(v) is int and 0<=v<=10000 for v in changes.values()),'CHANGE_TYPE')
    require(fixture in FIXTURES,'FIXTURE')
    altered=copy.deepcopy(catalog)
    for cp in altered:
        if fixture=='CP2_OLD_VERSION' and cp['stage_index']==2:
            cp['state']['request']['node_version']='INJECTED_OLD_VERSION'
        if fixture=='ALL_BAD_CONTEXT':cp['state']['request']['execution_context']='INJECTED_BAD_CONTEXT'
        if (fixture=='CP2_OLD_VERSION' and cp['stage_index']==2) or fixture=='ALL_BAD_CONTEXT':
            cp['state_sha256']=dg(cp['state'])
    store=MemoryStore(altered);cfg=Configuration(protocol)
    env={'node_version':protocol['version'],'tenant_id':'MESH_2','execution_context':cfg.context('MESH_2'),
         'side_effect_signature':protocol['side_effect_signature'],
         'numeric_ranges':{k:[0,10000] for k in AX},'vip_domain':[True,True]}
    branch={'id':'CURRENT_E1_BRANCH','envelope':env}
    endpoints=core.b.WorkflowEndpoints('normalize','context','prepare','opaque_origin')
    adapter=GuardedFlowAdapter(cfg=cfg,endpoints=endpoints,store=store,client=WireBridge(http))
    selected=None;error=None
    try:selected=adapter.select(branch,source,required)
    except core.Refusal as exc:
        require(str(exc)=='NO_LEGAL_E1_CHECKPOINT','UNEXPECTED_REFUSAL');error=str(exc)
    require(len(store.events)==1,'SELECTION_EVENT')
    record={**store.events[0]['detail'],'fixture':fixture,'catalog':altered,
            'engine':'FROZEN_FLOW_ADAPTER_CHECK_PROBE_AND_INHERITED_SELECT','error':error}
    return adapter,branch,store,selected,record

def execute(protocol,source,catalog,required,changes,fixture,http):
    adapter,branch,store,selected,record=plan(protocol,source,catalog,required,changes,fixture,http)
    if selected is None:return record,None
    prepared,label,seqs=adapter.probe(selected['checkpoint_id'],branch,source,changes,mode='C5R_PAID_PROBE')
    expected={k:source['request'][k] for k in RAW};expected.update(changes)
    require(prepared['opaque_payload']==expected and all(prepared['request'][k]==v for k,v in expected.items()),'DUAL_AFTER_RESUME')
    return record,{'prepared':prepared,'label':label,'seqs':seqs,'stage':selected['stage_index'],
                   'checkpoint_id':selected['checkpoint_id']}
