"""New process adapter; R060C registers the two initial source classes as independent repair families.
Wire names balance/credit/amount/vip map to cap_A/cap_B/demand/enable_B.
A graph is a derived preparation, not another spelling of the learned relation.
"""
from __future__ import annotations
import json,threading
from pathlib import Path
import P1_INTEGRATED_R060C as core
from FLOW_SOLVER_R060A import materialize,solve,digest,canonical
b=core.b;need=core.need;clone=core.clone;RAW=core.RAW

class Configuration:
    def __init__(self,p):self.p=p
    def spec(self,tenant):return self.p['profile_definitions'][self.p['tenants'][tenant]]
    def context(self,tenant):return 'flow:'+digest(self.spec(tenant))
    def request(self,tenant,ident,coords):
        r=dict(zip(RAW,coords));r.update(request_id=ident,tenant_id=tenant,node_version=self.p['version'],execution_context=self.context(tenant))
        return r
    def validate_request(self,r):
        need(isinstance(r,dict) and isinstance(r.get('request_id'),str),'FLOW_REQUEST')
        need(all(type(r.get(f)) is (bool if f=='vip' else int) for f in RAW),'FLOW_COORDINATES')
        need(all(0<=r[f]<=10000 for f in RAW[:3]),'FLOW_INPUT_BOUNDS')
        need(r.get('tenant_id') in self.p['tenants'],'UNKNOWN_TOPOLOGY')
        need(r.get('node_version')==self.p['version'] and r.get('execution_context')==self.context(r['tenant_id']),'FLOW_CONTEXT_VERSION')
    def prepared(self,contextual):
        r=contextual['request'];self.validate_request(r)
        need(contextual['topology']==self.spec(r['tenant_id']) and contextual['topology_sha256']==digest(contextual['topology']),'FLOW_STATIC_TOPOLOGY')
        graph=materialize(contextual['topology'],r)
        return dict(request=clone(r),stage='prepare',opaque_payload={f:r[f] for f in RAW},
                    node_version=r['node_version'],tenant_id=r['tenant_id'],execution_context=r['execution_context'],
                    side_effect_signature=self.p['side_effect_signature'],flow_graph=graph,graph_sha256=digest(graph),
                    topology_sha256=contextual['topology_sha256'],mutable_raw_coordinates=['amount'],
                    exposed_runtime_dependencies=list(RAW),exposed_relation_dependencies=[],side_effect_free=True)
    def check_prepared(self,p):
        r=p['request'];self.validate_request(r)
        need(all(type(p['opaque_payload'].get(f)) is type(r[f]) and p['opaque_payload'].get(f)==r[f] for f in RAW),'FLOW_DUAL_MISMATCH')
        need(all(p.get(f)==r[f] for f in ('tenant_id','node_version','execution_context')) and p.get('side_effect_signature')==self.p['side_effect_signature'],'FLOW_PREPARED_CONTEXT')
        expected=materialize(self.spec(r['tenant_id']),r)
        need(p.get('flow_graph')==expected and p.get('graph_sha256')==digest(expected),'DERIVED_GRAPH_MISMATCH')
        need(p.get('topology_sha256')==digest(self.spec(r['tenant_id'])),'TOPOLOGY_HASH_MISMATCH')

class Services:
    def __init__(self,cfg,cert_path):
        self.cfg=cfg;self.lock=threading.Lock();self.calls=0;self.cert=cert_path.open('x',encoding='utf-8')
    def normalize(self,p):
        r=clone(p['request']);self.cfg.validate_request(r)
        return dict(request=r,stage='normalize',schema='flow-request-v1',side_effect_free=True)
    def context(self,p):
        r=clone(p['request']);self.cfg.validate_request(r);s=clone(self.cfg.spec(r['tenant_id']))
        return dict(request=r,stage='context',topology=s,topology_sha256=digest(s),side_effect_free=True)
    def prepare(self,p):return self.cfg.prepared(p['contextual'])
    def origin(self,p):
        prepared=p['prepared'];self.cfg.check_prepared(prepared)
        need(p['request']==prepared['request'] and p['opaque_payload']==prepared['opaque_payload'],'FLOW_ORIGIN_ENVELOPE')
        result=solve(prepared['flow_graph'])
        label='ALLOW' if result['max_flow']>=prepared['request']['amount'] else 'DENY'
        with self.lock:
            self.calls+=1;receipt=self.calls
            evidence=dict(receipt=receipt,request=prepared['request'],graph_sha256=prepared['graph_sha256'],**result)
            self.cert.write(canonical(evidence)+'\n');self.cert.flush()
        # The controller only receives the label and reference metadata, not a cut/flow/predicate.
        return dict(result=label,node_version=self.cfg.p['version'],side_effect_signature=self.cfg.p['side_effect_signature'],receipt_id=receipt)
    def close(self):self.cert.close()

class FlowAdapter(core.Adapter):
    def __init__(self,*,cfg,**kwargs):super().__init__(**kwargs);self.cfg=cfg
    def execute_to_pre_origin(self,request,*,mode,request_id=None,store_checkpoints=True):
        ident=request_id or request['request_id'];trace=[];cps=[]
        def remember(i,name,st,mutable):
            trace.append(dict(stage_index=i,stage_name=name,network_service_invocation=True,side_effect_free=True,mutable_fields=mutable))
            if store_checkpoints:cps.append(self.store.add_checkpoint(request_id=ident,stage_index=i,stage_name=name,state=st,trace=clone(trace),safe=True))
        n=self.client.post(self.endpoints.normalize,{'request':request},mode=mode,service='normalize');remember(1,'normalize',n,list(RAW))
        c=self.client.post(self.endpoints.context,{'request':n['request']},mode=mode,service='context');remember(2,'context',c,list(RAW))
        p=self.client.post(self.endpoints.prepare,{'contextual':c},mode=mode,service='prepare');self.cfg.check_prepared(p);remember(3,'pre_origin',p,['amount'])
        return p,trace,cps
    def execute_origin_from_prepared(self,prepared,*,mode):
        self.cfg.check_prepared(prepared)
        res=self.client.post(self.endpoints.origin,{'request':prepared['request'],'opaque_payload':prepared['opaque_payload'],'prepared':prepared},mode=mode,service='opaque_origin')
        need(res.get('node_version')==prepared['node_version'] and res.get('side_effect_signature')==prepared['side_effect_signature'],'REFERENCE_CONTEXT_MISMATCH')
        need(res.get('result') in ('ALLOW','DENY'),'UNSUPPORTED_FLOW_LABEL')
        return res['result']
    def check(self,cp,branch,source,fields):
        reasons=[]
        try:
            st=cp['state'];r=st['request'];stage=cp['stage_index']
            if cp['request_id']!=source['request']['request_id'] or r!=source['prepared']['request']:reasons.append('WRONG_E1_PROVENANCE')
            if not cp['safe']:reasons.append('MARKED_UNSAFE')
            self.cfg.validate_request(r)
            if not core.Controller.supports(branch['envelope'],source['prepared'])[0]:reasons.append('SOURCE_OUT_OF_SCOPE')
            if stage not in (1,2,3) or [t['stage_index'] for t in cp['trace']]!=list(range(1,stage+1)):reasons.append('BAD_PREFIX')
            if not set(fields).issubset(RAW):reasons.append('UNSUPPORTED_FIELDS')
            allowed={1:{'request','stage','schema','side_effect_free'},2:{'request','stage','topology','topology_sha256','side_effect_free'},3:set(self.cfg.prepared({'request':r,'topology':self.cfg.spec(r['tenant_id']),'topology_sha256':digest(self.cfg.spec(r['tenant_id']))}))}
            if set(st)!=allowed[stage]:reasons.append('UNDECLARED_OR_MISSING_STATE_FIELDS')
            if not st.get('side_effect_free'):reasons.append('IMPURE_STATE')
            if stage==2 and (st['topology']!=self.cfg.spec(r['tenant_id']) or st['topology_sha256']!=digest(st['topology'])):reasons.append('STATIC_TOPOLOGY_CHANGED')
            if stage==3:
                self.cfg.check_prepared(st)
                if set(fields)-{'amount'}:reasons.append('REPREPARE_REQUIRED_FOR_DERIVED_GRAPH')
        except (KeyError,TypeError,ValueError,core.Refusal) as exc:reasons.append('INVALID_CHECKPOINT:'+str(exc))
        return sorted(set(reasons))
    def probe(self,cp_id,branch,source,replacements,*,mode):
        cp=self.store.get_checkpoint(cp_id)
        need(not self.check(cp,branch,source,replacements),'UNSAFE_FLOW_RESTORE')
        st=clone(cp['state']);st['request'].update(replacements)
        for f in RAW:need(st['request'][f]==replacements.get(f,source['prepared']['request'][f]),'FLOW_UNSELECTED_FIELD_CHANGED')
        start=len(self.client.wire)
        if cp['stage_index']==1:st=self.client.post(self.endpoints.context,{'request':st['request']},mode=mode,service='context')
        if cp['stage_index']<=2:st=self.client.post(self.endpoints.prepare,{'contextual':st},mode=mode,service='prepare')
        else:st['opaque_payload'].update({f:v for f,v in replacements.items() if f in RAW})
        self.cfg.check_prepared(st)
        y=self.execute_origin_from_prepared(st,mode=mode)
        return clone(st),y,list(range(start+1,len(self.client.wire)+1))

class FlowController(core.Controller):
    """Only source context/metadata are adapted. Learning and control inherited from R060C."""
    def envelope(self,tenant):
        e=super().envelope(tenant);e.update(node_version=self.adapter.cfg.p['version'],execution_context=self.adapter.cfg.context(tenant),side_effect_signature=self.adapter.cfg.p['side_effect_signature'])
        return e
    def completed(self,request,mode):
        r=dict(request);r.update(node_version=self.adapter.cfg.p['version'],execution_context=self.adapter.cfg.context(r['tenant_id']))
        return super().completed(r,mode)
