"""R067B: early learned reuse after REAL normalize/context, before prepare.

This module modifies only the declared Adapter/Controller types for EARLY arms.
No synthetic checkpoint or prepared graph is constructed on early reuse.
All audit/INITIAL/uncertain requests use the normal downstream controller.
"""
from __future__ import annotations
import json
from typing import Any

MAX_ID_JSON = 4096
MAX_PREPARE_BYTES = 99_999


def install(rt):
    c = rt.c
    clone,need,canon = c.clone,c.need,c.canon
    original_adapter, original_controller = rt.Adapter,rt.Controller

    class EarlyAdapter(original_adapter):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self._r067_prefix=None
        def prefix(self, request, mode):
            need(self._r067_prefix is None,'PREFIX_ALREADY_PENDING')
            trace=[];cps=[];ident=request['request_id']
            def remember(i,name,state,mutable):
                trace.append(dict(stage_index=i,stage_name=name,network_service_invocation=True,
                                  side_effect_free=True,mutable_fields=mutable))
                cps.append(self.store.add_checkpoint(request_id=ident,stage_index=i,stage_name=name,
                              state=state,trace=clone(trace),safe=True))
            n=self.client.post(self.endpoints.normalize,{'request':request},mode=mode,service='normalize')
            need(n.get('request')==request and n.get('stage')=='normalize' and n.get('side_effect_free') is True,
                 'EARLY_NORMALIZE_INVALID')
            remember(1,'normalize',n,list(rt.RAW))
            ctx=self.client.post(self.endpoints.context,{'request':n['request']},mode=mode,service='context')
            need(ctx.get('request')==request and ctx.get('stage')=='context' and ctx.get('side_effect_free') is True,
                 'EARLY_CONTEXT_INVALID')
            remember(2,'context',ctx,list(rt.RAW))
            return ctx,trace,cps

        def execute_to_pre_origin(self,request,*,mode,request_id=None,store_checkpoints=True):
            carry=self._r067_prefix
            if carry is None:
                return super().execute_to_pre_origin(request,mode=mode,request_id=request_id,store_checkpoints=store_checkpoints)
            self._r067_prefix=None
            stored_request,ctx,trace,cps,oldmode=carry
            need(store_checkpoints and (request_id is None or request_id==request['request_id'])
                 and request==stored_request and mode==oldmode,'UNSAFE_EARLY_PREFIX_REPLAY')
            prepared=self.client.post(self.endpoints.prepare,{'contextual':ctx},mode=mode,service='prepare')
            self.cfg.check_prepared(prepared)
            trace.append(dict(stage_index=3,stage_name='pre_origin',network_service_invocation=True,
                              side_effect_free=True,mutable_fields=['amount']))
            cps.append(self.store.add_checkpoint(request_id=request['request_id'],stage_index=3,
                          stage_name='pre_origin',state=prepared,trace=clone(trace),safe=True))
            return prepared,trace,cps

    class EarlyController(original_controller):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.r067_stats=dict(shortcuts=0,early_fallbacks=0,not_applicable=0,qualified=0)
            self._pin={}
            self._proofs={}
            cfg=self.adapter.cfg
            # QUALIFY in measured setup from the ACTUAL mutable configuration.
            self._cfg_pin=canon(cfg.p)
            for tenant in cfg.p['tenants']:
                spec=cfg.spec(tenant);dig=rt.f.digest(spec)
                need(cfg.context(tenant)=='flow:'+dig,'CONTEXT_PIN_MISMATCH')
                need(set(spec)=={'n','source','sink','edges'},'UNKNOWN_SPEC_SCHEMA')
                need(type(spec['n']) is int and 2<=spec['n']<=1024 and
                     type(spec['source']) is int and type(spec['sink']) is int and
                     0<=spec['source']<spec['n'] and 0<=spec['sink']<spec['n'] and
                     spec['source']!=spec['sink'],'UNKNOWN_TOPOLOGY_BOUNDS')
                need(type(spec['edges']) is list and len(spec['edges'])<=5000,'UNKNOWN_EDGE_BUDGET')
                directed=set()
                for edge in spec['edges']:
                    need(type(edge) is list and len(edge)==3,'UNKNOWN_EDGE_SCHEMA')
                    u,v,x=edge
                    need(type(u) is type(v) is int and 0<=u<spec['n'] and 0<=v<spec['n'] and u!=v,
                         'INVALID_TEMPLATE_ENDPOINTS')
                    need((u,v) not in directed and (v,u) not in directed,'AMBIGUOUS_TEMPLATE_EDGES')
                    directed.add((u,v))
                    if type(x) is int:
                        need(0<=x<=10000,'TEMPLATE_CAPACITY_INVALID')
                    else:
                        need(type(x) is dict and (x=={'field':'balance'} or
                             x=={'field':'credit','gate':'vip'}),'UNKNOWN_EDGE_TRANSFORM')
                # Upper bound for the wire payload of a *hypothetical* prepare.
                # Built ONCE per cold task. It is NOT an execution or a checkpoint.
                demo=cfg.request(tenant,'X'*MAX_ID_JSON,[10000,10000,10000,False])
                mock=cfg.prepared(dict(request=demo,stage='context',topology=spec,topology_sha256=dig,
                                       side_effect_free=True))
                size=len(canon({'contextual':dict(request=demo,stage='context',topology=spec,
                                                topology_sha256=dig,side_effect_free=True)}).encode())
                output_size=len(canon(mock).encode())
                need(max(size,output_size)<MAX_PREPARE_BYTES,'UNPROVEN_PREPARE_BOUND')
                self._pin[tenant]=dict(topology=clone(spec), digest=dig, context=cfg.context(tenant),
                                       version=cfg.p['version'], signature=cfg.p['side_effect_signature'],
                                       max_prepare_bytes=max(size,output_size))
            self.r067_stats['qualified']=len(self._pin)

        def _check_context(self,request,ctx):
            cfg=self.adapter.cfg
            need(canon(cfg.p)==self._cfg_pin,'CONFIGURATION_DRIFT')
            cfg.validate_request(request)
            tenant=request['tenant_id']
            need(tenant in self._pin,'UNQUALIFIED_TENANT')
            pin=self._pin[tenant]
            need(request['node_version']==pin['version'] and request['execution_context']==pin['context']
                 and cfg.context(tenant)==pin['context'],'STALE_CONTEXT')
            need(ctx.get('request')==request and ctx.get('topology')==pin['topology'] and
                 ctx.get('topology_sha256')==pin['digest'] and rt.f.digest(ctx['topology'])==pin['digest'],
                 'EARLY_CONTEXT_PIN_MISMATCH')
            need(len(canon(request['request_id']))<=MAX_ID_JSON,
                 'REQUEST_ID_OUTSIDE_QUALIFIED_BOUND')
            return dict(request=clone(request),node_version=pin['version'],tenant_id=tenant,
                        execution_context=pin['context'],side_effect_signature=pin['signature'])

        def _early_route(self,view):
            # One fresh SQL snapshot + the same global ACTIVE match predicate as route().
            with self.store.tx():
                eligible=[]
                for row in self.store.all('classes'):
                    okay,_=self.supports(row['support'],view)
                    if okay and row['status']=='ACTIVE' and c.b.eval_relation(row['predicate'],view['request']):
                        eligible.append(row)
                if len(eligible)!=1: return None
                row=eligible[0]
                if row['generation']<=0 or row['parent_id'] is None: return None
                # Fresh SQL on EVERY eligibility decision; expensive full JSON
                # provenance is decoded once only while exact SQL text stays equal.
                b_raw=self.store.conn.execute('SELECT data_json FROM p1_branches WHERE id=?',
                            (row['branch'],)).fetchone()
                if b_raw is None:return None
                state=self.store.branch_state(row['branch'])
                if state!='ACTIVE':return None
                cache=self._proofs.get(row['class_id'])
                if cache is not None and cache['class']==row and cache['branch_raw']==b_raw[0]:
                    cycle_id=cache['cycle_id']
                    cached_valid=True
                else:
                    branch=json.loads(b_raw[0]);cycle_id=branch.get('current_cycle')
                    cached_valid=False
                    if (branch['root']!=row['parent_id'] or branch['state']!='ACTIVE'
                        or cycle_id is None):return None
                cy_raw=self.store.conn.execute('SELECT data_json FROM p1_cycles WHERE id=?',
                                               (cycle_id,)).fetchone()
                src_raw=self.store.conn.execute('SELECT data_json FROM p1_executions WHERE id=?',
                                               (row['source_execution_id'],)).fetchone()
                if cy_raw is None or src_raw is None:return None
                if (cached_valid and cache['cycle_raw']==cy_raw[0] and
                    cache['source_raw']==src_raw[0]):
                    pass  # Full original proof remains byte-exact and current.
                else:
                    cycle=json.loads(cy_raw[0]);source=json.loads(src_raw[0])
                    if (cycle['branch']!=row['branch'] or cycle['generation']!=row['generation']
                        or cycle.get('passed') is not True or cycle['state']!='ACTIVE'
                        or row['class_id'] not in cycle['children']):return None
                    if (source['source_kind']!='REAL_ORIGIN' or
                        source['result']!=row['stored_result'] or
                        source.get('origin_http_seq') is None or
                        not source.get('checkpoint_ids')):return None
                    # At most two active class proofs; store only exact immutable text.
                    self._proofs[row['class_id']]=dict(
                        **{'class':clone(row),'branch_raw':b_raw[0],'cycle_raw':cy_raw[0],
                           'source_raw':src_raw[0],'cycle_id':cycle_id})
                    if len(self._proofs)>8:
                        self._proofs.pop(next(iter(self._proofs)))
                answer=dict(route='REUSE',class_id=row['class_id'],branch=row['branch'],
                            class_revision=row['revision'],generation=row['generation'],
                            source_execution_id=row['source_execution_id'],result=row['stored_result'],
                            predicate=clone(row['predicate']),support=clone(row['support']))
                self.store.emit('ROUTE_DECIDED',{'request':view['request'],'decision':answer},'1i,10,R067B')
                return answer

        def handle(self,request,*,audit=None,learn=True):
            # audit None is NOT an audited-negative decision. Call legacy path.
            if audit is not False or not learn:
                self.r067_stats['not_applicable']+=1
                return super().handle(request,audit=audit,learn=learn)
            need(isinstance(request.get('request_id'),str),'REQUEST_ID_REQUIRED')
            need(all(type(request.get(f)) is (bool if f=='vip' else int) for f in rt.RAW),
                 'INPUT_SCHEMA_NOT_SUPPORTED')
            ident=request['request_id']
            need(not self.store.conn.execute('SELECT 1 FROM p1_executions WHERE id=?',(ident,)).fetchone(),
                 'DUPLICATE_EXECUTION_ID')
            ctx,trace,cps=self.adapter.prefix(request,ident+'/PREPARE')
            view=self._check_context(request,ctx)
            route=self._early_route(view)
            if route is None:
                self.r067_stats['early_fallbacks']+=1
                need(self.adapter._r067_prefix is None,'STALE_PREFIX')
                self.adapter._r067_prefix=(clone(request),ctx,trace,cps,ident+'/PREPARE')
                try:
                    return super().handle(request,audit=audit,learn=learn)
                finally:
                    # Cannot accidentally reuse a prefix after a failed downstream call.
                    self.adapter._r067_prefix=None
            self.r067_stats['shortcuts']+=1
            execution=dict(id=ident,request=clone(request),routing_view=view,
                           context_binding=dict(topology_sha256=ctx['topology_sha256'],
                                                version=request['node_version'],
                                                side_effect_signature=view['side_effect_signature']),
                           trace=trace,checkpoint_ids=cps,result=route['result'],route=route,
                           bypassed=True,source_kind='REUSED',execution_kind='EARLY_REUSE_AFTER_CONTEXT',
                           origin_http_seq=None,primary_origin_calls=0)
            self.store.put('executions',ident,execution,new=True)
            self.store.emit('PRIMARY_RESPONSE',execution,'1b,1i,R067B')
            return dict(execution_id=ident,primary_result=execution['result'],bypassed=True,
                        route=route,audit_result=None,mismatch=False,repair=None)

    rt.Adapter=EarlyAdapter
    rt.Controller=EarlyController
    return original_adapter,original_controller,EarlyAdapter,EarlyController
