"""Operational benchmark layer. Historical core files remain byte-identical.
Two declared changes: no duplicate FULL_EQUIVALENCE after each training probe;
no laboratory request artificially inserted while candidates are pending.
All H evidence, quarantine, real validation and operative audits stay charged.
"""
from __future__ import annotations
import dataclasses,json,threading,time
from pathlib import Path
import FLOW_ADAPTER_R060C as f
import SOLVER_R062A as solver
from WORKLOAD_R062A import RAW,canon,sha
c=f.core;b=c.b;need=c.need;clone=c.clone

class Configuration(f.Configuration):
    def __init__(self,p):
        super().__init__(p)
        # Static topology hashing once per cold arm, for ALL methods alike.
        self.contexts={t:'flow:'+f.digest(self.spec(t)) for t in p['tenants']}
    def context(self,tenant):return self.contexts[tenant]

class Services(f.Services):
    def origin(self,p):
        prepared=p['prepared'];self.cfg.check_prepared(prepared)
        need(p['request']==prepared['request'] and p['opaque_payload']==prepared['opaque_payload'],'ORIGIN_ENVELOPE')
        start=time.perf_counter_ns();result=solver.solve(prepared['flow_graph']);solver_ns=time.perf_counter_ns()-start
        label='ALLOW' if result['max_flow']>=prepared['request']['amount'] else 'DENY'
        with self.lock:
            self.calls+=1;receipt=self.calls
            self.cert.write(canon(dict(receipt=receipt,request=prepared['request'],graph_sha256=prepared['graph_sha256'],
                                 solver_ns=solver_ns,**result))+'\n');self.cert.flush()
        out=dict(result=label,node_version=self.cfg.p['version'],side_effect_signature=self.cfg.p['side_effect_signature'],receipt_id=receipt)
        # Practical white-box baseline is explicitly distinguished from label-only methods.
        if p.get('return_certificate',False):out['certificate']=result
        return out

class Adapter(f.FlowAdapter):
    def prepared_cached(self,request,contextual):
        # Local reuse of static compilation permitted to white-box solver baseline.
        st=clone(contextual);st['request']=clone(request)
        return self.cfg.prepared(st)
    def origin_certificate(self,prepared,*,mode):
        self.cfg.check_prepared(prepared)
        res=self.client.post(self.endpoints.origin,{'request':prepared['request'],
            'opaque_payload':prepared['opaque_payload'],'prepared':prepared,'return_certificate':True},
            mode=mode,service='opaque_origin')
        need(res.get('node_version')==prepared['node_version'] and res.get('side_effect_signature')==prepared['side_effect_signature'],'CERT_REFERENCE_CONTEXT')
        return res

class Controller(f.FlowController):
    def __init__(self,*args,replay='CHECKPOINT',**kwargs):
        super().__init__(*args,**kwargs);need(replay in ('CHECKPOINT','FULL'),'BAD_REPLAY');self.replay=replay
    def completed(self,request,mode):
        # Source executions are real, paid calls, taken from the explicit cold
        # input protocol. Neither a learned rule nor a label/certificate is loaded.
        r=dict(request)
        if mode.endswith('/SOURCE_E1'):r.update(dict(zip(RAW,self.protocol['sources'][0])))
        elif mode.endswith('/SOURCE_ALLOW'):r.update(dict(zip(RAW,self.protocol['sources'][1])))
        return super().completed(r,mode)
    def run_probe(self,branch,source,cp,replacements,hs,kind,index,selected=None):
        mode=branch['id']+'/PROBE/'+str(index)+'/'+kind
        if self.replay=='CHECKPOINT':
            prepared,result,wire=self.adapter.probe(cp['checkpoint_id'],branch,source,replacements,mode=mode+'/SUFFIX')
        else:
            # Matched ablative arm: SAME chosen coordinates and SAME source lineage,
            # but the physical call starts at the beginning, not at the checkpoint.
            need(not self.adapter.check(cp,branch,source,replacements),'UNSAFE_FULL_SOURCE')
            request=clone(source['prepared']['request']);request.update(replacements)
            begin=len(self.client.wire)
            prepared,_,_=self.adapter.execute_to_pre_origin(request,mode=mode+'/FULL_PROBE',store_checkpoints=False)
            result=self.adapter.execute_origin_from_prepared(prepared,mode=mode+'/FULL_PROBE')
            wire=list(range(begin+1,len(self.client.wire)+1))
        need(b.eval_relation(self.store.get('classes',branch['root'])['predicate'],prepared['request']),'PROBE_OUTSIDE_ROOT')
        after=c.filter_hs(hs,prepared['request'],result)
        row=dict(branch=branch['id'],pair_id=branch['pair']['id'],kind=kind,index=index,
                 checkpoint_id=cp['checkpoint_id'],source_execution_id=source['id'],stage=cp['stage_index'],
                 selected_delta_fields=selected,replacements=replacements,request=prepared['request'],
                 prepared=prepared,result=result,http_seq=wire[-1],probe_http=wire,replay=self.replay,
                 hypotheses_before=[dataclasses.asdict(h) for h in hs],
                 hypotheses_after=[dataclasses.asdict(h) for h in after])
        self.store.emit('PROBE_HTTP_OBSERVATION',row,'1f,1g,4,9,R062A')
        return row,after
    def stage_validate(self, ident, reason):
        need(len(self.store.all('cycles')) < self.max_cycles,'CYCLE_BUDGET')
        branch=self.store.get('branches',ident)
        hs=hypotheses(branch['hypotheses'])
        # Do not accept a supplied winner: recompute the full surviving family from
        # the actually recorded source/reference/probe responses before staging.
        consistent=language.family()
        need(branch['pair'] is not None and branch['observations'], 'NO_INFERENCE_PROVENANCE')
        for ob in branch['observations']:
            seq=ob['http_seq']
            need(1 <= seq <= len(self.client.wire), 'OBSERVATION_WITHOUT_WIRE_RECORD')
            wire=self.client.wire[seq-1]
            need(wire['service']=='opaque_origin' and wire.get('status')==200 and
                 wire.get('response',{}).get('result')==ob['result'] and
                 all(wire['payload']['request'][f]==ob['request'][f] for f in RAW),
                 'OBSERVATION_WIRE_MISMATCH')
            consistent=filter_hs(consistent,ob['request'],ob['result'])
        need([dataclasses.asdict(h) for h in consistent]==branch['hypotheses'],
             'HYPOTHESES_NOT_DERIVED_FROM_OBSERVATIONS')
        with self.store.tx():
            live=self.store.get('branches',ident)
            need(live['revision']==branch['revision'] and live['hypotheses']==branch['hypotheses'],'STALE_INFERENCE_COMMIT')
            before=self.store.snapshot()
            root=self.store.get('classes',branch['root'])
            for c in self.store.all('classes'):
                if c['class_id']==branch['root'] or c['parent_id']==branch['root']:
                    if c['status'] not in ('RETIRED','RETIRED_REPLACED'):
                        c['status']='RETIRED_REPLACED';c['revision']+=1
                        self.store.put('classes',c['class_id'],c)
            branch['revision']+=1
            gen=branch['revision']
            cycle_id=ident+'/CYCLE/'+str(gen)
            branch['current_cycle']=cycle_id
            children=[]
            for label in ('ALLOW','DENY') if hs else ():
                need(label in branch['source_results'],'NO_REAL_SOURCE_FOR_RESULT')
                source=self.store.get('executions',branch['source_results'][label])
                need(source['source_kind']=='REAL_ORIGIN' and source['result']==label,'UNPROVEN_RESULT_SOURCE')
                pred=language.compile_unanimous(root['predicate'],hs,label)
                c=dict(class_id=ident+'/G'+str(gen)+'/'+label,branch=ident,parent_id=branch['root'],
                       predicate=pred,stored_result=label,support=branch['envelope'],
                       status='PENDING_VALIDATION',revision=1,generation=gen,
                       source_execution_id=source['id'])
                self.store.put('classes',c['class_id'],c,new=True);children.append(c['class_id'])
            branch['state']='PENDING_VALIDATION' if hs else 'OFF_EMPTY_H'
            self.store.put('branches',ident,branch)
            cycle=dict(id=cycle_id,branch=ident,generation=gen,state=branch['state'],
                       hypotheses=branch['hypotheses'],pair_id=branch['pair']['id'],
                       children=children,reason=reason,validation=[],
                       outside_before={k:v['hash'] for k,v in before.items()
                                       if not(k==branch['root'] or v['class']['parent_id']==branch['root'])})
            self.store.put('cycles',cycle_id,cycle,new=True)
            self.store.emit('CANDIDATES_STAGED',{'cycle':cycle,'before':before,'after':self.store.snapshot()},'1h,5,6,11,12')
        if not hs:
            return {'status':'OFF_EMPTY_H','cycle':cycle_id,'remaining':0}
        # R062A: no synthetic PENDING test request in measured operation.
        return self.validate(ident,cycle_id)

hypotheses=c.hypotheses
filter_hs=c.filter_hs
language=c.language
