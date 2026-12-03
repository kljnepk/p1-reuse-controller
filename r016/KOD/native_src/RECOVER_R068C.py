"""R068C: bounded, evidence-driven exception-language extension after R068B.

Research-only: one active, independent, synthetic fixed version, serial controller.
The oracle rule is NEVER imported or consulted by this controller. A local
axis-aligned exception is *inferred from paid, replay-checked HTTP probes*.
Old learned ALLOW/DENY predicates remain the default partition. Fail closed.
"""
from __future__ import annotations
import itertools, json, hashlib
from typing import Any

AXES=('balance','credit','amount')
MAX_WALK=16
MAX_VOLUME=512
MIN_VALIDATION=12

def box_match(request, bounds, vip):
    return request['vip'] is vip and all(lo<=request[k]<=hi for k,(lo,hi) in bounds.items())

def box_relation(bounds,vip):
    """Use the existing executable predicate grammar, no evaluator monkeypatch."""
    components=[dict(kind='field_eq',field='vip',value=vip)]
    for field in AXES:
        a,b=bounds[field]
        components.append(dict(kind='or',args=[dict(kind='field_eq',field=field,value=x)
                                                for x in range(a,b+1)]))
    return dict(kind='and',args=components)

def and_rel(*args):return dict(kind='and',args=list(args))
def not_rel(arg):return dict(kind='not',arg=arg)

def install(rt):
    c=rt.c
    need,clone,canon=c.need,c.clone,c.canon
    parent=rt.Controller

    class RecoveryController(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.store.conn.execute('CREATE TABLE IF NOT EXISTS p1_r068c_recoveries '
                                    '(id TEXT PRIMARY KEY, data_json TEXT NOT NULL)')

        def _recovery_row(self,ident):
            r=self.store.conn.execute('SELECT data_json FROM p1_r068c_recoveries WHERE id=?',(ident,)).fetchone()
            return json.loads(r[0]) if r else None

        def _recovery_write(self,ident,row,new=False):
            sql='INSERT INTO p1_r068c_recoveries(id,data_json) VALUES(?,?)'
            if not new:sql+=' ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json'
            self.store.conn.execute(sql,(ident,canon(row)))

        def _recover_precondition(self,ident):
            need(type(ident) is str and ident and len(ident)<4000,'INVALID_RECOVERY_ID')
            need(self._recovery_row(ident) is None,'RECOVERY_ALREADY_STARTED')
            old=self.store.get('executions',ident)
            review=self._review(ident)
            need(review and review['status']=='MISMATCH_QUARANTINED' and
                 review['repair']['status']=='OFF_EMPTY_H' and
                 review['previously_issued_error'] is True,'NO_PROVEN_FAILED_LATE_REUSE')
            need(old['execution_kind']=='EARLY_REUSE_AFTER_CONTEXT' and
                 old['result']=='ALLOW' and old.get('prepared') is None and
                 len(old['checkpoint_ids'])==2 and old['bypassed'] is True,'EARLY_SOURCE_FALSIFIED')
            route=old['route']
            need(route['route']=='REUSE' and route['generation']>0,'RECOVERY_UNLEARNED_ROUTE')
            branch=self.store.get('branches',route['branch'])
            need(branch['state']=='OFF_EMPTY_H' and branch['hypotheses']==[] and
                 branch['current_cycle'] is not None,'RECOVERY_FAMILY_NOT_QUARANTINED')
            source=self.store.get('executions',route['source_execution_id'])
            reference=self.store.get('executions',review['reference_id'])
            need(source['source_kind']=='REAL_ORIGIN' and source['result']=='ALLOW' and
                 len(source['checkpoint_ids'])==3 and source['origin_http_seq'] is not None,
                 'NOT_REAL_PROVEN_E1')
            need(reference['source_kind']=='REAL_ORIGIN' and reference['result']=='DENY' and
                 reference['execution_kind']=='R068A_DELAYED_REAL_REFERENCE' and
                 reference['verified_for_execution_id']==ident and
                 len(reference['checkpoint_ids'])==3,'NOT_TRUE_LATE_REFERENCE')
            need(old['request']['request_id']==ident and
                 all(old['request'][k]==reference['request'][k] for k in rt.RAW+('node_version','tenant_id','execution_context')),
                 'CONTEXT_CHANGED')
            need(canon(self.adapter.cfg.p)==self._cfg_pin and
                 self._check_context(old['request'],dict(old['context_binding'],request=old['request'],
                         topology=self._pin[old['request']['tenant_id']]['topology'])),
                 'CONFIGURATION_CHANGED')
            need(self.supports(branch['envelope'],reference['prepared'])[0],
                 'OUTSIDE_REGISTERED_ENVELOPE')
            cp=self.adapter.select(branch,source,set(rt.RAW))
            need(cp['request_id']==source['request']['request_id'] and cp['stage_index'] in (1,2),
                 'NO_LEGAL_REPLAY_CHECKPOINT')
            baseline=[]
            for label in ('ALLOW','DENY'):
                cid=branch['id']+'/G1/'+label
                cl=self.store.get('classes',cid)
                need(cl['stored_result']==label and cl['generation']==1 and
                     cl['status']=='RETIRED_REPLACED' and cl['parent_id']==branch['root'],
                     'MISSING_OLD_LEARNED_PARTITION')
                s=self.store.get('executions',cl['source_execution_id'])
                need(s['source_kind']=='REAL_ORIGIN' and s['result']==label and
                     s.get('origin_http_seq') is not None,'UNPROVEN_OLD_CLASS_SOURCE')
                baseline.append(cl)
            old_allow,old_deny=baseline
            need(route['class_id']==old_allow['class_id'] and
                 c.b.eval_relation(old_allow['predicate'],old['request']) and
                 not c.b.eval_relation(old_deny['predicate'],old['request']),
                 'MISMATCH_NOT_IN_PRIOR_ALLOW_REGION')
            return old,review,branch,source,reference,cp,old_allow,old_deny

        def update_family(self,ident,reference,reason):
            branch=self.store.get('branches',ident)
            if branch.get('r068c_exception_language'):
                # A later surprise cannot be squeezed into the legacy R060B H.
                self.disable(ident,'OFF_R068C_NEW_CONTRADICTION','EXCEPTION_LANGUAGE_REQUIRES_NEW_CYCLE')
                self.store.emit('R068C_EXCEPTION_FUTURE_MISMATCH',dict(branch=ident,reason=reason,
                                reference=reference['id']),'R068C,7')
                return dict(status='OFF_R068C_NEW_CONTRADICTION',remaining=0)
            return super().update_family(ident,reference,reason)

        def recover_exception(self,ident):
            old,review,branch,source,reference,cp,old_allow,old_deny=self._recover_precondition(ident)
            before={cl['class_id']:c.hash_json(cl) for cl in self.store.all('classes')
                    if cl['branch']!=branch['id']}
            pivot=clone(reference['request'])
            H=dict(language='R068C_BOUNDED_BOX_V1',axes=list(AXES),max_walk=MAX_WALK,
                   max_volume=MAX_VOLUME,seed={k:pivot[k] for k in (*AXES,'vip')},
                   status='LEARNING_UNCOMMITTED')
            row=dict(id=ident,branch=branch['id'],status='LEARNING',
                     original_e1=source['id'],original_e1_checkpoint=cp['checkpoint_id'],
                     late_reference=reference['id'],late_ref_http_seq=reference['origin_http_seq'],
                     source_e1_checkpoint_ids=clone(source['checkpoint_ids']),
                     old_early_checkpoint_ids=clone(old['checkpoint_ids']),
                     old_class_ids=[old_allow['class_id'],old_deny['class_id']],
                     selection=[],validation=[],hypothesis=H,
                     previous_issued_error=True,model_assumption='SINGLE_CONNECTED_AXIS_ALIGNED_EXCEPTION')
            with self.store.tx():
                self._recovery_write(ident,row,new=True)
                self.store.emit('R068C_RECOVERY_STARTED',dict(id=ident,branch=branch['id'],
                    e1=source['id'],cp=cp['checkpoint_id'],late=reference['id'],h=H),
                    '1d,1e,R068C')
            seen={tuple(pivot[k] for k in rt.RAW)}
            # Every selected point is a REAL checkpoint replay + real HTTP origin,
            # followed by a second independent full replay for equivalence.
            def paid(request,kind):
                key=tuple(request[k] for k in rt.RAW)
                need(key not in seen,'DUPLICATE_RECOVERY_PROBE')
                need(c.b.eval_relation(self.store.get('classes',branch['root'])['predicate'],request),
                     'PROBE_OUTSIDE_E1_ROOT')
                self.adapter.cfg.validate_request(request)
                ob,_=self.run_probe(branch,source,cp,{k:request[k] for k in rt.RAW},[],
                                    'R068C_'+kind,len(row['selection'])+1)
                # Current R062A runtime intentionally omits duplicate replay from run_probe.
                # R068C pays its own separate FULL equivalence origin observation.
                fresh_before=len(self.client.wire)
                complete,_,_=self.adapter.execute_to_pre_origin(clone(ob['request']),
                        mode=branch['id']+'/R068C_FULL_CONTROL/'+str(len(row['selection'])+1),
                        store_checkpoints=False)
                full_result=self.adapter.execute_origin_from_prepared(complete,
                        mode=branch['id']+'/R068C_FULL_CONTROL/'+str(len(row['selection'])+1))
                full_wire=list(range(fresh_before+1,len(self.client.wire)+1))
                need(ob['source_execution_id']==source['id'] and
                     ob['checkpoint_id']==cp['checkpoint_id'] and
                     ob['result']==full_result and
                     ob['prepared']['request']==complete['request'] and
                     ob['prepared']['opaque_payload']==complete['opaque_payload'] and
                     [self.client.wire[n-1]['service'] for n in full_wire]==
                     ['normalize','context','prepare','opaque_origin'],
                     'PROBE_NOT_REPLAY_EQUIVALENT')
                seen.add(key)
                row['selection'].append(dict(kind=kind,request={k:request[k] for k in rt.RAW},
                        result=ob['result'],probe_http=ob['probe_http'],full_http=full_wire,
                        selected_delta_fields=ob['selected_delta_fields'],
                        checkpoint_id=cp['checkpoint_id']))
                with self.store.tx():
                    self._recovery_write(ident,row)
                    self.store.emit('R068C_PAID_SELECTION',row['selection'][-1],'1f,1g,R068C')
                return ob['result']
            try:
                need(reference['result']=='DENY','SEED_MUST_BE_DENY')
                toggled=clone(pivot);toggled['vip']=not pivot['vip']
                need(paid(toggled,'VIP_CONTROL')=='ALLOW','VIP_DID_NOT_SPLIT_EXCEPTION')
                bounds={}
                env=branch['envelope']['numeric_ranges']
                for axis in AXES:
                    center=pivot[axis]
                    lo_bound,hi_bound=env[axis]
                    ends=[]
                    for direction in (-1,1):
                        outer=None;inside=center
                        for n in range(1,MAX_WALK+2):
                            v=center+direction*n
                            need(lo_bound<=v<=hi_bound,'NO_BOUNDARY_WITHIN_SUPPORT')
                            probe=clone(pivot);probe[axis]=v
                            outcome=paid(probe,axis+('_LOW' if direction<0 else '_HIGH'))
                            if outcome=='DENY':inside=v
                            else:
                                outer=v;break
                        need(outer is not None,'BOUNDARY_NOT_FOUND_WITHIN_PROBE_BUDGET')
                        ends.append(inside)
                    bounds[axis]=[min(ends),max(ends)]
                volume=1
                for axis,(lo,hi) in bounds.items():
                    need(lo<=pivot[axis]<=hi,'BOX_DOES_NOT_CONTAIN_SEED')
                    width=hi-lo+1;need(width<=MAX_WALK,'BOX_TOO_WIDE')
                    volume*=width
                need(volume<=MAX_VOLUME and volume>=8,'BOX_VOLUME_UNQUALIFIED')
                rel=box_relation(bounds,pivot['vip'])
                root=self.store.get('classes',branch['root'])
                pred_allow=and_rel(clone(old_allow['predicate']),not_rel(rel))
                pred_deny_prior=clone(old_deny['predicate'])
                pred_deny_new=and_rel(clone(old_allow['predicate']),clone(rel))
                preds=(pred_allow,pred_deny_prior,pred_deny_new)
                # Learn from old evidence, the contradictory reference and every paid probe.
                all_observations=[]
                for a in branch['observations']:
                    all_observations.append((a['request'],a['result'],'PRIOR_HTTP'))
                all_observations.append((reference['request'],reference['result'],'LATE_HTTP'))
                all_observations.extend((s['request'],s['result'],'SELECTION_HTTP') for s in row['selection'])
                coverage=[0,0,0]
                for req,truth,kind in all_observations:
                    matches=[i for i,p in enumerate(preds) if c.b.eval_relation(p,req)]
                    need(len(matches)<=1,'AMBIGUOUS_OLD_PLUS_EXCEPTION')
                    if matches:
                        need(('ALLOW','DENY','DENY')[matches[0]]==truth,
                             'PREDICTED_CLASS_CONFLICTS_WITH_PHYSICAL_HTTP')
                        coverage[matches[0]]+=1
                need(coverage[0]>0 and coverage[1]>0 and coverage[2]>0,
                     'H_NOT_SUPPORTED_BY_ALL_THREE_EVIDENCE_CLASSES')
                H.update(status='BOUNDED_FROM_PAID_PROBES',bounds=bounds,volume=volume,
                         selection_count=len(row['selection']),evidence_coverage=coverage)
                row['hypothesis']=H
                with self.store.tx():
                    self._recovery_write(ident,row)
                    self.store.emit('R068C_H_EXTENDED_FROM_PROBES',clone(H),'1g,7,R068C')
                # Build independent held-out states, not reused selection coordinates.
                seed=set(seen)
                corner=list(itertools.product(*[(bounds[f][0],bounds[f][1]) for f in AXES]))
                valid=[]
                def maybe_sample(vals,vip,tag):
                    p=clone(pivot)
                    for k,v in zip(AXES,vals):p[k]=v
                    p['vip']=vip
                    key=tuple(p[k] for k in rt.RAW)
                    if key in seed or key in {tuple(v['request'][k] for k in rt.RAW) for v in valid}:return
                    if not c.b.eval_relation(root['predicate'],p):return
                    if not c.b.eval_relation(old_allow['predicate'],p):return
                    if c.b.eval_relation(old_deny['predicate'],p):return
                    valid.append(dict(request=p,kind=tag))
                for tup in corner:maybe_sample(tup,pivot['vip'],'CORNER')
                # Further interior points use deterministic offsets, but NEVER the oracle rule.
                for j in range(26):
                    tup=tuple(bounds[f][0]+((j*tuple((3,5,7))[k]+j*j//(k+2))%
                                                (bounds[f][1]-bounds[f][0]+1))
                              for k,f in enumerate(AXES))
                    maybe_sample(tup,pivot['vip'],'INTERIOR')
                for axis in AXES:
                    for side in (-1,1):
                        vals=[pivot[f] for f in AXES]
                        ix=AXES.index(axis)
                        vals[ix]=bounds[axis][0]-1 if side<0 else bounds[axis][1]+1
                        if not (env[axis][0]<=vals[ix]<=env[axis][1]):continue
                        # perturb a second coordinate to keep validation independent.
                        other=AXES[(ix+1)%3]
                        vals[AXES.index(other)]=bounds[other][0] if pivot[other]!=bounds[other][0] else bounds[other][1]
                        maybe_sample(vals,pivot['vip'],'BOUNDARY_GUARD')
                maybe_sample([bounds[f][0] for f in AXES],not pivot['vip'],'VIP_GUARD')
                need(len(valid)>=MIN_VALIDATION and
                     sum(v['kind']=='CORNER' for v in valid)>=6 and
                     sum(v['kind']=='BOUNDARY_GUARD' for v in valid)>=4 and
                     any(v['kind']=='VIP_GUARD' for v in valid),'NOT_ENOUGH_INDEPENDENT_VALIDATION')
                # Stage under pending status: no class can route during validation.
                with self.store.tx():
                    live=self.store.get('branches',branch['id'])
                    need(live['state']=='OFF_EMPTY_H' and live['revision']==branch['revision'],
                         'CONCURRENT_BRANCH_UPDATE')
                    generation=live['revision']+1
                    cycle_id=live['id']+'/CYCLE/'+str(generation)
                    source_denied=old_deny['source_execution_id']
                    anchors=[old_allow['source_execution_id'],source_denied,reference['id']]
                    labels=['ALLOW','DENY','DENY']
                    children=[]
                    for idx,(pred,label,source_id) in enumerate(zip(preds,labels,anchors)):
                        id=live['id']+'/G'+str(generation)+'/'+('ALLOW' if idx==0 else ('DENY_PRIOR' if idx==1 else 'DENY_EXCEPTION'))
                        new=dict(class_id=id,branch=live['id'],parent_id=live['root'],
                                 predicate=pred,stored_result=label,support=clone(live['envelope']),
                                 status='PENDING_VALIDATION',revision=1,generation=generation,
                                 source_execution_id=source_id)
                        self.store.put('classes',id,new,new=True)
                        children.append(id)
                    live['revision']=generation;live['current_cycle']=cycle_id
                    live['state']='PENDING_VALIDATION'
                    live['r068c_exception_language']=clone(H)
                    self.store.put('branches',live['id'],live)
                    cycle=dict(id=cycle_id,branch=live['id'],generation=generation,
                               state='PENDING_VALIDATION',passed=False,reason='R068C_RECOVER_AFTER_LATE_MISMATCH',
                               hypothesis=clone(H),children=children,validation=[],
                               selection_count=len(row['selection']),
                               outside_before=before)
                    self.store.put('cycles',cycle_id,cycle,new=True)
                    row['status']='PENDING_VALIDATION';row['cycle_id']=cycle_id
                    self._recovery_write(ident,row)
                    self.store.emit('R068C_CANDIDATES_STAGED',dict(cycle=cycle_id,
                                   children=children,hypothesis=H),'1h,5,R068C')
                # One real request while PENDING: routing must NOT use new classes.
                pending=clone(pivot);pending['request_id']=ident+'::R068C_PENDING'
                presp=self.handle(pending,audit=False,learn=False)
                need(not presp['bypassed'],'PENDING_CLASS_WAS_USED')
                validation=[]; counts=[0,0,0]
                for j,item in enumerate(valid,1):
                    req=clone(item['request']);req['request_id']=ident+'::R068C_VAL'+str(j)
                    predicted=None;which=None
                    for k,pred in enumerate(preds):
                        if c.b.eval_relation(pred,req):
                            need(which is None,'AMBIGUOUS_VALIDATION_PREDICATE')
                            predicted=labels[k];which=k
                    need(which is not None,'VALIDATION_OUTSIDE_LANGUAGE')
                    before_n=len(self.client.wire)
                    prepared,_,_=self.adapter.execute_to_pre_origin(req,mode=req['request_id'],store_checkpoints=False)
                    truth=self.adapter.execute_origin_from_prepared(prepared,mode=req['request_id'])
                    new_wire=self.client.wire[before_n:]
                    need([r['service'] for r in new_wire]==['normalize','context','prepare','opaque_origin'],
                         'VALIDATION_NOT_PHYSICAL')
                    need(predicted==truth,'INDEPENDENT_VALIDATION_CONTRADICTED_H')
                    counts[which]+=1
                    v=dict(request={k:req[k] for k in rt.RAW},kind=item['kind'],predicted=predicted,
                           truth=truth,http_seq=new_wire[-1]['seq'],class_id=which)
                    validation.append(v)
                    row['validation']=validation
                    with self.store.tx():
                        self._recovery_write(ident,row)
                        self.store.emit('R068C_INDEPENDENT_VALIDATION_HTTP',v,'5,R068C')
                need(len(validation)>=MIN_VALIDATION and counts[0]>=4 and counts[2]>=6,
                     'INSUFFICIENT_CLASS_VALIDATION_COVERAGE')
                # Prior DENY partition also has genuine, independent source witness.
                old_den_src=self.store.get('executions',old_deny['source_execution_id'])
                need(old_den_src['source_kind']=='REAL_ORIGIN' and
                     c.b.eval_relation(preds[1],old_den_src['request']) and
                     old_den_src['result']=='DENY','PRIOR_DENY_NOT_PRESERVED')
                with self.store.tx():
                    live=self.store.get('branches',branch['id'])
                    current=self.store.get('cycles',cycle_id)
                    need(live['state']=='PENDING_VALIDATION' and
                         current['state']=='PENDING_VALIDATION' and
                         live['current_cycle']==cycle_id and live['revision']==generation,
                         'STALE_RECOVERY_VALIDATION')
                    need(all(c.hash_json(o)==h for name,h in before.items()
                             for o in [self.store.get('classes',name)]),'UNRELATED_CLASSES_CHANGED')
                    for child in children:
                        cls=self.store.get('classes',child)
                        need(cls['status']=='PENDING_VALIDATION' and cls['generation']==generation,
                             'CANDIDATE_CHANGED')
                        cls['status']='ACTIVE';cls['revision']+=1
                        self.store.put('classes',child,cls)
                    live['state']='ACTIVE'
                    live['r068c_exception_language']['status']='VALIDATED_FINITE_CORPUS'
                    current.update(state='ACTIVE',passed=True,validation=validation,
                                   validation_coverage=counts)
                    self.store.put('cycles',cycle_id,current)
                    self.store.put('branches',live['id'],live)
                    row.update(status='ACTIVE_VALIDATED',validation=validation,coverage=counts,
                               activated_children=children)
                    self._recovery_write(ident,row)
                    self.store.emit('R068C_RECOVERY_VALIDATED',dict(cycle=cycle_id,
                                    children=children,coverage=counts,
                                    box=bounds,volume=volume,validation=validation),
                                    '1h,5,6,7,R068C')
                return dict(status='ACTIVE_VALIDATED',cycle=cycle_id,bounds=bounds,
                            volume=volume,selection=len(row['selection']),
                            validation=len(validation),children=children)
            except BaseException as exc:
                try:
                    with self.store.tx():
                        live=self.store.get('branches',branch['id'])
                        # Keep the family unavailable regardless of selection or validation failure.
                        for cls in self.store.all('classes'):
                            if cls['branch']==branch['id'] and cls['status'] in ('ACTIVE','PENDING_VALIDATION'):
                                cls['status']='QUARANTINED_R068C_ABORT';cls['revision']+=1
                                self.store.put('classes',cls['class_id'],cls)
                        live['state']='OFF_R068C_ABORT'
                        self.store.put('branches',live['id'],live)
                        row.update(status='FAILED_CLOSED',error=type(exc).__name__+': '+str(exc))
                        self._recovery_write(ident,row)
                        self.store.emit('R068C_RECOVERY_FAILED_CLOSED',dict(id=ident,error=row['error']),
                                        '3,5,7,R068C')
                except BaseException:
                    pass  # keep original OFF/PENDING state on crash, never reactivate by guessing
                raise
    rt.Controller=RecoveryController
    return parent,RecoveryController
