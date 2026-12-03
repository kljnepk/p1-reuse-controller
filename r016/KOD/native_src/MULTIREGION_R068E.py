"""R068E research extension of R068D, not a production/controller replacement.

Infer a bounded second exception region from paid physical probes descended
from the ORIGINAL E1 checkpoint. Represent primary-box - hole or a disjoint
union of primary-box + island, under an exact-origin-evidence admission gate.
The language is predictive; a finite validation corpus IS NOT a region proof.
No oracle implementation, policy formula or hidden labels are imported here.
"""
from __future__ import annotations
import hashlib, itertools, json
from RECOVER_R068C import box_relation, and_rel, not_rel

AXES=('balance','credit','amount')
MAX_RADIUS=4
MAX_VOLUME=64
MIN_VALIDATION=8

def or_rel(*args):return dict(kind='or',args=list(args))
def raw_key(r,keys):return tuple(r[k] for k in keys)
def sha(c,obj):return hashlib.sha256(c.canon(obj).encode()).hexdigest()

def install(rt):
    c=rt.c
    need,clone,canon=c.need,c.clone,c.canon
    parent=rt.Controller

    class MultiRegionController(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.store.conn.execute('CREATE TABLE IF NOT EXISTS p1_r068e_recoveries '
                                    '(id TEXT PRIMARY KEY, data_json TEXT NOT NULL)')
            self.r068e=dict(allowed=0,forced=0)

        def _e_row(self,key):
            r=self.store.conn.execute('SELECT data_json FROM p1_r068e_recoveries WHERE id=?',(key,)).fetchone()
            return json.loads(r[0]) if r else None

        def _e_write(self,key,row,new=False):
            suffix='' if new else ' ON CONFLICT(id) DO UPDATE SET data_json=excluded.data_json'
            self.store.conn.execute('INSERT INTO p1_r068e_recoveries(id,data_json) VALUES(?,?)'+suffix,(key,canon(row)))

        def _r068d_allowed(self,route,request):
            # Inherited EARLY and ordinary routing both call this dynamic method.
            if route is None or route.get('route')!='REUSE':return True
            branch=self.store.get('branches',route['branch'])
            if 'r068e_language' not in branch:
                return super()._r068d_allowed(route,request)
            marker=branch['r068e_language']
            if branch['state']!='ACTIVE' or marker.get('status')!='VALIDATED_FINITE_POINTS':return False
            row=self._e_row(marker['recovery_id'])
            if not row or row.get('status')!='ACTIVE_VALIDATED' or row['branch']!=branch['id']:
                return False
            if row.get('new_revision')!=branch['revision'] or row.get('hypothesis')!=marker['hypothesis']:
                return False
            try:
                cl=self.store.get('classes',route['class_id'])
                cy=self.store.get('cycles',branch['current_cycle'])
                if (route['class_id'] not in row['activated_children'] or
                    cl['status']!='ACTIVE' or cl['generation']!=branch['revision'] or
                    cl['generation']!=route['generation'] or cl['revision']!=route['class_revision'] or
                    cl['stored_result']!=route['result'] or
                    cy['state']!='ACTIVE' or cy['passed'] is not True or
                    cy['generation']!=branch['revision'] or
                    route['class_id'] not in cy['children'] or
                    canon(self.adapter.cfg.p)!=self._cfg_pin):
                    return False
                coords=raw_key(request,rt.RAW)
                wire=self.client.wire
                def origin(seq,label,point):
                    if type(seq) is not int or seq<1 or seq>len(wire):return False
                    w=wire[seq-1]
                    return (w['seq']==seq and w['service']=='opaque_origin' and
                        w['status']==200 and w['response']['result']==label and
                        raw_key(w['payload']['request'],rt.RAW)==coords==raw_key(point,rt.RAW) and
                        w['payload']['request']['node_version']==request['node_version'] and
                        w['payload']['request']['execution_context']==request['execution_context'] and
                        w['payload']['prepared']['side_effect_signature']==self.adapter.cfg.p['side_effect_signature'])
                def is_full(seq):
                    return (type(seq) is int and seq>=4 and seq<=len(wire) and
                            [wire[i-1]['service'] for i in range(seq-3,seq+1)] ==
                            ['normalize','context','prepare','opaque_origin'])
                labels=[]
                for s in [row['seed']]+row['selection']:
                    if raw_key(s['request'],rt.RAW)!=coords:continue
                    if s is row['seed']:
                        if origin(s['origin_http_seq'],s['result'],s['request']) and is_full(s['origin_http_seq']):
                            labels.append(s['result'])
                    elif s['probe_http'] and len(s['full_http'])==4 and is_full(s['full_http'][-1]):
                        if origin(s['probe_http'][-1],s['result'],s['request']) and origin(s['full_http'][-1],s['result'],s['request']):
                            labels.append(s['result'])
                for s in row['validation']:
                    if raw_key(s['request'],rt.RAW)==coords and is_full(s['http_seq']) and origin(s['http_seq'],s['result'],s['request']):
                        labels.append(s['result'])
                # Preserve old, independently paid R068C witnesses if they are
                # still consistent with the NEW class. Avoid recertifying H.
                prior=self._recovery_row(row['prior_recovery_id'])
                if prior and prior['status']=='ACTIVE_VALIDATED':
                    for s in prior['selection']:
                        if raw_key(s['request'],rt.RAW)==coords:
                            if s['probe_http'] and len(s['full_http'])==4 and is_full(s['full_http'][-1]) and \
                                origin(s['probe_http'][-1],s['result'],s['request']) and origin(s['full_http'][-1],s['result'],s['request']):
                                labels.append(s['result'])
                    for s in prior['validation']:
                        if raw_key(s['request'],rt.RAW)==coords and s['truth']==s['predicted'] and is_full(s['http_seq']) and origin(s['http_seq'],s['truth'],s['request']):
                            labels.append(s['truth'])
                return bool(labels) and all(x==route['result'] for x in labels)
            except (KeyError,ValueError,TypeError,IndexError,AssertionError):
                return False

        def recover_multi_region(self,seed_execution_id,prior_recovery_id):
            """Extends the old failed-E2 -> R068C lineage using a NEW paid E2 mismatch.
            Run only after the R068D guard routed the challenging E2 to real origin.
            Single controller, no process restart or concurrent writer (R069 TODO).
            """
            seed=self.store.get('executions',seed_execution_id)
            old_rec=self._recovery_row(prior_recovery_id)
            need(old_rec and old_rec['status']=='ACTIVE_VALIDATED', 'UNPROVEN_PREVIOUS_RECOVERY')
            branch=self.store.get('branches',old_rec['branch'])
            need(branch['state']=='ACTIVE' and 'r068c_exception_language' in branch and
                 'r068e_language' not in branch,'NOT_ACTIVE_R068C_FAMILY')
            need(seed['source_kind']=='REAL_ORIGIN' and seed['origin_http_seq'] is not None and
                 not seed['bypassed'] and len(seed['checkpoint_ids'])==3,'SEED_NOT_REAL_ORIGIN')
            need(self._e_row(seed_execution_id) is None,'DUPLICATE_R068E_SEED')
            need(raw_key(seed['request'],('node_version','tenant_id','execution_context'))==
                 raw_key(self.store.get('executions',old_rec['original_e1'])['request'],
                         ('node_version','tenant_id','execution_context')),'VERSION_OR_CONTEXT_CHANGED')
            source=self.store.get('executions',old_rec['original_e1'])
            cp=self.store.get_checkpoint(old_rec['original_e1_checkpoint'])
            need(cp['request_id']==source['id'] and cp['safe'] and cp['stage_index'] in (1,2) and
                 not self.adapter.check(cp,branch,source,set(rt.RAW)),'ILLEGAL_SOURCE_E1_CHECKPOINT')
            before_other={cl['class_id']:sha(c,cl) for cl in self.store.all('classes')
                          if cl['branch']!=branch['id']}
            old=[self.store.get('classes',cid) for cid in old_rec['old_class_ids']]
            need([cl['stored_result'] for cl in old]==['ALLOW','DENY'],'OLD_CLASS_LABELS_CHANGED')
            primary_bounds=old_rec['hypothesis']['bounds']
            primary_vip=old_rec['hypothesis']['seed']['vip']
            old_accept=clone(old[0]['predicate'])
            old_deny=clone(old[1]['predicate'])
            base=box_relation(primary_bounds,primary_vip)
            req=seed['request']
            need(c.b.eval_relation(old_accept,req) and not c.b.eval_relation(old_deny,req),
                 'SEED_NOT_IN_OLD_ALLOW_DOMAIN')
            prior_pred='DENY' if c.b.eval_relation(base,req) else 'ALLOW'
            need(seed['result']!=prior_pred,'NO_TRUE_NEW_MISMATCH')
            # The local H form follows the observed mismatch, NOT the hidden oracle.
            shape='HOLE' if prior_pred=='DENY' else 'ISLAND'
            seen={raw_key(req,rt.RAW)}
            row=dict(id=seed_execution_id,branch=branch['id'],prior_recovery_id=prior_recovery_id,
                status='LEARNING', original_e1=source['id'],original_e1_checkpoint=cp['checkpoint_id'],
                original_e2=old_rec['id'],new_e2_real_origin=seed_execution_id,
                new_e2_delta={k:[source['request'][k],req[k]] for k in rt.RAW if source['request'][k]!=req[k]},
                parent_branch_revision=branch['revision'],
                seed=dict(request={k:req[k] for k in rt.RAW},result=seed['result'],origin_http_seq=seed['origin_http_seq']),
                selection=[],validation=[],hypothesis=dict(language='R068E_BOX_PATCH_V1',shape=shape,
                    primary_bounds=primary_bounds,primary_vip=primary_vip,status='UNCERTIFIED'))
            need(len(row['new_e2_delta'])>=2,'MISSING_MULTIFIELD_DELTA')
            with self.store.tx():
                self._e_write(seed_execution_id,row,new=True)
                self.store.emit('R068E_LEARNING_STARTED',dict(e1=source['id'],e2=seed_execution_id,
                    cp=cp['checkpoint_id'],shape=shape,delta=row['new_e2_delta']),'1d,1e,R068E')
            def prediction(request):
                return 'DENY' if c.b.eval_relation(base,request) else 'ALLOW'
            def paid(request,kind):
                key=raw_key(request,rt.RAW)
                need(key not in seen,'DUPLICATE_R068E_PHYSICAL_PROBE')
                need(c.b.eval_relation(old_accept,request),'R068E_PROBE_OUTSIDE_SOURCE_G1')
                self.adapter.cfg.validate_request(request)
                sample,_=self.run_probe(branch,source,cp,{k:request[k] for k in rt.RAW},[],
                                        'R068E_'+kind,len(row['selection'])+1)
                b=len(self.client.wire)
                prepared,_,_=self.adapter.execute_to_pre_origin(clone(sample['request']),
                           mode=branch['id']+'/R068E_CONTROL/'+str(len(row['selection'])+1),
                           store_checkpoints=False)
                truth=self.adapter.execute_origin_from_prepared(prepared,
                           mode=branch['id']+'/R068E_CONTROL/'+str(len(row['selection'])+1))
                full=list(range(b+1,len(self.client.wire)+1))
                need(sample['result']==truth and len(full)==4 and
                     [self.client.wire[n-1]['service'] for n in full]==
                        ['normalize','context','prepare','opaque_origin'] and
                     sample['source_execution_id']==source['id'] and
                     sample['checkpoint_id']==cp['checkpoint_id'] and
                     sample['prepared']['flow_graph']==prepared['flow_graph'],
                     'R068E_E1_REPLAY_NOT_REAL_EQUIVALENT')
                seen.add(key)
                data=dict(request={k:request[k] for k in rt.RAW},result=truth,kind=kind,
                    checkpoint_id=cp['checkpoint_id'],source_e1=source['id'],
                    probe_http=sample['probe_http'],full_http=full)
                row['selection'].append(data)
                with self.store.tx():
                    self._e_write(seed_execution_id,row)
                    self.store.emit('R068E_PAID_SELECTION',data,'1f,1g,R068E')
                return truth
            try:
                bounds={};env=branch['envelope']['numeric_ranges']
                for axis in AXES:
                    center=req[axis]; lo,hi=env[axis]
                    extent=[center,center]
                    for index,direction in enumerate((-1,1)):
                        border=False
                        for n in range(1,MAX_RADIUS+1):
                            v=center+direction*n
                            need(lo<=v<=hi,'R068E_PATCH_NEAR_DOMAIN_BOUNDARY')
                            p=clone(req);p[axis]=v
                            out=paid(p,'FACE_'+axis+'_'+('L' if direction<0 else 'H'))
                            if out==prediction(p):
                                border=True;break
                            # The inferred region must keep the SAME corrected label.
                            need(out==seed['result'],'NONRECTANGULAR_PATCH_UNSUPPORTED')
                            extent[index]=v
                        need(border,'R068E_NO_BOUNDARY_WITHIN_BUDGET')
                    bounds[axis]=sorted(extent)
                volume=1
                for k in AXES:
                    width=bounds[k][1]-bounds[k][0]+1
                    need(1<=width<=MAX_RADIUS+1,'R068E_PATCH_WIDTH')
                    volume*=width
                need(volume<=MAX_VOLUME,'R068E_PATCH_VOLUME')
                def subset(a,b):return all(b[k][0]<=a[k][0]<=a[k][1]<=b[k][1] for k in AXES)
                def disjoint(a,b):return any(a[k][1]<b[k][0] or b[k][1]<a[k][0] for k in AXES)
                if shape=='HOLE':need(subset(bounds,primary_bounds),'HOLE_NOT_WITHIN_BASE_BOX')
                else:need(disjoint(bounds,primary_bounds),'ISLAND_OVERLAPS_BASE_BOX')
                patch=box_relation(bounds,req['vip'])
                veto=and_rel(base,not_rel(patch)) if shape=='HOLE' else or_rel(base,patch)
                predicates=(and_rel(old_accept,not_rel(veto)),old_deny,and_rel(old_accept,veto))
                labels=('ALLOW','DENY','DENY')
                # Independent validation uses diagonals, not training coordinates.
                valid=[]
                sides=[[bounds[k][0]-1,bounds[k][1]+1] for k in AXES]
                for coords in itertools.product(*sides):
                    q=clone(req)
                    for k,v in zip(AXES,coords):q[k]=v
                    if not all(env[k][0]<=q[k]<=env[k][1] for k in AXES):continue
                    if not c.b.eval_relation(old_accept,q):continue
                    if raw_key(q,rt.RAW) in seen:continue
                    valid.append(q)
                need(len(valid)>=MIN_VALIDATION,'R068E_INSUFFICIENT_HELDOUT_VALIDATION')
                def classify(q):
                    hits=[i for i,p in enumerate(predicates) if c.b.eval_relation(p,q)]
                    need(len(hits)<=1,'R068E_OVERLAPPING_NEW_CLASSES')
                    return labels[hits[0]] if hits else None
                for req_v in valid:
                    before=len(self.client.wire)
                    prep,_,_=self.adapter.execute_to_pre_origin(clone(req_v),
                              mode=seed_execution_id+'/R068E_VALIDATION',store_checkpoints=False)
                    truth=self.adapter.execute_origin_from_prepared(prep,
                              mode=seed_execution_id+'/R068E_VALIDATION')
                    entries=self.client.wire[before:]
                    need([e['service'] for e in entries]==
                           ['normalize','context','prepare','opaque_origin'],
                           'R068E_VALIDATION_WAS_NOT_PHYSICAL')
                    need(classify(req_v)==truth,'R068E_VALIDATION_CONTRADICTED_H')
                    v=dict(request={k:req_v[k] for k in rt.RAW},result=truth,
                           predicted=classify(req_v),http_seq=entries[-1]['seq'])
                    row['validation'].append(v)
                    with self.store.tx():
                        self._e_write(seed_execution_id,row)
                        self.store.emit('R068E_INDEPENDENT_VALIDATION',v,'5,R068E')
                # Check every paid previous observation; old incorrect issued E2
                # intentionally excluded (it is not origin evidence).
                earlier=[]
                for v in old_rec['selection']:earlier.append((v['request'],v['result']))
                for v in old_rec['validation']:earlier.append((v['request'],v['truth']))
                earlier += [(a['request'],a['result']) for a in branch['observations']]
                earlier += [(row['seed']['request'],row['seed']['result'])]
                earlier += [(v['request'],v['result']) for v in row['selection']+row['validation']]
                for point,truth in earlier:
                    outcome=classify(point)
                    need(outcome is None or outcome==truth,'R068E_OLD_PAID_ORIGIN_CONTRADICTS_H')
                need(classify(req)==seed['result'],'NEW_E2_NOT_REPAIRED')
                row['hypothesis'].update(patch_bounds=bounds,patch_volume=volume,
                    predicate_veto=veto,status='VALIDATED_FINITE_POINTS',
                    training=len(row['selection'])+1,validation=len(row['validation']))
                with self.store.tx():
                    current=self.store.get('branches',branch['id'])
                    need(current==branch and self._e_row(seed_execution_id)['status']=='LEARNING',
                         'CONCURRENT_R068E_BRANCH_UPDATE')
                    generation=current['revision']+1
                    cy_id=current['id']+'/CYCLE/'+str(generation)
                    witnesses=[old[0]['source_execution_id'],old[1]['source_execution_id'],
                               old_rec['late_reference']]
                    children=[]
                    # Old active descendants are un-routable BEFORE any new
                    # class becomes ACTIVE. Crash in between => origin only.
                    for old_cl in self.store.all('classes'):
                        if old_cl['branch']==current['id'] and old_cl['status']=='ACTIVE':
                            old_cl['status']='RETIRED_R068E_PENDING';old_cl['revision']+=1
                            self.store.put('classes',old_cl['class_id'],old_cl)
                    for ix,(pred,label,source_id) in enumerate(zip(predicates,labels,witnesses)):
                        identifier=current['id']+'/G'+str(generation)+'/R068E_'+str(ix)
                        ne=dict(class_id=identifier,branch=current['id'],parent_id=current['root'],
                            predicate=pred,stored_result=label,support=clone(current['envelope']),
                            status='PENDING_VALIDATION',revision=1,generation=generation,
                            source_execution_id=source_id)
                        self.store.put('classes',identifier,ne,new=True)
                        children.append(identifier)
                    current['state']='PENDING_VALIDATION';current['revision']=generation
                    current['current_cycle']=cy_id
                    self.store.put('branches',current['id'],current)
                    cy=dict(id=cy_id,branch=current['id'],generation=generation,
                        state='PENDING_VALIDATION',passed=False,children=children,
                        hypothesis=clone(row['hypothesis']),validation=clone(row['validation']),
                        reason='R068E_PAID_MULTI_REGION_REPAIR',outside_before=before_other)
                    self.store.put('cycles',cy_id,cy,new=True)
                    row.update(status='PENDING_VALIDATION',cycle_id=cy_id,
                               candidate_children=children,new_revision=generation)
                    self._e_write(seed_execution_id,row)
                    self.store.emit('R068E_PENDING',dict(cycle=cy_id,children=children),'1h,5,R068E')
                # Real origin during PENDING, not a simulated route decision.
                pending=clone(req);pending['request_id']=seed_execution_id+'::R068E_PENDING'
                p=self.handle(pending,audit=False,learn=False)
                need(not p['bypassed'],'R068E_PENDING_LEAKED_REUSE')
                with self.store.tx():
                    current=self.store.get('branches',branch['id'])
                    cy=self.store.get('cycles',row['cycle_id'])
                    need(current['state']=='PENDING_VALIDATION' and
                         current['revision']==row['new_revision'] and
                         current['current_cycle']==row['cycle_id'] and
                         cy['state']=='PENDING_VALIDATION','R068E_STALE_PROMOTION')
                    need(all(sha(c,self.store.get('classes',name))==val
                             for name,val in before_other.items()),
                         'R068E_UNRELATED_CLASS_CHANGED')
                    for child in row['candidate_children']:
                        item=self.store.get('classes',child)
                        need(item['status']=='PENDING_VALIDATION','R068E_PENDING_CHILD_MUTATED')
                        item['status']='ACTIVE';item['revision']+=1
                        self.store.put('classes',child,item)
                    current['state']='ACTIVE'
                    current['r068e_language']=dict(status='VALIDATED_FINITE_POINTS',
                        recovery_id=seed_execution_id,hypothesis=clone(row['hypothesis']))
                    self.store.put('branches',branch['id'],current)
                    cy.update(state='ACTIVE',passed=True)
                    self.store.put('cycles',cy['id'],cy)
                    row.update(status='ACTIVE_VALIDATED',activated_children=row['candidate_children'])
                    self._e_write(seed_execution_id,row)
                    self.store.emit('R068E_ACTIVE_EXACT_ONLY',dict(branch=branch['id'],
                        cycle=cy['id'],language=clone(row['hypothesis']),
                        admission='EXACT_PAID_ORIGIN_WITNESSES_NOT_UNSEEN_REGION'),
                        '1h,5,6,7,R068E')
                return dict(status='ACTIVE_VALIDATED',hypothesis=clone(row['hypothesis']),
                    original_e1=source['id'],cp=cp['checkpoint_id'],
                    selected=len(row['selection']),validated=len(row['validation']),
                    children=row['activated_children'])
            except BaseException as exc:
                try:
                    with self.store.tx():
                        current=self.store.get('branches',branch['id'])
                        current['state']='OFF_R068E_ABORT';self.store.put('branches',branch['id'],current)
                        for item in self.store.all('classes'):
                            if item['branch']==branch['id'] and item['status'] in ('ACTIVE','PENDING_VALIDATION'):
                                item['status']='QUARANTINED_R068E_ABORT';item['revision']+=1
                                self.store.put('classes',item['class_id'],item)
                        row.update(status='FAILED_CLOSED',error=type(exc).__name__+':'+str(exc))
                        self._e_write(seed_execution_id,row)
                        self.store.emit('R068E_FAILED_CLOSED',dict(id=seed_execution_id,
                            reason=row['error']),'3,5,7,R068E')
                except BaseException:pass
                raise
    rt.Controller=MultiRegionController
    return parent,MultiRegionController
