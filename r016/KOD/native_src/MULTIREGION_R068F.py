"""Post-origin counterexample observer layered onto the R068E guarded learner.

This is only a single-controller research prototype; no multi-writer CAS.
Every unproved request is still sent to REAL origin by the R068D/E guard.
A contradictory REAL origin receipt quarantines its R068E branch atomically.
It NEVER treats a finite number of consistent samples as a region certificate.
"""
from __future__ import annotations
import json

def install(rt):
    parent=rt.Controller
    c=rt.c
    RAW=rt.RAW
    class CounterexampleController(parent):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs)
            self.store.conn.execute('CREATE TABLE IF NOT EXISTS p1_r068f_counterexamples '
                                    '(id TEXT PRIMARY KEY,data_json TEXT NOT NULL)')
        def handle(self,request,*args,**kwargs):
            # Snapshot hypotheses prior to the physical call; do not invoke route
            # prematurely or contaminate the timing/learning decisions.
            candidates=[]
            for branch in self.store.all('branches'):
                marker=branch.get('r068e_language',{})
                if branch['state']!='ACTIVE' or marker.get('status')!='VALIDATED_FINITE_POINTS':continue
                row=self._e_row(marker.get('recovery_id',''))
                if not row or row.get('status')!='ACTIVE_VALIDATED':continue
                source=self.store.get('executions',row['original_e1'])['request']
                if any(source[k]!=request[k] for k in ('node_version','tenant_id','execution_context')):continue
                hits=[]
                for cid in row['activated_children']:
                    cl=self.store.get('classes',cid)
                    if cl['status']=='ACTIVE' and c.b.eval_relation(cl['predicate'],request):
                        hits.append(cl)
                if len(hits)==1:
                    candidates.append((branch['id'],branch['revision'],row['id'],
                                       hits[0]['class_id'],hits[0]['stored_result']))
            result=super().handle(request,*args,**kwargs)
            if not candidates:return result
            execution=self.store.get('executions',request['request_id'])
            if execution.get('source_kind')!='REAL_ORIGIN' or execution.get('bypassed') or \
                    type(execution.get('origin_http_seq')) is not int:return result
            seq=execution['origin_http_seq']
            wire=self.client.wire
            if not (1<=seq<=len(wire)):return result
            receipt=wire[seq-1]
            if not (receipt['service']=='opaque_origin' and receipt['status']==200 and
                    receipt['response']['result']==execution['result'] and
                    tuple(receipt['payload']['request'][k] for k in RAW)==
                    tuple(request[k] for k in RAW) and
                    receipt['payload']['request']['node_version']==request['node_version'] and
                    receipt['payload']['request']['execution_context']==request['execution_context']):
                return result
            for branch_id,rev,recovery_id,child_id,predicted in candidates:
                if predicted==execution['result']:continue
                with self.store.tx():
                    now=self.store.get('branches',branch_id)
                    row=self._e_row(recovery_id)
                    if now['state']!='ACTIVE' or now['revision']!=rev or not row or \
                            row.get('status')!='ACTIVE_VALIDATED':continue
                    counter=dict(id=request['request_id'],branch=branch_id,
                        prior_revision=rev,recovery_id=recovery_id,
                        class_id=child_id,predicted=predicted,actual=execution['result'],
                        origin_http_seq=seq,coordinates=[request[k] for k in RAW],
                        source_kind='REAL_ORIGIN',rule='R068F_POST_ORIGIN_COUNTEREXAMPLE')
                    self.store.conn.execute('INSERT INTO p1_r068f_counterexamples(id,data_json) VALUES (?,?)',
                                            (counter['id'],c.canon(counter)))
                    now['state']='OFF_R068F_COUNTEREXAMPLE'
                    now['revision']+=1
                    self.store.put('branches',branch_id,now)
                    for cid in row['activated_children']:
                        cls=self.store.get('classes',cid)
                        if cls['status']=='ACTIVE':
                            cls['status']='QUARANTINED_R068F_COUNTEREXAMPLE'
                            cls['revision']+=1
                            self.store.put('classes',cid,cls)
                    cycle=self.store.get('cycles',row['cycle_id'])
                    cycle['r068f_formerly_passed']=cycle['passed']
                    cycle['passed']=False
                    cycle['state']='QUARANTINED_R068F_COUNTEREXAMPLE'
                    self.store.put('cycles',cycle['id'],cycle)
                    row['status']='QUARANTINED_R068F_COUNTEREXAMPLE'
                    row['r068f_counterexample']=counter['id']
                    self._e_write(recovery_id,row)
                    self.store.emit('R068F_COUNTEREXAMPLE_QUARANTINE',counter,'3,5,7,R068F')
            return result
    rt.Controller=CounterexampleController
    return parent,CounterexampleController
