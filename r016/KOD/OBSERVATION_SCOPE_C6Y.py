"""Authorization from observed evidence and H, without a target-policy oracle.
A scope is conditional on the surviving H and declared physical validation,
not a proof that an unknown node is universally equivalent within the box.
"""
import json
from ADAPTER_C6K import MultiJoin as Transport
from KERNEL_C6D import require,js,dg
from LANGUAGE_C6T import agreement,predict,declared_points
from RUNTIME_C6L import put

class ObservationJoin(Transport):
 def predict(self,h,q):return predict(h,q) if self.component_unanimity(q) else 'DENY'
 def bind_signed(self,k,paid_id):
  r=k.c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(paid_id,)).fetchone()
  require(r and r['epoch']==self.epoch,'Y_CONTEXT_PAID_BIND')
  phase=json.loads(r['receipt'])['join_receipt']['phase'];require(type(phase) is int and phase>=0,'Y_CONTEXT_IDENTIFIER')
  self.phase=phase;self.admin_receipt={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':paid_id,'phase':phase,'receipt_sha':r['receipt_sha']};self.admin_receipts[phase]=self.admin_receipt;put(k.c,'certifier_binding',self.admin_receipt)
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  c=self.k.c
  require(self._active_parent(box),'Y_PARENT_SCOPE')
  points=list(self.box_points(box));require(0<len(points)<=250,'Y_FINITE_SCOPE')
  family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(revision,)).fetchone()
  require(family and family['status']=='ACTIVE','Y_ACTIVE_FAMILY')
  models=json.loads(family['models']);refs=json.loads(family['evidence'])
  require(models and dg(models)==hsha and refs and len(refs)==len(set(refs)),'Y_FAMILY_BIND')
  paid=[];phases=set()
  for ident in refs:
   r=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(ident,)).fetchone()
   require(r and r['epoch']==epoch and r['receipt_sha']==dg(json.loads(r['receipt'])),'Y_PAID_EVIDENCE_BIND')
   q=json.loads(r['coord']);receipt=json.loads(r['receipt']);require(receipt['coord']==q and receipt['label']==r['label'],'Y_PHYSICAL_CONTENT')
   require(all(agreement([h],q)==r['label'] for h in models),'Y_H_AGREES_WITH_EVIDENCE')
   phases.add(receipt['join_receipt']['phase']);paid.append({'id':ident,'receipt_sha':r['receipt_sha'],'mode':r['mode']})
  require(phases=={self.phase} and epoch==self.epoch,'Y_ONE_OBSERVED_CONTEXT')
  jobs=[(r,json.loads(r['data'])) for r in c.execute('SELECT * FROM l_repairs')]
  jobs=[(r,d) for r,d in jobs if d.get('revision')==revision]
  require(len(jobs)==1,'Y_REPAIR_BIND');job,data=jobs[0]
  require(job['stage'] in ('CERTIFY','DONE') and data['models']==models and data['evidence']==refs,'Y_VALIDATED_JOB')
  anchors=data.get('validations',{});require(set(anchors)=={'ALLOW','DENY'},'Y_BOTH_VALIDATION_LABELS')
  for expected,entry in anchors.items():
   r=c.execute('SELECT * FROM paid WHERE id=?',(entry['id'],)).fetchone()
   require(r and r['id'] in refs and r['mode']=='PROSPECTIVE_VALIDATION' and r['label']==expected and r['coord']==js(entry['coord']) and agreement(models,entry['coord'])==expected,'Y_FRESH_VALIDATION_BIND')
  checks=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(job['id'],)))
  require(checks and all(r['id'] in refs for r in checks),'Y_GRID_EVIDENCE')
  for r in checks:
   actual=c.execute('SELECT coord,label,mode FROM paid WHERE id=?',(r['id'],)).fetchone()
   require(actual and actual['mode']=='PROSPECTIVE_GRID_VALIDATION' and actual['coord']==r['coord'] and actual['label']==r['actual'],'Y_GRID_PHYSICAL_BIND')
  parents={d:json.loads(c.execute('SELECT box FROM certificates WHERE id=?',(f'C6D:{parent}:2:ALLOW',)).fetchone()[0]) for d,parent in [('graph','GRAPH'),('sql','SQL')]}
  reference=data['source']['coord'] if data.get('source') else data['reference']
  required={js(q) for q in declared_points(parents,reference,True) if agreement(models,q) is not None}
  require(required and required<={r['coord'] for r in checks},'Y_COMPLETE_REPRESENTATIVE_VALIDATION')
  source=c.execute("SELECT * FROM paid WHERE domain='JOINT' AND receipt_sha=? AND label=?",(anchor,label)).fetchone()
  require(source and source['id']==anchors[label]['id'] and source['epoch']==epoch and self.contains(json.loads(source['coord']),box),'Y_CONCRETE_ANCHOR')
  require(all(self.contains(q,box) and agreement(models,q)==label for q in points),'Y_SCOPE_UNANIMITY')
  return {'kind':'C6Y_OBSERVATION_VALIDATED_HYPOTHESIS_SCOPE','source_sha':self.source_sha,'parent_bindings':self.parent_binding(),'phase':self.phase,'phase_control_sha':dg(self.admin_receipt),'box':box,'label':label,'epoch':epoch,'revision':revision,'h_sha':hsha,'anchor_sha':anchor,'points':len(points),'evidence_sha':dg(paid),'validation_sha':dg(anchors),'grid_sha':dg([dict(r) for r in checks]),'authority':'PAID_OBSERVATIONS_AND_NONEMPTY_H','universal_equivalence_claim':False}

def replace_transport(j):
 replacement=object.__new__(ObservationJoin);replacement.__dict__.update(j.__dict__);return replacement
