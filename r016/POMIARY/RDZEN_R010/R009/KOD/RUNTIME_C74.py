"""C71 authority with explicit, separately bound carried physical grid evidence."""
import json
from RUNTIME_C71 import Adapter as Parent
from KERNEL_C6D import require,js,dg
from RELATIONS_C6Z import g1_ok
from EVIDENCE_C74 import reused
import REPAIR_SCOPE_R009 as scope
class Adapter(Parent):
 def make_proof(self,box,label,epoch,revision,hsha,anchor):
  c=self.k.c;parents=self.parents();family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(revision,)).fetchone();require(family and family['status']=='ACTIVE' and epoch==self.epoch,'70_PROOF_FAMILY')
  hs=json.loads(family['models']);evidence=json.loads(family['evidence']);require(hs and dg(hs)==hsha and evidence and len(set(evidence))==len(evidence),'70_PROOF_NONEMPTY')
  paid=[]
  for ident in evidence:
   r=c.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone();require(r and r['epoch']==epoch and r['receipt_sha']==dg(json.loads(r['receipt'])) and all(self.predict(h,json.loads(r['coord']))==r['label'] for h in hs),'70_PROOF_EVIDENCE');raw=json.loads(r['receipt']);require(raw['coord']==json.loads(r['coord']) and raw['label']==r['label'] and raw['join_receipt']['schema_sha']==self.schema.digest and raw['join_receipt']['phase']==1,'70_PROOF_CONTEXT');paid.append({'id':ident,'receipt_sha':r['receipt_sha']})
  jobs=[(r,json.loads(r['data'])) for r in c.execute('SELECT * FROM l_repairs')];jobs=[(r,b) for r,b in jobs if b.get('revision')==revision];require(len(jobs)==1,'70_PROOF_REPAIR');job,data=jobs[0]
  both=scope.paired(c,job['id'],self.schema,data)
  limited=both or scope.inherited_limit(c,job['id'],self.schema,data)
  require(not limited or scope.is_relational(hs),'R009_RELATIONAL_DESCENDANT_REQUIRED')
  reference=data['validations'][label]['coord'] if limited else data['source']['coord']
  extra=scope.proof_sides(c,job['id'],data,self.original()) if both else None
  require(self.schema.permits_validation_scope(box,reference),'P1_CERTIFICATE_OUTSIDE_VALIDATION_SLICE')
  require(job['stage'] in ('CERTIFY','DONE') and data['models']==hs and data['evidence']==evidence,'70_PROOF_REPAIR_BIND')
  required={js(q) for q in scope.grid(self.schema,data,both) if self.consensus(hs,q) is not None};checks=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(job['id'],)));carried=reused(c,self.schema,job['id'],data);fresh={r['coord'] for r in checks};used={r['coord'] for r in carried};require(required and not fresh&used and len(fresh)==len(checks) and required==fresh|used,'74_PROOF_COMPLETE_GRID')
  for r in checks:
   p=c.execute('SELECT * FROM paid WHERE id=?',(r['id'],)).fetchone();require(p and p['mode']=='PROSPECTIVE_GRID_VALIDATION' and p['id'] in evidence and p['coord']==r['coord'] and p['label']==r['actual']==self.consensus(hs,json.loads(r['coord'])),'70_PROOF_GRID_BIND')
  require(set(data['validations'])=={'ALLOW','DENY'},'70_PROOF_ANCHORS')
  for lab,s in data['validations'].items():
   p=c.execute('SELECT * FROM paid WHERE id=?',(s['id'],)).fetchone();require(p and p['id'] in evidence and p['mode']=='PROSPECTIVE_VALIDATION' and p['label']==lab and p['coord']==js(s['coord']),'70_PROOF_VALIDATION_BIND')
  src=c.execute('SELECT * FROM paid WHERE id=?',(data['validations'][label]['id'],)).fetchone();require(src['receipt_sha']==anchor and self.contains(json.loads(src['coord']),box),'70_PROOF_ANCHOR_BIND')
  if limited or self.schema.region_mode == 'unanimous_cells_v1':
   expected = scope.region(self.schema,data,label,limited)
   require(js(box) == js(expected),'R004_INCOMPLETE_OR_FOREIGN_REGION')
  points=list(self.box_points(box));require(points and all(g1_ok(q,self.schema.g1) and self.consensus(hs,q)==label for q in points),'70_PROOF_UNANIMITY_G1')
  return {**({'r009_sides':extra} if both else {}),'kind':'SCHEMA_C74_PHYSICAL_AND_CARRIED_GRID_AUTHORITY','schema_sha':self.schema.digest,'parent_bindings':parents,'phase':1,'epoch':epoch,'revision':revision,'box':box,'label':label,'h_sha':hsha,'anchor_sha':anchor,'evidence_sha':dg(paid),'grid_sha':dg([dict(r) for r in checks]),'reused_grid_sha':dg(carried),'points':len(points),'universal_equivalence_claim':False}
