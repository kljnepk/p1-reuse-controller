"""Independent binding audit and retained physical-evidence auditors."""
import argparse,hashlib,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6Y import audit as reference_audit,authority
from AUDIT_LINEAR_C6X import audit_case as linear_audit
from AUDIT_C6X import current
from AUDIT_C6W import pred,box_points

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(ok,why):
 if not ok:raise AssertionError('AUDIT_C6Z_'+why)
def binding(work,code):
 work=Path(work);code=Path(code);config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());freeze=json.loads((code/'SOURCE_FREEZE_C6Z.json').read_text())['production_sha256']
 ck(all(sha((code/n).read_bytes())==h for n,h in freeze.items()),'SOURCE_FREEZE')
 expected={'max_terms':config.get('max_linear_terms',3),'coefficients':config.get('linear_coefficients',[-2,-1,1,2]),'search_budget':config.get('linear_search_budget',20000000),'region_policy':config.get('region_policy','REFERENCE_COMPATIBILITY'),'source_hashes':freeze}
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  rows=list(c.execute('SELECT * FROM z_semantics'));events=list(c.execute("SELECT * FROM events WHERE op='Z_SEMANTICS_BOUND'"));h=sha(js(expected).encode())
  ck(len(rows)==1 and rows[0]['id']==1 and rows[0]['body']==js(expected) and rows[0]['digest']==h,'SAVED_SEMANTICS_MATCH_CONFIG_AND_SOURCE')
  ck(len(events)==1 and json.loads(events[0]['payload'])=={'digest':h},'ONE_BOUND_EVENT')
  for e in c.execute("SELECT seq FROM events WHERE op IN ('C6M_LANGUAGE_EXPANDED','Z_DECLARED_DOMAIN_PUBLISHED')"):ck(events[0]['seq']<e[0],'BIND_BEFORE_USE')
  return expected
 finally:c.close()
def domain_scope(work,code):
 work=Path(work);binding(work,code);current(work,code);lin=linear_audit(work,code);obs=authority(work,code)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  ck(json.loads((work/'PUBLIC_CONTRACT.json').read_text())['region_policy']=='DECLARED_DOMAIN','DOMAIN_MODE')
  events=list(c.execute("SELECT * FROM events WHERE op='Z_DECLARED_DOMAIN_PUBLISHED'"));ck(len(events)==1,'DOMAIN_PATH_USED')
  event=json.loads(events[0]['payload']);job=c.execute('SELECT * FROM l_repairs WHERE id=?',(event['job'],)).fetchone();data=json.loads(job['data']);ck(job['stage']=='DONE' and data['revision']==event['revision'],'DOMAIN_COMPLETED')
  domains={}
  for d,parent in [('graph','GRAPH'),('sql','SQL')]:
   b=json.loads(c.execute('SELECT box FROM certificates WHERE id=?',('C6D:'+parent+':2:ALLOW',)).fetchone()[0]);domains[d]={k:v for k,v in b.items() if isinstance(v,list)}
  g1=data['source']['coord']['graph']['amount']-data['source']['coord']['sql']['requested']
  for label in ('ALLOW','DENY'):
   anchor=data['validations'][label]['coord'];expected={d:{f:[anchor[d][f],anchor[d][f]] for f in b} for d,b in domains.items()};expected['graph']['vip']=True
   # Independent reconstruction uses only recorded domains and hypothesis
   # evaluation from the pre-existing offline auditor, never the new core.
   for d,f in sorted((d,f) for d,b in domains.items() for f in b):
    proposal=json.loads(js(expected));proposal[d][f]=domains[d][f]
    if all(q['graph']['amount']-q['sql']['requested']==g1 and {pred(h,q) for h in data['models']}=={label} for q in box_points(proposal)):expected=proposal
   cert=c.execute('SELECT box FROM certificates WHERE id=?',('C6D:JOINT:'+str(data['revision'])+':'+label,)).fetchone();ck(cert and json.loads(cert[0])==expected,'INDEPENDENT_DECLARED_DOMAIN_BOX_'+label)
  return {'physical_audit':lin,'observation_authority':obs,'domain_publication_count':1,'independently_rebuilt_regions':2}
 finally:c.close()
def run(work,code):
 work=Path(work);code=Path(code);reference=reference_audit(work/'REFERENCE',code)
 paths=sorted(p.parent for p in (work/'REFERENCE').rglob('MACHINE.sqlite') if p.parent.name!='SNAPSHOTS');ck(len(paths)==11,'ELEVEN_REFERENCE_SCENARIOS')
 for p in paths:binding(p,code)
 domain=domain_scope(work/'DECLARED_DOMAIN',code)
 result={'status':'PASS_INDEPENDENT_C6Z_CURRENT_MACHINE_AND_PARAMETRIC_DOMAIN','reference_scenarios':11,'additional_domain_scenarios':1,'real_sigkills':reference['real_sigkills']+domain['physical_audit']['real_sigkills'],'retained_ychild_effects':reference['retained_ychild_effects']+domain['physical_audit']['later_ychild_effects'],'cancelled_actual_pending':reference['cancelled_actual_pending'],'observation_certificates':reference['observation_certificates']+domain['observation_authority']['certificates'],'guarded_controller_boots':reference['guarded_controller_boots']+domain['observation_authority']['guarded_boots'],'reference':reference,'declared_domain':domain,'limits':['FULL_SERVICE_SCHEMA_STILL_GRAPH_SQL_REFERENCE','LEGACY_INITIAL_G1_AND_FEATURE_LANGUAGE_REMAIN_PROFILE_BOUND','FOUR_TERMS_RENAMING_SCALING_TESTED_IN_CORE_AND_LANGUAGE_ADAPTER_NOT_FULL_SERVICE_LIFECYCLE','DECLARED_DOMAIN_POLICY_APPLIES_TO_EXPANDED_REPAIRS_ONLY','FINITE_INTEGER_LINEAR_LANGUAGE_AND_EXPLICIT_BUDGETS','GRAPH_SQL_AUTHORITIES_REMAIN_TRUSTED','EMPIRICAL_SCOPE_NOT_UNIVERSAL_EQUIVALENCE','SINGLE_HOST_NO_SOTA_CLAIM']}
 (work/'AUDIT_RESULT_C6Z.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k not in ('reference','declared_domain')}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
