"""All physical costs, C73 behavioral projection, and separate grid provenance."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C72 import audit as parent_audit,db,read,js,dg,sha,ck
from AUDIT_EVIDENCE_C74 import audit_grid

def behavior(work):
 work=Path(work);out={}
 for role in ('A','B','TARGET'):
  c=db(work/('LIVE_'+role)/'PHYSICAL.sqlite')
  try:
   records=[]
   for r in c.execute('SELECT * FROM origins ORDER BY seq'):
    b=json.loads(r['request']);a=json.loads(r['receipt'])
    if b['mode']=='PROSPECTIVE_GRID_VALIDATION':continue
    records.append({'id':r['id'],'coord':b['coord'],'mode':b['mode'],'label':a['label'],'checkpoint_stage':a.get('replay',{}).get('stage'),'patch':b.get('patch'),'prepared':b.get('prepared'),'prior_prepared':b.get('prior_prepared')})
   out['non_grid_origins_'+role]=dg(records)
   out['effects_'+role]=dg([{'id':r['id'],**{k:json.loads(r['payload'])[k] for k in ('coord','label')}} for r in c.execute('SELECT * FROM effects ORDER BY id')])
  finally:c.close()
 if (work/'MACHINE.sqlite').exists():
  c=db(work/'MACHINE.sqlite')
  try:
   for table,cols,order in [('l_inbox','id,coord,state,attempt,result','id'),('family','domain,revision,models,status','domain,revision'),('certificates','id,domain,revision,box,label,source,status','id'),('l_subsets','job,mask,paid_id,coord','job,paid_id')]:out[table]=dg([dict(r) for r in c.execute('SELECT '+cols+' FROM '+table+' ORDER BY '+order)])
  finally:c.close()
 else:
  c=db(work/'BASELINE.sqlite')
  try:out['baseline']=dg([dict(r) for r in c.execute('SELECT id,coord,label,mode,source FROM requests ORDER BY id')])
  finally:c.close()
 return out

def audit(work,code):
 work=Path(work);code=Path(code);freeze=read(code/'SOURCE_FREEZE_C74.json');ck(len(freeze['parent_files_sha256'])==521 and all(sha((code/n).read_bytes())==h for n,h in freeze['parent_files_sha256'].items()),'74_PARENT_BYTES');ck(freeze['current_production_sha256']=={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C74.py','RUNTIME_C74.py','EVIDENCE_C74.py')},'74_CURRENT_BYTES')
 result=parent_audit(work,code);ref=read(code/'EXPECTED_C73_BEHAVIOR_C74.json');ck(sha((code/'CHALLENGE_C72.json').read_bytes())==ref['challenge_sha256'],'74_FROZEN_INPUTS');grids=[]
 for row in result['rows']:
  w=work/row['world']/row['arm'];rep=read(w/'RUN_C72.json');ck(rep['status']=='COMPLETE' and row['completed']==row['requested'] and rep['client_timeout_seconds']==180,'74_COMPLETE_REQUIRED')
  ck(rep['controller_entrypoint']==('CONTROLLER_C74.py' if row['arm'].startswith('P1') else 'BASELINE_C72.py') and rep['current_controller_sha256']==freeze['current_production_sha256']['CONTROLLER_C74.py'] and rep['guard_sha256']==sha((code/'GUARD_C73.py').read_bytes()),'74_ENTRYPOINT')
  ck(behavior(w)==ref['arms'][row['world']+'/'+row['arm']],'74_SAME_NON_GRID_BEHAVIOR')
  if row['arm'].startswith('P1'):grids.append({'world':row['world'],'arm':row['arm'],**audit_grid(w,code,rep['runs'])})
 saved=sum(x['reused_grid_observations'] for x in grids if x['arm']=='P1');old=ref['native_totals']['P1']['target_origins'];now=result['totals']['P1']['target_origins'];ck(saved>0 and old-now==saved,'74_EXACT_PHYSICAL_REDUCTION')
 for arm in ('P1','P1_RESTRICTED'):
  carried=sum(x['reused_grid_observations'] for x in grids if x['arm']==arm);contexts=sum(x['context_checks'] for x in grids if x['arm']==arm)
  ck(result['totals'][arm]['all_http_calls']==ref['native_totals'][arm]['all_http_calls']-3*carried+3*contexts,'74_ALL_CONTEXT_HTTP_COUNTED')
 result.update(status='PASS_C74_COMPLETE_REDUCED_REPEATED_GRID_COST',current_controller='CONTROLLER_C74.py',parent_files_preserved=521,complete_arms=16,engine_execution_complete=True,grid_audits=grids,parent_target_origins=old,current_target_origins=now,avoided_target_origins=saved,reduction_fraction=saved/old,behavior_compared_to_native_c73=True)
 result['limits']=[v for v in result['limits'] if v!='NO_NEW_SIGKILL_REGRESSION_IN_MEASUREMENT_STAGE']+['REUSE_REQUIRES_TRUSTED_STABLE_SERVICE_GENERATION_AND_NARROWING_H','FRESH_ALLOW_DENY_ANCHORS_CANARY_POSTCHECKS_RETAINED','SEPARATE_CURRENT_LIFECYCLE_FAULT_INJECTION','REDUCTION_AGAINST_C73_NOT_COST_ADVANTAGE_OVER_FULL_OR_EXACT']
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--verify-summary',action='store_true');a=p.parse_args();r=audit(a.work,a.code);out=Path(a.work)/'AUDIT_RESULT_C74.json'
 if a.verify_summary:ck(read(out)==r,'74_SAVED_SUMMARY')
 else:out.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
 print(js({k:v for k,v in r.items() if k not in ('rows','grid_audits')}))
