"""Independent C72 measurement checks plus current guard and semantic invariance.
Does not import the controller/guard/learner/service. Every origin remains counted.
"""
import argparse,hashlib,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C72 import audit as inherited_audit,db,read,js,dg,sha,ck

def projection(work):
 work=Path(work);parts={}
 for role in ('A','B','TARGET'):
  c=db(work/('LIVE_'+role)/'PHYSICAL.sqlite')
  try:
   rows=[]
   for r in c.execute('SELECT * FROM origins ORDER BY seq'):
    b=json.loads(r['request']);receipt=json.loads(r['receipt']);rows.append({'id':r['id'],'coord':b['coord'],'mode':b['mode'],'label':receipt['label'],'checkpoint_stage':receipt.get('replay',{}).get('stage'),'patch':b.get('patch'),'prepared':b.get('prepared'),'prior_prepared':b.get('prior_prepared')})
   parts['origins_'+role]={'count':len(rows),'sha256':dg(rows)}
   effects=[{'id':r['id'],**{k:json.loads(r['payload'])[k] for k in ('coord','label')}} for r in c.execute('SELECT * FROM effects ORDER BY id')];parts['effects_'+role]={'count':len(effects),'sha256':dg(effects)}
  finally:c.close()
 if (work/'MACHINE.sqlite').exists():
  c=db(work/'MACHINE.sqlite')
  try:
   for table,cols,order in [('l_inbox','id,coord,state,attempt,result','id'),('family','domain,revision,models,evidence,status','domain,revision'),('certificates','id,domain,revision,box,label,source,status','id'),('l_subsets','job,mask,paid_id,coord','job,paid_id')]:
    rows=[dict(r) for r in c.execute('SELECT '+cols+' FROM '+table+' ORDER BY '+order)];parts[table]={'count':len(rows),'sha256':dg(rows)}
  finally:c.close()
 else:
  c=db(work/'BASELINE.sqlite')
  try:rows=[dict(r) for r in c.execute('SELECT id,coord,label,mode,source FROM requests ORDER BY id')];parts['baseline_results']={'count':len(rows),'sha256':dg(rows)}
  finally:c.close()
 return parts

def guard_audit(work,code,runs=None):
 work=Path(work);code=Path(code);expected={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C73.py','GUARD_C73.py')};c=db(work/'MACHINE.sqlite')
 try:
  b=c.execute('SELECT * FROM c73_binding WHERE id=1').fetchall();ck(len(b)==1 and json.loads(b[0]['body'])==expected and b[0]['digest']==dg(expected),'73_CURRENT_CODE_BINDING');events=list(c.execute("SELECT payload FROM events WHERE op='73_EQUIVALENT_GUARD_BOUND'"));ck(len(events)==1 and json.loads(events[0][0])==expected,'73_BOUND_EVENT');boots={r['pid']:dict(r) for r in c.execute('SELECT * FROM c73_boots')}
  if runs is not None:
   ck(set(boots)=={r['pid'] for r in runs},'73_EVERY_ACTUAL_CLIENT_BOOT')
   for r in runs:
    b=boots[r['pid']];ck(b['controller_sha']==expected['CONTROLLER_C73.py'] and b['guard_sha']==expected['GUARD_C73.py'],'73_BOOT_IMPLEMENTATION')
    if r['returncode']==0:ck(b['state']=='CLOSED' and b['stats'] is not None,'73_CLOSED_GUARD')
  total={'boots':len(boots),'closed_boots':0,'calls':0,'hits':0,'misses':0}
  for b in boots.values():
   if b['state']=='CLOSED':
    s=json.loads(b['stats']);ck(s['key']=='CODE_OBJECT_IDENTITY' and s['capacity']==8192 and 0<=s['entries']<=s['capacity'] and s['calls']==s['hits']+s['misses'] and s['private_oracle_blocked']==0 and s['calls']>0,'73_GUARD_STATS');total['closed_boots']+=1
    for n in ('calls','hits','misses'):total[n]+=s[n]
  return total
 finally:c.close()

def audit(work,code):
 work=Path(work);code=Path(code);freeze=read(code/'SOURCE_FREEZE_C73.json');ck(len(freeze['parent_files_sha256'])==506 and all(sha((code/n).read_bytes())==h for n,h in freeze['parent_files_sha256'].items()),'73_506_PARENT_BYTES');ck(freeze['current_production_sha256']=={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C73.py','GUARD_C73.py')},'73_CURRENT_PRODUCTION_FREEZE')
 result=inherited_audit(work,code);reference=read(code/'EXPECTED_C72_SEMANTICS_C73.json');ck(reference['challenge_sha256']==sha((code/'CHALLENGE_C72.json').read_bytes()),'73_SAME_CHALLENGE');compared=[];guards=[]
 for r in result['rows']:
  path=work/r['world']/r['arm'];rep=read(path/'RUN_C72.json');ck(rep['client_timeout_seconds']==180 and rep['current_controller_sha256']==freeze['current_production_sha256']['CONTROLLER_C73.py'] and rep['guard_sha256']==freeze['current_production_sha256']['GUARD_C73.py'],'73_SAME_TIMEOUT_CURRENT_ENTRY')
  ck(rep['controller_entrypoint']==('CONTROLLER_C73.py' if r['arm'].startswith('P1') else 'BASELINE_C72.py'),'73_ACTUAL_ENTRYPOINT')
  if r['arm'].startswith('P1'):guards.append({'world':r['world'],'arm':r['arm'],**guard_audit(path,code,rep['runs'])})
  if r['status']=='COMPLETE':
   p=projection(path);ck(p==reference['arms'][r['world']+'/'+r['arm']],'73_OBSERVABLE_P1_SEMANTICS');compared.append(r['world']+'/'+r['arm'])
 complete=all(r['status']=='COMPLETE' and r['completed']==r['requested'] for r in result['rows'])
 result.update(status='PASS_C73_COMPLETE_EQUIVALENT_MEASUREMENT' if complete else 'RECORDED_C73_INCOMPLETE_NOT_ACCEPTED',current_controller='CONTROLLER_C73.py',parent_files_preserved=506,engine_execution_complete=complete,complete_arms_semantically_equal_to_C71=compared,guard_audits=guards,p1_logic_changes=0,physical_query_reduction_claim=False,client_timeout_seconds=180,reference_linux_result_sha256=reference['source_result_sha256'])
 result['limits'].append('GUARD_CPU_OPTIMIZATION_ONLY_PHYSICAL_QUERY_COST_UNCHANGED')
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--verify-summary',action='store_true');a=p.parse_args();r=audit(a.work,a.code);out=Path(a.work)/'AUDIT_RESULT_C73.json'
 if a.verify_summary:ck(read(out)==r,'73_SAVED_SUMMARY')
 else:out.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
 print(js({k:v for k,v in r.items() if k not in ('rows','guard_audits','complete_arms_semantically_equal_to_C71')}))
