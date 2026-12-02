"""Independent observation-authority audit; target truth used only offline."""
import argparse,collections,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6X import audit as parent
from AUDIT_C6W import js,dg,sha,pred,box_points

def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6Y_'+msg)

def authority(work,code):
 work=Path(work);code=Path(code);c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());ck(config.get('scope_authority')=='OBSERVATION_VALIDATED_HYPOTHESES','EXPLICIT_OBSERVATION_PROFILE')
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));byop=collections.defaultdict(list)
  for e in events:byop[e['op']].append(e)
  boots=list(c.execute('SELECT * FROM y_boots ORDER BY rowid'));old=list(c.execute('SELECT * FROM l_boots ORDER BY rowid'));armed=byop['Y_OBSERVATION_AUTHORITY_ARMED']
  ch=sha((code/'CONTROLLER_C6Y.py').read_bytes());ah=sha((code/'OBSERVATION_SCOPE_C6Y.py').read_bytes())
  ck(len(boots)==len(old)==len(armed) and [r['pid'] for r in boots]==[r['pid'] for r in old],'EVERY_CURRENT_BOOT')
  killed=set()
  for path in work.glob('*FAULT*.json'):
   value=json.loads(path.read_text())
   if isinstance(value,list):killed.update(r['pid'] for r in value if r.get('returncode')==-9)
  for r,e in zip(boots,armed):
   expected={'pid':r['pid'],'controller_sha':ch,'authority_sha':ah,'guard':'PRIVATE_ORACLE_CALLS_FORBIDDEN'}
   ck(json.loads(e['payload'])==expected and r['controller_sha']==ch and r['authority_sha']==ah and r['guard']==expected['guard'],'BOOT_CODE_AND_GUARD_BIND')
   ck(r['state']==('ARMED' if r['pid'] in killed else 'CLOSED') and r['observation_checks']>=0,'BOOT_FINAL_STATE')
  ck(all(any(e['seq']<crt['seq'] for e in armed) for crt in byop['CERTIFIED'] if crt['domain']=='JOINT'),'GUARD_BEFORE_AUTHORITY')
  parents=[]
  for d in ('GRAPH','SQL'):
   r=c.execute('SELECT * FROM certificates WHERE id=?',('C6D:'+d+':2:ALLOW',)).fetchone();parents.append({'domain':d,'id':r['id'],'epoch':r['epoch'],'revision':r['revision'],'proof_sha':dg(json.loads(r['proof'])),'source':r['source']})
  paid={r['id']:r for r in c.execute("SELECT * FROM paid WHERE domain='JOINT'")};jobs=[(r,json.loads(r['data'])) for r in c.execute('SELECT * FROM l_repairs')]
  certificates=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT'"))
  for cert in certificates:
   proof=json.loads(cert['proof']);box=json.loads(cert['box']);family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(cert['revision'],)).fetchone();models=json.loads(family['models']);refs=json.loads(family['evidence'])
   ck(models and refs and len(refs)==len(set(refs)) and all(i in paid for i in refs),'AUTHORITY_NONEMPTY_EVIDENCE')
   obs=[(json.loads(paid[i]['coord']),paid[i]['label']) for i in refs];ck(all(pred(h,q)==y for h in models for q,y in obs),'H_FROM_PHYSICAL_EVIDENCE')
   phases={json.loads(paid[i]['receipt'])['join_receipt']['phase'] for i in refs};ck(len(phases)==1,'SINGLE_CONTEXT');phase=next(iter(phases))
   found=[(r,d) for r,d in jobs if d.get('revision')==cert['revision']];ck(len(found)==1,'ONE_VALIDATED_JOB');job,data=found[0]
   ck(data['models']==models and data['evidence']==refs and set(data['validations'])=={'ALLOW','DENY'},'VALIDATION_BIND')
   checks=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(job['id'],)));ck(checks,'REQUIRED_GRID')
   for r in checks:ck(r['id'] in refs and paid[r['id']]['coord']==r['coord'] and paid[r['id']]['label']==r['actual'] and paid[r['id']]['mode']=='PROSPECTIVE_GRID_VALIDATION','GRID_PHYSICAL_BIND')
   for label,v in data['validations'].items():ck(v['id'] in refs and paid[v['id']]['coord']==js(v['coord']) and paid[v['id']]['label']==label and paid[v['id']]['mode']=='PROSPECTIVE_VALIDATION','FRESH_ANCHOR_VALIDATION')
   source=paid[cert['source']];binding_id=data['validations']['ALLOW']['id'];binding={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':binding_id,'phase':phase,'receipt_sha':paid[binding_id]['receipt_sha']}
   points=list(box_points(box));ck(points and all({pred(h,q) for h in models}=={cert['label']} for q in points),'SCOPE_CONSENSUS')
   evidence=[{'id':i,'receipt_sha':paid[i]['receipt_sha'],'mode':paid[i]['mode']} for i in refs]
   expected={'kind':'C6Y_OBSERVATION_VALIDATED_HYPOTHESIS_SCOPE','source_sha':sha((code/'JOIN_SERVICE_C6T.py').read_bytes()),'parent_bindings':parents,'phase':phase,'phase_control_sha':dg(binding),'box':box,'label':cert['label'],'epoch':cert['epoch'],'revision':cert['revision'],'h_sha':dg(models),'anchor_sha':source['receipt_sha'],'points':len(points),'evidence_sha':dg(evidence),'validation_sha':dg(data['validations']),'grid_sha':dg([dict(r) for r in checks]),'authority':'PAID_OBSERVATIONS_AND_NONEMPTY_H','universal_equivalence_claim':False}
   ck(proof==expected,'EXACT_OBSERVATION_AUTHORITY')
   matching=[e for e in byop['CERTIFIED'] if json.loads(e['payload'])['id']==cert['id']];ck(len(matching)==1 and json.loads(matching[0]['payload'])['proof_sha']==dg(proof),'CERT_EVENT_BIND')
  ck(not certificates or sum(r['observation_checks'] for r in boots if r['state']=='CLOSED')>0,'OBSERVATION_GATE_ACTUALLY_EXECUTED')
  return {'certificates':len(certificates),'guarded_boots':len(boots),'closed_boot_scope_checks':sum(r['observation_checks'] for r in boots if r['state']=='CLOSED'),'controller_sha256':ch,'authority_sha256':ah}
 finally:c.close()

def audit(work,code):
 work=Path(work);code=Path(code);old=parent(work,code);paths=sorted(p.parent for p in work.rglob('MACHINE.sqlite') if p.parent.name!='SNAPSHOTS');ck(len(paths)==11,'ELEVEN_CURRENT_SCENARIOS')
 reports={str(p.relative_to(work)):authority(p,code) for p in paths};ck(sum(r['certificates'] for r in reports.values())==24,'TWENTY_FOUR_OBSERVATION_CERTIFICATES')
 result={'status':'PASS_INDEPENDENT_C6Y_OBSERVATION_AUTHORITY','scenarios':11,'current_controller_source_sha256':sha((code/'CONTROLLER_C6Y.py').read_bytes()),'observation_authority_source_sha256':sha((code/'OBSERVATION_SCOPE_C6Y.py').read_bytes()),'private_join_oracle_calls_permitted':0,'observation_certificates':24,'guarded_controller_boots':sum(r['guarded_boots'] for r in reports.values()),'retained_ychild_effects':old['retained_ychild_effects'],'cancelled_actual_pending':old['cancelled_actual_pending'],'real_sigkills':old['real_sigkills'],'cases':reports,'reference_regression':old,'limits':['EMPIRICAL_HYPOTHESIS_SCOPE_NOT_UNIVERSAL_EQUIVALENCE_PROOF','PARENT_GRAPH_SQL_AUTHORITIES_REMAIN_TRUSTED','PINNED_LEGACY_SOURCE_FILES_RETAINED_NO_OS_BLINDING_CLAIM','FINITE_DECLARED_LANGUAGE_SINGLE_HOST','NO_SOTA_CLAIM','NATIVE_FINAL_ACCEPTANCE_PENDING']}
 (work/'AUDIT_SUITE_C6Y.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k not in ('cases','reference_regression')}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();audit(a.work,a.code)
