"""Reject forged observation-authority assertions even after resealing."""
import argparse,contextlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from NEGATIVES_C6X import run as prior
from NEGATIVES_C6S import fingerprints,rechain
from AUDIT_C6Y import authority,js,dg
CASES=['BOOT_DELETE','BOOT_SOURCE','BOOT_AUTHORITY','BOOT_GUARD_RESEAL','BOOT_FINISHED_AS_ARMED','BOOT_ZERO_CHECKS','PROOF_OLD_KIND_RESEAL','PROOF_UNIVERSAL_RESEAL','PROOF_EVIDENCE_RESEAL','PROOF_GRID_RESEAL','PROOF_VALIDATION_RESEAL','CONFIG_MODE_FALSE']

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name=='BOOT_DELETE':c.execute('DELETE FROM y_boots WHERE rowid=(SELECT min(rowid) FROM y_boots)')
  elif name=='BOOT_SOURCE':c.execute("UPDATE y_boots SET controller_sha='wrong'")
  elif name=='BOOT_AUTHORITY':c.execute("UPDATE y_boots SET authority_sha='wrong'")
  elif name=='BOOT_GUARD_RESEAL':
   r=c.execute("SELECT * FROM events WHERE op='Y_OBSERVATION_AUTHORITY_ARMED' ORDER BY seq LIMIT 1").fetchone();d=json.loads(r['payload']);d['guard']='NONE';c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),r['seq']));c.execute('UPDATE y_boots SET guard=? WHERE pid=?',('NONE',d['pid']));rechain(c)
  elif name=='BOOT_FINISHED_AS_ARMED':c.execute("UPDATE y_boots SET state='ARMED' WHERE rowid=(SELECT min(rowid) FROM y_boots WHERE state='CLOSED')")
  elif name=='BOOT_ZERO_CHECKS':c.execute('UPDATE y_boots SET observation_checks=0')
  elif name.startswith('PROOF_'):
   r=c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY id LIMIT 1").fetchone();p=json.loads(r['proof'])
   if name=='PROOF_OLD_KIND_RESEAL':p['kind']='C6M_TRUSTED_PRIVATE_JOIN_CONTRACT'
   elif name=='PROOF_UNIVERSAL_RESEAL':p['universal_equivalence_claim']=True
   elif name=='PROOF_EVIDENCE_RESEAL':p['evidence_sha']='0'*64
   elif name=='PROOF_GRID_RESEAL':p['grid_sha']=dg([])
   else:p['validation_sha']=dg({})
   c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(p),r['id']));e=next(e for e in c.execute("SELECT * FROM events WHERE op='CERTIFIED'") if json.loads(e['payload'])['id']==r['id']);d=json.loads(e['payload']);d['proof_sha']=dg(p);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),e['seq']));rechain(c)
  elif name=='CONFIG_MODE_FALSE':
   p=work/'PUBLIC_CONTRACT.json';d=json.loads(p.read_text());d['scope_authority']='TRUSTED_PRIVATE_ORACLE';p.write_text(js(d)+'\n')
  else:raise ValueError(name)
  c.commit()
 finally:c.close()

def extra(work,code):
 source=Path(work)/'CONSENSUS_LIFECYCLE';authority(source,code);cases=[]
 with tempfile.TemporaryDirectory(prefix='C6Y_MUTANTS_') as tmp:
  for i,name in enumerate(CASES):
   target=Path(tmp)/str(i);shutil.copytree(source,target);before=fingerprints(target);alter(target,name)
   if before==fingerprints(target):raise RuntimeError('Y_MUTATION_NO_CHANGE_'+name)
   try:authority(target,code)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6Y_'):raise
    cases.append({'case':name,'rejected':True,'resealed':'RESEAL' in name,'reason':str(e)})
   else:raise RuntimeError('Y_MUTATION_ACCEPTED_'+name)
   finally:shutil.rmtree(target)
 return cases

def run(work,code):
 work=Path(work);old=prior(work,code);cases=extra(work,code);result={'status':'PASS_C6Y_SEMANTIC_FALSIFICATIONS','count':old['count']+len(cases),'regression_count':old['count'],'new_count':len(cases),'resealed':old['resealed']+sum(r['resealed'] for r in cases),'cases':cases}
 (work/'NEGATIVE_RESULT_C6Y.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
