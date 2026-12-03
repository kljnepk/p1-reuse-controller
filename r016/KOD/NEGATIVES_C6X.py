"""Mutants must alter bytes and fail an explicit independent audit assertion."""
import argparse,contextlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from NEGATIVES_C6W import run as prior
from NEGATIVES_LIFECYCLE_C6X import run as lifecycle
from NEGATIVES_C6S import fingerprints,rechain
from AUDIT_CONTEXT_C6X import audit as context,js,dg
from AUDIT_LINEAR_C6X import audit_case as linear
CONTEXT=['FENCE_DROP','FENCE_OLD_PHASE_RESEAL','FENCE_NEW_PHASE_RESEAL','FENCE_EMPTY_CANCEL_RESEAL','FENCE_FALSE_CAUSE_RESEAL','MONITOR_WRONG_REVISION','MONITOR_FALSE_MATCH','CANCEL_DROP','CANCEL_REVIVE','CANCEL_WRONG_PHYSICAL','FALLBACK_FALSE_RESULT','CONTEXT_SNAPSHOT_SENT','CONTEXT_SNAPSHOT_CERT','CONTEXT_SNAPSHOT_MODE','CONTEXT_SNAPSHOT_LEASE','FAULT_FALSE_RETURN','FAULT_FALSE_PREFIX','NONEMPTY_FAMILY_ERASE']
LINEAR=['LINEAR_TERMS_REDUCED','LINEAR_THRESHOLD','LINEAR_INITIAL_H','LINEAR_GRID_DROP','LINEAR_GRID_EXPECTED','LINEAR_DISPATCH_PAYLOAD','LINEAR_EFFECT_LABEL','LINEAR_POST_LABEL','LINEAR_ORIGINAL_HASH','LINEAR_SOURCE_REPLACE']

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name=='FENCE_DROP':c.execute('DELETE FROM x_context_fences')
  elif name.startswith('FENCE_'):
   r=c.execute('SELECT * FROM x_context_fences').fetchone();d=json.loads(r['body'])
   if name=='FENCE_OLD_PHASE_RESEAL':d['old_phase']=3
   elif name=='FENCE_NEW_PHASE_RESEAL':d['new_phase']=1
   elif name=='FENCE_EMPTY_CANCEL_RESEAL':d['cancelled']=[]
   else:d['reason']='EMPTY_H'
   c.execute('UPDATE x_context_fences SET body=?,digest=?',(js(d),dg(d)));c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),r['event_seq']));rechain(c)
  elif name=='MONITOR_WRONG_REVISION':c.execute("UPDATE blind_monitor SET revision=1 WHERE ticket='C6X:CTX:NEW:MON:1'")
  elif name=='MONITOR_FALSE_MATCH':c.execute("UPDATE blind_monitor SET actual='DENY' WHERE ticket='C6X:CTX:NEW:MON:1'")
  elif name=='CANCEL_DROP':c.execute('DELETE FROM u_cancelled')
  elif name=='CANCEL_REVIVE':c.execute("UPDATE l_outbox SET state='INTENT'")
  elif name=='CANCEL_WRONG_PHYSICAL':c.execute("UPDATE u_cancelled SET physical_id='C6X:CTX:PENDING:FALLBACK'")
  elif name=='FALLBACK_FALSE_RESULT':c.execute("UPDATE l_inbox SET result='{}' WHERE id='C6X:CTX:NEW'")
  elif name.startswith('CONTEXT_SNAPSHOT_'):
   s=sqlite3.connect(work/'SNAPSHOTS'/('CONTEXT_FENCED.sqlite' if name in ('CONTEXT_SNAPSHOT_CERT','CONTEXT_SNAPSHOT_MODE') else 'CONTEXT_BEFORE_FENCE.sqlite'))
   if name=='CONTEXT_SNAPSHOT_SENT':s.execute("UPDATE l_outbox SET state='SENDING'")
   elif name=='CONTEXT_SNAPSHOT_CERT':s.execute("UPDATE certificates SET status='ACTIVE' WHERE domain='JOINT'")
   elif name=='CONTEXT_SNAPSHOT_MODE':s.execute("UPDATE l_state SET value='\"READY\"' WHERE key='mode'")
   else:s.execute("UPDATE l_state SET value='{}' WHERE key='latest_lease'")
   s.commit();s.close()
  elif name.startswith('FAULT_'):
   p=work/'FAULTS_C6X.json';d=json.loads(p.read_text())
   if name=='FAULT_FALSE_RETURN':d[0]['returncode']=0
   else:d[0]['marker']['events_digest']='0'*64
   p.write_text(js(d)+'\n')
  elif name=='NONEMPTY_FAMILY_ERASE':c.execute("UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2")
  elif name in ('LINEAR_TERMS_REDUCED','LINEAR_THRESHOLD'):
   h=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0])
   if name=='LINEAR_TERMS_REDUCED':h[0]['terms'].pop()
   else:h[0]['threshold']+=1
   c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=2",(js(h),))
  elif name=='LINEAR_INITIAL_H':
   r=c.execute('SELECT id,data FROM l_repairs').fetchone();d=json.loads(r['data']);d['expanded_initial_models']=[];c.execute('UPDATE l_repairs SET data=? WHERE id=?',(js(d),r['id']))
  elif name=='LINEAR_GRID_DROP':c.execute('DELETE FROM u_checks WHERE rowid=(SELECT min(rowid) FROM u_checks)')
  elif name=='LINEAR_GRID_EXPECTED':c.execute("UPDATE u_checks SET expected='FALSE'")
  elif name=='LINEAR_DISPATCH_PAYLOAD':c.execute("UPDATE l_outbox SET response='{}' WHERE id='C6T:R2:ALLOW'")
  elif name=='LINEAR_EFFECT_LABEL':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6T:R2:ALLOW'")
  elif name=='LINEAR_POST_LABEL':c.execute("UPDATE paid SET label='DENY' WHERE id='C6T:R2:ALLOW:POST'")
  elif name=='LINEAR_ORIGINAL_HASH':c.execute("UPDATE r_original_e1 SET digest='false'")
  elif name=='LINEAR_SOURCE_REPLACE':c.execute("UPDATE p1_k1 SET e1_id='OTHER'")
  else:raise ValueError('UNKNOWN_X_MUTANT_'+name)
  c.commit()
 finally:c.close()

def focused(work,code):
 work=Path(work);cases=[]
 with tempfile.TemporaryDirectory(prefix='C6X_MUTANTS_') as tmp:
  for variant,names,audit in [('CONTEXT',CONTEXT,context),('THREE_COORD',LINEAR,linear)]:
   with contextlib.redirect_stdout(io.StringIO()):audit(work/variant,code)
   for i,name in enumerate(names):
    target=Path(tmp)/(variant+str(i));shutil.copytree(work/variant,target);before=fingerprints(target);alter(target,name)
    if before==fingerprints(target):raise RuntimeError('X_NOOP_MUTANT_'+name)
    try:
     with contextlib.redirect_stdout(io.StringIO()):audit(target,code,deep=False)
    except AssertionError as e:
     if not str(e).startswith('AUDIT_C6X_'):raise
     cases.append({'case':name,'variant':variant,'rejected':True,'reason':str(e),'resealed':'RESEAL' in name})
    else:raise RuntimeError('X_MUTANT_ACCEPTED_'+name)
    finally:shutil.rmtree(target)
 return cases

def run(work,code):
 work=Path(work);old=prior(work/'REGRESSION',code);life=lifecycle(work/'CONSENSUS_LIFECYCLE',code);cases=focused(work,code)
 result={'status':'PASS_C6X_SEMANTIC_FALSIFICATIONS','count':old['count']+life['count']+len(cases),'resealed':old['resealed']+life['resealed']+sum(x['resealed'] for x in cases),'regression_count':old['count'],'lifecycle_count':life['count'],'focused_count':len(cases),'cases':cases}
 (work/'NEGATIVE_RESULT_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
