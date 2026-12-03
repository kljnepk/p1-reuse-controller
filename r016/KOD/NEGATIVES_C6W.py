"""Semantic mutants of current checkpoint execution; assertion-only rejection."""
import argparse,contextlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6W import audit_case,js,dg
from NEGATIVES_C6R import CASES,NEW_CASES,mutate,RESEALED
from NEGATIVES_C6S import EXTRA as S_EXTRA,alter as s_alter,rechain,fingerprints
from NEGATIVES_C6V import run as prior_v

BASE=[n for n in CASES[:30] if n not in ('YCHILD_RECEIVER','YCHILD_OUTBOX','YCHILD_PAID_POST_RESEAL','FALLBACK_UNPAID')]+NEW_CASES
EXTRA=[('GUARD_DROP','NORMAL'),('GUARD_WRONG_SOURCE_RESEAL','NORMAL'),('GUARD_WRONG_PROTOCOL_RESEAL','NORMAL'),('GUARD_WRONG_SELECTED_RESEAL','NORMAL'),('GUARD_WRONG_COUNT_RESEAL','NORMAL'),('BUILD_FALSE_SHA','NORMAL'),('ACTIVE_QUERY_WRONG_H','NORMAL'),('CURRENT_ACK_FALSE','NORMAL'),('CURRENT_DISPATCH_DROP','NORMAL'),('CURRENT_OUTSIDE_CACHE','NORMAL'),('STOP_RECORD_DROP','ALL_CONTEXT'),('STOP_BODY_RECHAIN','ALL_CONTEXT'),('STOP_REASON_FALSE','ALL_CONTEXT'),('STOP_FALSE_FALLBACK','ALL_CONTEXT'),('STOP_SNAPSHOT_MODE','ALL_CONTEXT'),('STOP_DELETE_REFUSAL','ALL_VERSION'),('STOP_VERSION_REASON_CLEAR','ALL_VERSION'),('FAULT_FALSE_RETURN','ALL_CONTEXT'),('FAULT_FALSE_PREFIX','CP3_VERSION')]

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name=='GUARD_DROP':c.execute('DELETE FROM w_replay_guards WHERE rowid=(SELECT min(rowid) FROM w_replay_guards)')
  elif name.startswith('GUARD_'):
   r=c.execute('SELECT * FROM w_replay_guards ORDER BY rowid LIMIT 1').fetchone();d=json.loads(r['body'])
   if name=='GUARD_WRONG_SOURCE_RESEAL':d['source_id']='OTHER'
   elif name=='GUARD_WRONG_PROTOCOL_RESEAL':d['protocol_sha']='0'*64
   elif name=='GUARD_WRONG_SELECTED_RESEAL':d['selected_sha']='0'*64
   else:d['before']['graph_wire']+=1
   c.execute('UPDATE w_replay_guards SET body=?,digest=? WHERE id=?',(js(d),dg(d),r['id']));c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),r['event_seq']));rechain(c)
  elif name=='BUILD_FALSE_SHA':c.execute("UPDATE w_implementation SET source_sha='bad'")
  elif name=='ACTIVE_QUERY_WRONG_H':c.execute("UPDATE t_queries SET before_h='[]'")
  elif name=='CURRENT_ACK_FALSE':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6W:R2:ALLOW'")
  elif name=='CURRENT_DISPATCH_DROP':c.execute("DELETE FROM u_dispatch WHERE id='C6W:R2:ALLOW'")
  elif name=='CURRENT_OUTSIDE_CACHE':c.execute("UPDATE l_inbox SET result='{}' WHERE id='C6W:OUTSIDE'")
  elif name=='STOP_RECORD_DROP':c.execute('DELETE FROM w_checkpoint_stops')
  elif name=='STOP_BODY_RECHAIN':
   r=c.execute('SELECT * FROM w_checkpoint_stops').fetchone();d=json.loads(r['body']);d['after']['graph_wire']+=1;c.execute('UPDATE w_checkpoint_stops SET body=?,digest=?',(js(d),dg(d)));c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),r['event_seq']));rechain(c)
  elif name=='STOP_REASON_FALSE':
   r=c.execute('SELECT id,data FROM l_repairs').fetchone();d=json.loads(r['data']);d['off_reason']='SUCCESS';c.execute('UPDATE l_repairs SET data=? WHERE id=?',(js(d),r['id']))
  elif name=='STOP_FALSE_FALLBACK':c.execute("UPDATE l_inbox SET result='{}' WHERE id='C6W:AFTER_STOP:0'")
  elif name=='STOP_SNAPSHOT_MODE':
   s=sqlite3.connect(work/'SNAPSHOTS/CHECKPOINT_STOP.sqlite');s.execute("UPDATE l_state SET value='\"READY\"' WHERE key='mode'");s.commit();s.close()
  elif name=='STOP_DELETE_REFUSAL':c.execute('DELETE FROM s_checkpoint_attempts')
  elif name=='STOP_VERSION_REASON_CLEAR':
   r=c.execute('SELECT * FROM s_checkpoint_attempts').fetchone();d=json.loads(r['body']);d['selection']['candidates'][0]['reasons'].remove('CURRENT_VERSION_MISMATCH');c.execute('UPDATE s_checkpoint_attempts SET body=?,digest=?',(js(d),dg(d)))
   e=c.execute("SELECT seq,payload FROM events WHERE op='S_CHECKPOINT_REFUSED'").fetchone();v=json.loads(e['payload']);v['body_sha']=dg(d);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),e['seq']));rechain(c)
  elif name.startswith('FAULT_'):
   p=work/'FAULTS_C6W.json';d=json.loads(p.read_text())
   if name=='FAULT_FALSE_RETURN':d[0]['returncode']=0
   else:d[0]['marker']['events_digest']='0'*64
   p.write_text(js(d)+'\n')
  else:raise ValueError('UNKNOWN_W_MUTATION_'+name)
  c.commit()
 finally:c.close()

def run(work,code):
 work=Path(work);code=Path(code);old=prior_v(work/'REGRESSION',code);results=[]
 jobs=[(n,'NORMAL',n in RESEALED,mutate) for n in BASE]+[(n,v,n not in ('RESULT_DUAL','RESULT_FALSE_SUFFIX'),s_alter) for n,v in S_EXTRA if not n.startswith('STOP_')]+[(n,v,'RESEAL' in n or n in ('STOP_BODY_RECHAIN','STOP_VERSION_REASON_CLEAR'),alter) for n,v in EXTRA]
 with contextlib.redirect_stdout(io.StringIO()):
  for variant in {j[1] for j in jobs}:audit_case(work/'CHECKPOINTS'/variant,code)
 with tempfile.TemporaryDirectory(prefix='C6W_MUTANTS_') as tmp:
  for i,(name,variant,resealed,fn) in enumerate(jobs):
   target=Path(tmp)/str(i);shutil.copytree(work/'CHECKPOINTS'/variant,target);before=fingerprints(target);fn(target,name)
   if before==fingerprints(target):raise RuntimeError('W_MUTATION_NO_CHANGE_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit_case(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6W_'):raise
    results.append({'case':name,'variant':variant,'rejected':True,'reason':str(e),'resealed':resealed})
   else:raise RuntimeError('W_MUTATION_ACCEPTED_'+name)
   finally:shutil.rmtree(target)
 result={'status':'PASS_C6W_SEMANTIC_FALSIFICATIONS','checkpoint_count':len(results),'checkpoint_resealed':sum(r['resealed'] for r in results),'current_policy_regression_count':old['count'],'current_policy_regression_resealed':old['resealed'],'count':len(results)+old['count'],'resealed':sum(r['resealed'] for r in results)+old['resealed'],'checkpoint_cases':results}
 (work/'NEGATIVE_RESULT_C6W.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='checkpoint_cases'}));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);a=p.parse_args();run(a.work,a.code)
