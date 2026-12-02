"""Independent audit falsifications on isolated copies, including resealed evidence."""
import argparse,contextlib,hashlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6S import audit_case,js,dg
from NEGATIVES_C6R import CASES,RESEALED,mutate

EXTRA=[('SELECT_EARLIER','NORMAL'),('SELECT_BAD_VERSION','CP3_VERSION'),
 ('SELECT_BAD_CONTEXT','CP3_CONTEXT_CP2_VERSION'),('ACCEPT_DUAL','DUAL'),
 ('CLEAR_VERSION_REASON','CP3_VERSION'),('CLEAR_CONTEXT_REASON','CP3_CONTEXT_CP2_VERSION'),
 ('CLEAR_DUAL_REASON','DUAL'),('ATTEMPT_FOREIGN_SOURCE','NORMAL'),
 ('ATTEMPT_FALSE_ENVELOPE','NORMAL'),('RESULT_DUAL','NORMAL'),
 ('RESULT_GRAPH_RESEALED','NORMAL'),('RESULT_FALSE_SUFFIX','CP3_CONTEXT_CP2_VERSION'),
 ('STORE_FOREIGN_ID_RESEALED','NORMAL'),('STORE_SILENT_REPAIR_RESEALED','CP3_VERSION'),
 ('STOP_FALSE_REASON','ALL_CONTEXT'),('STOP_FAKE_IO_RECHAIN','ALL_CONTEXT'),
 ('STOP_FALSE_FALLBACK','ALL_CONTEXT'),('STOP_DELETE_REFUSAL','ALL_CONTEXT')]

def rechain(c):
 previous='0'*64
 for seq,domain,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  digest=dg({'domain':domain,'op':op,'payload':json.loads(payload),'prev':previous})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(previous,digest,seq));previous=digest

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name.startswith('STOP_'):
   if name=='STOP_FALSE_REASON':
    row=c.execute('SELECT id,data FROM l_repairs').fetchone();d=json.loads(row['data']);d['off_reason']='SUCCESS'
    c.execute('UPDATE l_repairs SET data=? WHERE id=?',(js(d),row['id']))
   elif name=='STOP_FAKE_IO_RECHAIN':
    row=c.execute("SELECT seq,payload FROM events WHERE op='S_REPAIR_STOPPED_NO_CHECKPOINT'").fetchone();d=json.loads(row['payload']);d['after']['graph_wire']+=1
    c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),row['seq']));rechain(c)
   elif name=='STOP_FALSE_FALLBACK':c.execute("UPDATE l_inbox SET result=? WHERE id='C6S:AFTER_STOP'",(js({'mode':'YCHILD_REUSE'}),))
   else:c.execute('DELETE FROM s_checkpoint_attempts')
  elif name.startswith('STORE_'):
   row=c.execute('SELECT body FROM s_checkpoint_store').fetchone();d=json.loads(row['body'])
   if name=='STORE_FOREIGN_ID_RESEALED':d[2]['checkpoint_id']='other-original-id'
   else:d=json.loads(c.execute('SELECT body FROM r_original_e1').fetchone()[0])['bridge']['src']['graph_catalog']
   c.execute('UPDATE s_checkpoint_store SET body=?,digest=?',(js(d),dg(d)))
  elif name.startswith('RESULT_'):
   row=c.execute('SELECT id,result FROM s_checkpoint_attempts LIMIT 1').fetchone();d=json.loads(row['result'])
   if name=='RESULT_DUAL':d['prepared']['opaque_payload']['amount']+=1
   elif name=='RESULT_GRAPH_RESEALED':d['prepared']['flow_graph']['edges'][0][2]+=1;d['prepared']['graph_sha256']=dg(d['prepared']['flow_graph'])
   else:d['seqs']=d['seqs'][1:]
   c.execute('UPDATE s_checkpoint_attempts SET result=? WHERE id=?',(js(d),row['id']))
  else:
   row=c.execute('SELECT id,body FROM s_checkpoint_attempts LIMIT 1').fetchone();d=json.loads(row['body']);sel=d['selection']
   if name.startswith('SELECT_') or name=='ACCEPT_DUAL':sel['selected']=sel['catalog'][1 if name=='SELECT_EARLIER' else 2]['checkpoint_id']
   elif name=='CLEAR_VERSION_REASON':sel['candidates'][0]['reasons']=[x for x in sel['candidates'][0]['reasons'] if x!='CURRENT_VERSION_MISMATCH']
   elif name=='CLEAR_CONTEXT_REASON':sel['candidates'][0]['reasons']=[x for x in sel['candidates'][0]['reasons'] if x!='CURRENT_CONTEXT_MISMATCH']
   elif name=='CLEAR_DUAL_REASON':sel['candidates'][0]['reasons']=[x for x in sel['candidates'][0]['reasons'] if 'FLOW_DUAL_MISMATCH' not in x]
   elif name=='ATTEMPT_FOREIGN_SOURCE':d['source_id']='other-source'
   elif name=='ATTEMPT_FALSE_ENVELOPE':sel['envelope']['execution_context']='other-context'
   c.execute('UPDATE s_checkpoint_attempts SET body=?,digest=? WHERE id=?',(js(d),dg(d),row['id']))
   ev=c.execute("SELECT seq,payload FROM events WHERE op='S_CHECKPOINT_SELECTED' ORDER BY seq LIMIT 1").fetchone();payload=json.loads(ev['payload']);payload['body_sha']=dg(d);payload['selected']=sel['selected']
   c.execute('UPDATE events SET payload=? WHERE seq=?',(js(payload),ev['seq']));rechain(c)
  c.commit()
 finally:c.close()

def fingerprints(root):return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
def run(work,code):
 work=Path(work);code=Path(code);results=[]
 jobs=[(name,'NORMAL',name in RESEALED,mutate) for name in CASES]+[(name,variant,not name in ('STOP_FALSE_REASON','STOP_FALSE_FALLBACK','STOP_DELETE_REFUSAL','RESULT_FALSE_SUFFIX','RESULT_DUAL'),alter) for name,variant in EXTRA]
 with contextlib.redirect_stdout(io.StringIO()):
  for variant in {j[1] for j in jobs}:audit_case(work/variant,code)
 with tempfile.TemporaryDirectory(prefix='P1_C6S_MUTANTS_') as temp:
  for i,(name,variant,resealed,fn) in enumerate(jobs):
   target=Path(temp)/str(i);shutil.copytree(work/variant,target);before=fingerprints(target);fn(target,name)
   if before==fingerprints(target):raise RuntimeError('S_NO_MUTATION_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit_case(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6S_'):raise
    results.append({'case':name,'variant':variant,'rejected':True,'reason':str(e),'resealed':resealed})
   else:raise RuntimeError('S_MUTATION_ACCEPTED_'+name)
 summary={'status':'PASS_C6S_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(x['resealed'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6S.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in summary.items() if k!='cases'}),flush=True);return summary

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
