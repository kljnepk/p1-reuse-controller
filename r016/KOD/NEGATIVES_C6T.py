"""Semantic falsifications: assertion-only acceptance, isolated work copies."""
import argparse,contextlib,hashlib,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6T import audit_case,js,dg
from NEGATIVES_C6R import CASES,NEW_CASES,RESEALED,mutate

BASE=[n for n in CASES[:31] if n not in ('YCHILD_RECEIVER','YCHILD_OUTBOX','YCHILD_PAID_POST_RESEAL','FALLBACK_UNPAID')]+NEW_CASES
EXTRA=['QUERY_COORD','QUERY_H_SINGLE','QUERY_H_OTHER','QUERY_LABEL','QUERY_SURVIVORS','QUERY_DROP_EVIDENCE','QUERY_CP_STAGE','QUERY_NEW_CP','QUERY_FULL_REPLAY','QUERY_DELETE','QUERY_PLAN_RECHAIN','QUERY_RESOLVE_RECHAIN','QUERY_EARLY_RECHAIN','CP_STORE_REHASH','CP_DUAL_RESULT','PARENT_MODELS','RECEIVER_LABEL','OUTBOX_SOURCE','REMOTE_RECEIPT','POST_LABEL_REHASH','THREE_DROP_TERM','THREE_COEFFICIENT','THREE_CONSTANT','THREE_FAKE_EXPANSION','THREE_NO_EMPTY','THREE_FIELDS','THREE_LANGUAGE_MODELS','THREE_LANGUAGE_STATE','THREE_STOCK_TRIAL','THREE_SCOPE_REHASH','THREE_REPORT']

def chain(c):
 prev='0'*64
 for r in c.execute('SELECT * FROM events ORDER BY seq').fetchall():
  h=dg({'domain':r['domain'],'op':r['op'],'payload':json.loads(r['payload']),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,r['seq']));prev=h

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name in ('QUERY_PLAN_RECHAIN','QUERY_RESOLVE_RECHAIN','QUERY_EARLY_RECHAIN'):
   op='T_QUERY_RESOLVED' if name=='QUERY_RESOLVE_RECHAIN' else 'T_QUERY_PLANNED';row=c.execute('SELECT * FROM events WHERE op=?',(op,)).fetchone();d=json.loads(row['payload'])
   if name=='QUERY_PLAN_RECHAIN':d['subset_count']=6
   elif name=='QUERY_RESOLVE_RECHAIN':d['after_count']=2
   else:
    other=c.execute("SELECT * FROM events WHERE op='PAID' AND payload LIKE '%REPAIR:1:DELTA:111%'").fetchone()
    c.execute('UPDATE events SET domain=?,op=?,payload=? WHERE seq=?',(row['domain'],row['op'],row['payload'],other['seq']))
    c.execute('UPDATE events SET domain=?,op=?,payload=? WHERE seq=?',(other['domain'],other['op'],other['payload'],row['seq']));chain(c);c.commit();return
   c.execute('UPDATE events SET payload=? WHERE seq=?',(js(d),row['seq']));chain(c)
  elif name.startswith('QUERY_'):
   row=c.execute('SELECT * FROM t_queries').fetchone();ident=row['id']
   if name=='QUERY_COORD':d=json.loads(row['coord']);d['graph']['credit']=28;c.execute('UPDATE t_queries SET coord=?',(js(d),))
   elif name in ('QUERY_H_SINGLE','QUERY_H_OTHER'):
    d=json.loads(row['before_h'])
    if name=='QUERY_H_SINGLE':d=d[:1]
    else:d[0]['threshold']+=1
    c.execute('UPDATE t_queries SET before_h=?',(js(d),))
   elif name=='QUERY_LABEL':c.execute("UPDATE t_queries SET label='DENY'")
   elif name=='QUERY_SURVIVORS':c.execute('UPDATE t_queries SET after_h=before_h')
   elif name=='QUERY_DROP_EVIDENCE':d=json.loads(row['evidence_before']);d.pop();c.execute('UPDATE t_queries SET evidence_before=?',(js(d),))
   elif name in ('QUERY_CP_STAGE','QUERY_NEW_CP'):
    d=json.loads(row['record'])
    if name=='QUERY_CP_STAGE':d['graph_stage']=3
    else:d['graph_selected']['selected']='OTHER_E1_CP'
    c.execute('UPDATE t_queries SET record=?',(js(d),))
   elif name=='QUERY_FULL_REPLAY':c.execute("UPDATE paid SET mode='FULL' WHERE id=?",(ident,))
   else:c.execute('DELETE FROM t_queries')
  elif name=='CP_STORE_REHASH':
   d=json.loads(c.execute('SELECT body FROM s_checkpoint_store').fetchone()[0]);d[2]['state']['request']['amount']+=1;d[2]['state_sha256']=dg(d[2]['state']);c.execute('UPDATE s_checkpoint_store SET body=?,digest=?',(js(d),dg(d)))
  elif name=='CP_DUAL_RESULT':
   row=c.execute('SELECT id,result FROM s_checkpoint_attempts LIMIT 1').fetchone();d=json.loads(row['result']);d['prepared']['opaque_payload']['amount']+=1;c.execute('UPDATE s_checkpoint_attempts SET result=? WHERE id=?',(js(d),row['id']))
  elif name=='PARENT_MODELS':
   row=c.execute("SELECT models FROM family WHERE domain='GRAPH' AND revision=2").fetchone();d=json.loads(row[0]);d=d[:1] if len(d)>1 else [];c.execute("UPDATE family SET models=? WHERE domain='GRAPH' AND revision=2",(js(d),))
  elif name=='RECEIVER_LABEL':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6T:R2:ALLOW'")
  elif name=='OUTBOX_SOURCE':c.execute("UPDATE l_outbox SET source_id='OTHER_SOURCE' WHERE id='C6T:R2:ALLOW'")
  elif name=='REMOTE_RECEIPT':
   remote=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');remote.execute("UPDATE receiver SET label='DENY' WHERE id='C6T:R2:ALLOW'");remote.commit();remote.close()
  elif name=='POST_LABEL_REHASH':
   row=c.execute("SELECT receipt FROM paid WHERE id='C6T:R2:ALLOW:POST'").fetchone();d=json.loads(row[0]);d['label']='DENY';c.execute("UPDATE paid SET label='DENY',receipt=?,receipt_sha=? WHERE id='C6T:R2:ALLOW:POST'",(js(d),dg(d)))
  elif name in ('THREE_DROP_TERM','THREE_COEFFICIENT','THREE_CONSTANT'):
   d=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0])
   if name=='THREE_DROP_TERM':d[0]['terms'].pop()
   elif name=='THREE_COEFFICIENT':d[0]['terms'][-1]['coefficient']=-1
   else:d[0]['threshold']=1
   c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=2",(js(d),))
  elif name in ('THREE_FAKE_EXPANSION','THREE_NO_EMPTY','THREE_FIELDS'):
   d=json.loads(c.execute('SELECT data FROM l_repairs').fetchone()[0])
   if name=='THREE_FAKE_EXPANSION':d['expanded_initial_models']=[]
   elif name=='THREE_NO_EMPTY':d['legacy_empty_evidence']=[d['source']['id']]
   else:d['expanded_derivation']['fields'].pop()
   c.execute('UPDATE l_repairs SET data=?',(js(d),))
  elif name=='THREE_LANGUAGE_MODELS':c.execute("UPDATE m_languages SET models='[]'")
  elif name=='THREE_LANGUAGE_STATE':c.execute("UPDATE m_languages SET state='EXHAUSTED'")
  elif name=='THREE_STOCK_TRIAL':
   row=c.execute('SELECT rowid,record FROM l_subsets WHERE mask=?',(js(['sql.stock']),)).fetchone();d=json.loads(row['record']);d['coord']['sql']['stock']=14;c.execute('UPDATE l_subsets SET record=? WHERE rowid=?',(js(d),row['rowid']))
  elif name=='THREE_SCOPE_REHASH':
   row=c.execute("SELECT id,box,proof FROM certificates WHERE domain='JOINT' AND label='ALLOW'").fetchone();box=json.loads(row['box']);proof=json.loads(row['proof']);box['graph']['amount']=[28,29];proof['box']=box;c.execute('UPDATE certificates SET box=?,proof=? WHERE id=?',(js(box),js(proof),row['id']))
  elif name=='THREE_REPORT':
   p=work/'RUN_REPORT_C6T.json';d=json.loads(p.read_text());d['learned']=[];p.write_text(js(d)+'\n')
  else:raise ValueError('UNKNOWN_MUTANT_'+name)
  c.commit()
 finally:c.close()

def fingerprints(root):return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
def run(work,code):
 work=Path(work);results=[]
 with contextlib.redirect_stdout(io.StringIO()):
  for v in ('ACTIVE','THREE_COORD'):audit_case(work/v,code)
 jobs=[(n,'ACTIVE',n in RESEALED,mutate) for n in BASE]+[(n,'THREE_COORD' if n.startswith('THREE_') else 'ACTIVE',n.endswith(('REHASH','RECHAIN')),alter) for n in EXTRA]
 with tempfile.TemporaryDirectory(prefix='P1_C6T_FALSIFICATIONS_') as tmp:
  for i,(name,variant,resealed,fn) in enumerate(jobs):
   target=Path(tmp)/str(i);shutil.copytree(work/variant,target);before=fingerprints(target);fn(target,name)
   if before==fingerprints(target):raise RuntimeError('T_MUTANT_NO_CHANGE_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit_case(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6T_'):raise
    results.append({'case':name,'variant':variant,'rejected':True,'reason':str(e),'resealed':resealed})
   else:raise RuntimeError('T_MUTANT_ACCEPTED_'+name)
 result={'status':'PASS_C6T_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(x['resealed'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6T.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
