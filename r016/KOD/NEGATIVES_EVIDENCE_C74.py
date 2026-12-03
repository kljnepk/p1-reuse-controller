"""Resealed cache claims must still fail independent provenance/coverage checks."""
import argparse,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_EVIDENCE_C74 import audit_grid
from AUDIT_C71 import js,dg
from NEGATIVES_C71 import rechain

def run(work,code):
 work=Path(work);cases=[];source=work/'LATE_EMPTY';audit_grid(source,code)
 names=['ROW_REMOVED','ORIGIN_REMOVED','ORIGIN_NOT_DONE','CONTEXT_WIRE_REMOVED','CONTEXT_WITNESS_REMOVED','CERT_REUSED_HASH_FALSE','ANCHOR_REMOVED','COORD_RESEALED','PHYSICAL_ID_RESEALED','ORIGIN_JOB_RESEALED','SOURCE_RESEALED','H_RESEALED','RECEIPT_RESEALED','FRESH_EXECUTION_RESEALED','CONTEXT_VERSION_RESEALED','PROOF_UNIVERSAL_RESEALED']
 with tempfile.TemporaryDirectory(prefix='C74_NEGATIVE_') as tmp:
  for index,name in enumerate(names):
   dst=Path(tmp)/str(index);shutil.copytree(source,dst);c=sqlite3.connect(dst/'MACHINE.sqlite');c.row_factory=sqlite3.Row;r=c.execute('SELECT * FROM c74_reused_checks ORDER BY rowid LIMIT 1').fetchone();b=json.loads(r['body']);cert=c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=3 LIMIT 1").fetchone()
   if name=='ROW_REMOVED':c.execute('DELETE FROM c74_reused_checks WHERE job=? AND coord=?',(r['job'],r['coord']))
   elif name=='ORIGIN_REMOVED':c.execute('DELETE FROM u_checks WHERE id=?',(b['paid_id'],))
   elif name=='ORIGIN_NOT_DONE':c.execute("UPDATE l_repairs SET stage='VALIDATE' WHERE id=?",(b['origin_job'],))
   elif name=='CONTEXT_WIRE_REMOVED':
    q=sqlite3.connect(dst/'LIVE_TARGET/PHYSICAL.sqlite');q.execute("DELETE FROM wire WHERE path='/status'");q.commit();q.close()
   elif name=='CONTEXT_WITNESS_REMOVED':c.execute('DELETE FROM c74_context WHERE id=?',(b['context_id'],))
   elif name=='CERT_REUSED_HASH_FALSE':
    q=json.loads(cert['proof']);q['reused_grid_sha']='wrong';c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(q),cert['id']))
   elif name=='ANCHOR_REMOVED':c.execute('DELETE FROM paid WHERE id=?',(cert['source'],))
   elif name=='CONTEXT_VERSION_RESEALED':
    ctx=c.execute('SELECT * FROM c74_context WHERE id=?',(b['context_id'],)).fetchone();q=json.loads(ctx['body']);q['TARGET']['version']=99;c.execute('UPDATE c74_context SET body=?,digest=? WHERE id=?',(js(q),dg(q),ctx['id']));b['context_sha']=dg(q)
   elif name=='PROOF_UNIVERSAL_RESEALED':
    q=json.loads(cert['proof']);q['universal_equivalence_claim']=True;c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(q),cert['id']))
   else:
    field,value={'COORD_RESEALED':('coord',{}),'PHYSICAL_ID_RESEALED':('paid_id','missing'),'ORIGIN_JOB_RESEALED':('origin_job',r['job']),'SOURCE_RESEALED':('source_sha','wrong'),'H_RESEALED':('h_sha',dg([])),'RECEIPT_RESEALED':('receipt_sha','wrong'),'FRESH_EXECUTION_RESEALED':('fresh_physical_call',True)}[name];b[field]=value
   if name.endswith('RESEALED') and name!='PROOF_UNIVERSAL_RESEALED':
    c.execute('UPDATE c74_reused_checks SET body=?,digest=? WHERE job=? AND coord=?',(js(b),dg(b),r['job'],r['coord']))
    for e in c.execute("SELECT * FROM events WHERE op='74_GRID_EVIDENCE_REUSED'").fetchall():
     x=json.loads(e['payload'])
     if x['record_sha']==r['digest']:x.update(record_sha=dg(b),coord=b['coord'],paid_id=b['paid_id']);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(x),e['seq']))
    for cr in c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=3").fetchall():
     pr=json.loads(cr['proof']);pr['reused_grid_sha']=dg([dict(x) for x in c.execute('SELECT * FROM c74_reused_checks WHERE job=? ORDER BY coord',(r['job'],))]);c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(pr),cr['id']))
   rechain(c);c.commit();c.close()
   try:audit_grid(dst,code)
   except AssertionError as e:assert str(e).startswith(('AUDIT_C71_','AUDIT_C72_'));cases.append({'case':name,'reason':str(e),'resealed':name.endswith('RESEALED')})
   else:raise AssertionError('74_MUTATION_ACCEPTED_'+name)
   shutil.rmtree(dst)
 result={'status':'PASS_C74_CARRIED_EVIDENCE_FALSIFICATIONS','count':len(cases),'resealed':sum(x['resealed'] for x in cases),'cases':cases};(work/'NEGATIVE_RESULT_EVIDENCE_C74.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
