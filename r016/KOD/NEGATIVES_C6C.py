"""Controlled modifications of archived run, with independent C6C re-audit."""
import argparse,hashlib,json,sqlite3,shutil,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6C import audit

def alter(c,work,name):
 if name=='WRONG_CONSUMER':c.execute("UPDATE wrong SET consumer='DENY'")
 elif name=='WRONG_ACTUAL':c.execute("UPDATE wrong SET actual='ALLOW'")
 elif name=='SQL_ORIGIN_LABEL':
  x=sqlite3.connect(work/'PHYSICAL_SQL.sqlite');x.execute("UPDATE origin_calls SET decision='DENY' WHERE request_id='SQL:E1'");x.commit();x.close()
 elif name=='ORIGIN_ROW_Q':c.execute("UPDATE origin SET q='{}' WHERE id='SQL:E1'")
 elif name=='RECEIPT_HMAC':
  r=c.execute("SELECT receipt FROM origin WHERE id='SQL:E1'").fetchone();v=json.loads(r[0]);v['mac']='0'*64;c.execute('UPDATE origin SET receipt=? WHERE id=?',(json.dumps(v,sort_keys=True,separators=(',',':')),'SQL:E1'))
 elif name=='RECEIPT_FULL_REHASH':
  r=c.execute("SELECT receipt FROM origin WHERE id='SQL:E1'").fetchone();v=json.loads(r[0]);v['label']='DENY';b=json.dumps(v,sort_keys=True,separators=(',',':'))
  c.execute('UPDATE origin SET receipt=?,receipt_sha=? WHERE id=?',(b,hashlib.sha256(b.encode()).hexdigest(),'SQL:E1'))
 elif name=='CP3_SUFFIX':
  p=work/'HTTP_SQL.jsonl';ls=p.read_text().splitlines();q=json.loads(ls[1]);q['request']['id']='SQL:CP3:PAID';ls[1]=json.dumps(q);p.write_text('\n'.join(ls)+'\n')
 elif name=='PREPARED_SHA':
  p=work/'HTTP_SQL.jsonl';ls=p.read_text().splitlines();q=json.loads(ls[2]);q['request']['prepared_sha']='0'*64;ls[2]=json.dumps(q);p.write_text('\n'.join(ls)+'\n')
 elif name=='FAMILY_REV1':c.execute("UPDATE family SET models='[]' WHERE revision=1")
 elif name=='FAMILY_REV2':c.execute("UPDATE family SET models='[]' WHERE revision=2")
 elif name=='FAMILY_PARENT':c.execute('UPDATE family SET parent=98 WHERE revision=2')
 elif name=='VALIDATION_LINEAGE':c.execute('UPDATE family SET source_refs=? WHERE revision=2',(json.dumps(['SQL:DISPUTE']),))
 elif name=='VALIDATION_LABEL':c.execute('UPDATE origin SET label=? WHERE id=?',('DENY','SQL:VALIDATE:0'))
 elif name=='CERT_PROOF_CODE':
  r=c.execute('SELECT proof FROM certificates LIMIT 1').fetchone();v=json.loads(r[0]);v['code_sha']='0'*64
  c.execute('UPDATE certificates SET proof=? WHERE id=(SELECT id FROM certificates LIMIT 1)',(json.dumps(v),))
 elif name=='CERT_REOPEN':c.execute('UPDATE certificates SET status=? WHERE revision=1',('ACTIVE',))
 elif name=='ISSUE_RESURRECT':c.execute('UPDATE issues SET status=? WHERE id=?',('ACKED','SQL:OLD_PENDING'))
 elif name=='ISSUE_REVISION':c.execute('UPDATE issues SET revision=? WHERE id=?',(1,'SQL:DENY_R2'))
 elif name=='RECEIVER_LABEL':c.execute('UPDATE receiver SET label=? WHERE id=?',('DENY','SQL:ALLOW_R1'))
 elif name=='RECEIVER_HASH_RESEAL':
  r=c.execute('SELECT q,revision,cert FROM issues WHERE id=?',('SQL:ALLOW_R1',)).fetchone();v={'id':'SQL:ALLOW_R1','label':'DENY','q':json.loads(r[0]),'revision':r[1],'cert':r[2]}
  c.execute('UPDATE receiver SET label=?,receipt_sha=? WHERE id=?',('DENY',hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest(),'SQL:ALLOW_R1'))
 elif name=='DIAGNOSTIC_EFFECT':
  x=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite');x.execute('UPDATE effects SET consumed_label=?',('DENY',));x.commit();x.close()
 elif name=='EPOCH_KEY':
  p=work/'SQL_EXPIRED_KEY.json';v=json.loads(p.read_text());v['epoch']='0'*64;p.write_text(json.dumps(v)+'\n')
 elif name=='HTTP_ORIGIN_RESPONSE':
  p=work/'HTTP_SQL.jsonl';ls=p.read_text().splitlines();ix=next(i for i,s in enumerate(ls) if json.loads(s)['endpoint']=='/origin');v=json.loads(ls[ix]);v['response']['label']='DENY';ls[ix]=json.dumps(v);p.write_text('\n'.join(ls)+'\n')
 elif name=='HASH_CHAIN':c.execute('UPDATE events SET sha=? WHERE seq=3',('0',))
 else:raise AssertionError('UNKNOWN_MUTATION_'+name)

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code)
 names=['WRONG_CONSUMER','WRONG_ACTUAL','SQL_ORIGIN_LABEL','ORIGIN_ROW_Q','RECEIPT_HMAC','RECEIPT_FULL_REHASH',
 'CP3_SUFFIX','PREPARED_SHA','FAMILY_REV1','FAMILY_REV2','FAMILY_PARENT','VALIDATION_LINEAGE','VALIDATION_LABEL','CERT_PROOF_CODE',
 'CERT_REOPEN','ISSUE_RESURRECT','ISSUE_REVISION','RECEIVER_LABEL','RECEIVER_HASH_RESEAL','DIAGNOSTIC_EFFECT',
 'EPOCH_KEY','HTTP_ORIGIN_RESPONSE','HASH_CHAIN']
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6C_NEG_') as temp:
  for index,name in enumerate(names):
   dest=Path(temp)/str(index);shutil.copytree(work,dest)
   before={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   c=sqlite3.connect(dest/'P1_TRANSFER.sqlite')
   try:alter(c,dest,name);c.commit()
   finally:c.close()
   after={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   if before==after:raise AssertionError('C6C_MUTATION_NOOP_'+name)
   try:audit(dest,code)
   except AssertionError as ex:
    if not str(ex).startswith('AUDIT_C6C_'):raise
    results.append({'name':name,'reason':str(ex),'rejected':True,'rehashed':name in ('RECEIPT_FULL_REHASH','RECEIVER_HASH_RESEAL')})
   else:raise AssertionError('C6C_FALSE_PASS_'+name)
 summary={'status':'PASS_C6C_SEMANTIC_NEGATIVES','count':len(results),'rehashed':sum(r['rehashed'] for r in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6C.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'status':summary['status'],'count':summary['count'],'rehashed':summary['rehashed']}));return summary
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True);b=a.parse_args();run(b.work,b.code)
