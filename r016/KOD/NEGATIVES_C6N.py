"""20 separately mutated evidence copies, independent auditor must reject semantically."""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6N import audit,js,dg

CASES=['HISTORIC_EVENT','HISTORIC_RECEIVER','EPOCH_CHAIN','SOURCE_PIN','CURRENT_EPOCH',
 'QUAL_FAMILY_SHA','QUAL_CROSS_EVIDENCE','GRAPH_LABEL','GRAPH_RECEIPT_RESEALED',
 'SQL_LABEL','SQL_RECEIPT_RESEALED','JOIN_MAC','JOIN_PAYLOAD_RESEALED',
 'CERT_ANCHOR_STALE','CERT_SCOPE','ISSUE_STALE_EPOCH','RECEIVER_MISMATCH',
 'POST_MISMATCH','JOIN_FAKE_REUSE','EVENT_RECHAIN']
RESEAL={'GRAPH_RECEIPT_RESEALED','SQL_RECEIPT_RESEALED','JOIN_PAYLOAD_RESEALED','EVENT_RECHAIN'}

def mut(c,work,n):
 if n=='HISTORIC_EVENT':c.execute("UPDATE events SET op=? WHERE seq=1",('FORGED',))
 elif n=='HISTORIC_RECEIVER':c.execute("UPDATE receiver SET label=? WHERE id=(SELECT id FROM receiver ORDER BY rowid LIMIT 1)",('DENY',))
 elif n=='EPOCH_CHAIN':c.execute("UPDATE n_sessions SET old_epoch=? WHERE generation=2 AND domain='GRAPH'",('0'*48,))
 elif n=='SOURCE_PIN':c.execute("UPDATE n_sessions SET source_sha=? WHERE generation=2 AND domain='SQL'",('0'*64,))
 elif n=='CURRENT_EPOCH':c.execute("UPDATE epochs SET epoch=? WHERE domain='JOINT'",('0'*48,))
 elif n=='QUAL_FAMILY_SHA':c.execute("UPDATE n_qualifications SET models_sha=? WHERE generation=1 AND domain='GRAPH'",('0'*64,))
 elif n=='QUAL_CROSS_EVIDENCE':c.execute("UPDATE n_qualifications SET evidence=? WHERE generation=1 AND domain='GRAPH'",(js(['N1:SQL:E1']),))
 elif n=='GRAPH_LABEL':c.execute("UPDATE paid SET label=? WHERE id='N1:GRAPH:E1'",('DENY',))
 elif n=='GRAPH_RECEIPT_RESEALED':
  r=json.loads(c.execute("SELECT receipt FROM paid WHERE id='N1:GRAPH:E1'").fetchone()[0]);r['origin_receipt']['max_flow']+=1
  c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='N1:GRAPH:E1'",(js(r),dg(r)))
 elif n=='SQL_LABEL':c.execute("UPDATE paid SET label=? WHERE id='N1:SQL:E1'",('DENY',))
 elif n=='SQL_RECEIPT_RESEALED':
  r=json.loads(c.execute("SELECT receipt FROM paid WHERE id='N1:SQL:E1'").fetchone()[0]);r['origin_receipt']['label']='DENY'
  c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='N1:SQL:E1'",(js(r),dg(r)))
 elif n=='JOIN_MAC':
  r=json.loads(c.execute("SELECT receipt FROM paid WHERE id='N1:JOINT:PAID_FALLBACK'").fetchone()[0]);r['join_receipt']['mac']='0'*64
  c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='N1:JOINT:PAID_FALLBACK'",(js(r),dg(r)))
 elif n=='JOIN_PAYLOAD_RESEALED':
  r=json.loads(c.execute("SELECT receipt FROM paid WHERE id='N1:JOINT:PAID_FALLBACK'").fetchone()[0]);r['join_receipt']['label']='DENY'
  c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='N1:JOINT:PAID_FALLBACK'",(js(r),dg(r)))
 elif n=='CERT_ANCHOR_STALE':c.execute("UPDATE certificates SET source=? WHERE id='C6D:GRAPH:3:ALLOW'",('GRAPH:ANCHOR:ALLOW',))
 elif n=='CERT_SCOPE':
  r=json.loads(c.execute("SELECT box FROM certificates WHERE id='C6D:SQL:3:DENY'").fetchone()[0]);r['stock'][1]+=1
  c.execute("UPDATE certificates SET box=? WHERE id='C6D:SQL:3:DENY'",(js(r),))
 elif n=='ISSUE_STALE_EPOCH':c.execute("UPDATE issues SET epoch=? WHERE id='N2:SQL:DELIVER:DENY'",('0'*48,))
 elif n=='RECEIVER_MISMATCH':c.execute("UPDATE receiver SET label=? WHERE id='N2:GRAPH:DELIVER:ALLOW'",('DENY',))
 elif n=='POST_MISMATCH':c.execute("UPDATE paid SET label=? WHERE id='N2:SQL:DELIVER:ALLOW:POST'",('DENY',))
 elif n=='JOIN_FAKE_REUSE':c.execute("UPDATE n_joins SET paid_id=? WHERE generation=1",('N1:GRAPH:E1',))
 elif n=='EVENT_RECHAIN':
  c.execute('UPDATE events SET payload=? WHERE seq=(SELECT max(seq) FROM events)',(js({'fake':True}),))
  prev='0'*64
  for seq,d,op,pay in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
   h=dg({'domain':d,'op':op,'payload':json.loads(pay),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,seq));prev=h
 else:raise RuntimeError('UNKNOWN_MUTATION')

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent);audit(work,code,parent)
 result=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6N_MUT_') as tmp:
  for i,name in enumerate(CASES):
   target=Path(tmp)/str(i);shutil.copytree(work,target)
   con=sqlite3.connect(target/'MACHINE.sqlite')
   before=[(p.relative_to(target).as_posix(),hashlib.sha256(p.read_bytes()).hexdigest()) for p in target.rglob('*') if p.is_file()]
   try:mut(con,target,name);con.commit()
   finally:con.close()
   after=[(p.relative_to(target).as_posix(),hashlib.sha256(p.read_bytes()).hexdigest()) for p in target.rglob('*') if p.is_file()]
   if before==after:raise AssertionError('C6N_MUTATION_NO_EFFECT_'+name)
   try:audit(target,code,parent)
   except AssertionError as exc:
    if not str(exc).startswith('AUDIT_C6N_'):raise
    result.append({'case':name,'rejected':True,'coherent_rehash':name in RESEAL,'reason':str(exc)})
   else:raise AssertionError('C6N_MUTATION_ACCEPTED_'+name)
 summary={'status':'PASS_C6N_SEMANTIC_MUTATIONS','count':len(result),'resealed':sum(x['coherent_rehash'] for x in result),'cases':result}
 (work/'NEGATIVE_RESULT_C6N.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 print(js({'status':summary['status'],'count':summary['count'],'resealed':summary['resealed']}),flush=True)
 return summary
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
