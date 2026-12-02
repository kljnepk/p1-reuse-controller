"""Source claim 1(a-i) semantic mutants, including coherent hash resealing.
All mutations are made on isolated copies. Arbitrary runtime exceptions cannot
count as a PASS; only independent AUDIT_C6P assertions qualify.
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6P import audit,js,dg

def mutate(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite')
 try:
  if name=='K1_SOURCE':c.execute("UPDATE p1_k1 SET e1_id='FAKE:E1'")
  elif name=='K1_SOURCE_DIGEST':c.execute("UPDATE p1_k1 SET e1_receipt=?",('0'*64,))
  elif name=='K1_WRONG_Y1':c.execute("UPDATE p1_k1 SET y1='DENY'")
  elif name=='K1_G1_RESEAL':
   g=json.loads(c.execute('SELECT g1 FROM p1_k1').fetchone()[0]);g['bridge_difference']=22;c.execute('UPDATE p1_k1 SET g1=?',(js(g),))
  elif name=='K1_REACTIVATE':c.execute("UPDATE p1_k1 SET status='ACTIVE'")
  elif name=='E2_COORD':c.execute('UPDATE p1_y1_consumption SET coord=?',(js({'x':0}),))
  elif name=='E2_REF':c.execute("UPDATE p1_y1_consumption SET reference_id='FAKE:PAID'")
  elif name=='E2_Y2':c.execute("UPDATE p1_y1_consumption SET y2='ALLOW'")
  elif name=='E2_STAGE':c.execute("UPDATE p1_y1_consumption SET stage='INTENT'")
  elif name=='E2_RESEAL_RECEIPT':
   receipt=json.loads(c.execute('SELECT receipt FROM p1_y1_consumption').fetchone()[0]);receipt['effect']['reused_y1']='DENY';receipt['sha256']=dg(receipt['effect']);c.execute('UPDATE p1_y1_consumption SET receipt=?,consumer_sha=?',(js(receipt),receipt['sha256']))
  elif name=='CONSUMER_EFFECT':
   x=sqlite3.connect(work/'C6P_DOWNSTREAM.sqlite');x.execute("UPDATE effects SET reused_y1='DENY'");x.commit();x.close()
  elif name=='CONSUMER_RESEAL':
   x=sqlite3.connect(work/'C6P_DOWNSTREAM.sqlite');r=x.execute('SELECT op_id,source,source_receipt,request,reused_y1,downstream_output FROM effects').fetchone()
   d={'op_id':r[0],'source':r[1],'source_receipt':r[2],'request':json.loads(r[3]),'reused_y1':'DENY','downstream_output':json.loads(r[5])}
   x.execute('UPDATE effects SET reused_y1=?,committed_sha=?',('DENY',dg(d)));x.commit();x.close()
  elif name=='PAID_E2_LABEL_RESEAL':
   w="id='C6P:E2:C6P_ORIGINAL_E2:PAID'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['label']='ALLOW'
   c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE '+w,('ALLOW',js(receipt),dg(receipt)))
  elif name=='E1_PHASE':
   w="id='C6L:INITIAL:E1'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['join_receipt']['phase']=0
   c.execute('UPDATE paid SET receipt=?,receipt_sha=? WHERE '+w,(js(receipt),dg(receipt)))
  elif name=='E2_G1_OLD_SIGNATURE':
   q=json.loads(c.execute('SELECT coord FROM p1_y1_consumption').fetchone()[0]);q['sql']['requested']=4
   c.execute('UPDATE p1_y1_consumption SET coord=?',(js(q),))
  elif name=='DELTA_MASK':c.execute('UPDATE l_subsets SET mask=? WHERE rowid=(SELECT min(rowid) FROM l_subsets)',(js(['graph.credit']),))
  elif name=='DELTA_COORD':c.execute('UPDATE l_subsets SET coord=? WHERE rowid=(SELECT min(rowid) FROM l_subsets)',(js({'graph':{},'sql':{}}),))
  elif name=='DELTA_CP_STALE':
   r=c.execute('SELECT rowid,record FROM l_subsets WHERE mask=?',(js(['graph.amount']),)).fetchone();v=json.loads(r[1]);v['graph_stage']=1;c.execute('UPDATE l_subsets SET record=? WHERE rowid=?',(js(v),r[0]))
  elif name=='DELTA_SOURCE_SWAP':
   r=c.execute('SELECT rowid,record FROM l_subsets WHERE mask=?',(js(['sql.locked']),)).fetchone();v=json.loads(r[1]);v['graph_source_id']='C6H:G:IMPOSTOR';c.execute('UPDATE l_subsets SET record=? WHERE rowid=?',(js(v),r[0]))
  elif name=='FAMILY_H_RESEALED':
   w="domain='JOINT' AND revision=2";r=json.loads(c.execute('SELECT models FROM family WHERE '+w).fetchone()[0]);r[0]['threshold']+=1;c.execute('UPDATE family SET models=? WHERE '+w,(js(r),))
  elif name=='FAMILY_PARENT':c.execute("UPDATE family SET parent=44 WHERE domain='JOINT' AND revision=2")
  elif name=='FAMILY_REVIVE_OLD':c.execute("UPDATE family SET status='ACTIVE' WHERE domain='JOINT' AND revision=1")
  elif name=='CERT_BOX_RESEAL':
   row=c.execute("SELECT id,box,proof FROM certificates WHERE domain='JOINT' AND label='ALLOW'").fetchone();box=json.loads(row[1]);pf=json.loads(row[2]);box['sql']['locked']=[0,1];pf['box']=box
   c.execute('UPDATE certificates SET box=?,proof=? WHERE id=?',(js(box),js(pf),row[0]))
  elif name=='CERT_SOURCE':c.execute("UPDATE certificates SET source='FAKE:SOURCE' WHERE domain='JOINT' AND label='DENY'")
  elif name=='YCHILD_RECEIVER':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6P:LATER:ALLOW'")
  elif name=='YCHILD_OUTBOX':c.execute("UPDATE l_outbox SET source_id='FAKE:SOURCE' WHERE id='C6P:LATER:DENY'")
  elif name=='YCHILD_PAID_POST_RESEAL':
   w="id='C6P:LATER:ALLOW:POST'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['label']='DENY'
   c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE '+w,('DENY',js(receipt),dg(receipt)))
  elif name=='FALLBACK_UNPAID':c.execute("UPDATE l_inbox SET result=? WHERE id='C6P:FALLBACK'",(js({'mode':'YCHILD_REUSE','label':'DENY'}),))
  elif name=='PARENT_CORRUPTED':c.execute("UPDATE family SET status='OFF' WHERE domain='SQL' AND revision=2")
  elif name=='EVENT_RECHAIN':
   c.execute('UPDATE events SET payload=? WHERE seq=70',(js({'forged':True}),))
   prev='0'*64
   for seq,domain,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
    val=dg({'domain':domain,'op':op,'payload':json.loads(payload),'prev':prev})
    c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,val,seq));prev=val
  else:raise AssertionError('UNKNOWN_CASE_'+name)
  c.commit()
 finally:c.close()

CASES=['K1_SOURCE','K1_SOURCE_DIGEST','K1_WRONG_Y1','K1_G1_RESEAL','K1_REACTIVATE',
 'E2_COORD','E2_REF','E2_Y2','E2_STAGE','E2_RESEAL_RECEIPT','CONSUMER_EFFECT','CONSUMER_RESEAL',
 'PAID_E2_LABEL_RESEAL','E1_PHASE','E2_G1_OLD_SIGNATURE','DELTA_MASK','DELTA_COORD','DELTA_CP_STALE',
 'DELTA_SOURCE_SWAP','FAMILY_H_RESEALED','FAMILY_PARENT','FAMILY_REVIVE_OLD','CERT_BOX_RESEAL',
 'CERT_SOURCE','YCHILD_RECEIVER','YCHILD_OUTBOX','YCHILD_PAID_POST_RESEAL','FALLBACK_UNPAID',
 'PARENT_CORRUPTED','EVENT_RECHAIN']
RESEALED={'K1_G1_RESEAL','E2_RESEAL_RECEIPT','CONSUMER_RESEAL','PAID_E2_LABEL_RESEAL',
 'E1_PHASE','FAMILY_H_RESEALED','CERT_BOX_RESEAL','YCHILD_PAID_POST_RESEAL','EVENT_RECHAIN'}

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code)
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6P_MUTANTS_') as temp:
  for i,name in enumerate(CASES):
   target=Path(temp)/f'M{i:02d}';shutil.copytree(work,target)
   before={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
   mutate(target,name)
   after={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
   if before==after:raise RuntimeError('STOP_C6P_NEGATIVE_NO_CHANGE_'+name)
   try:audit(target,code,deep=False)
   except AssertionError as err:
    if not str(err).startswith('AUDIT_C6P_'):raise
    results.append({'case':name,'rejected':True,'reason':str(err),'resealed':name in RESEALED})
   else:raise RuntimeError('STOP_C6P_MUTATION_NOT_REJECTED_'+name)
 summary={'status':'PASS_C6P_SEMANTIC_FALSIFICATIONS','count':len(CASES),'resealed':len(RESEALED),'cases':results}
 (work/'NEGATIVE_RESULT_C6P.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 print(js({'status':summary['status'],'count':summary['count'],'resealed':summary['resealed']}),flush=True);return summary

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
