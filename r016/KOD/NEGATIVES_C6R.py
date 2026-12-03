"""Source claim 1(a-i) plus live claims 11-12 semantic mutants, including coherent hash resealing.
All mutations are made on isolated copies. Arbitrary runtime exceptions cannot
count as a PASS; only independent AUDIT_C6P assertions qualify.
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6R import audit_case as audit,js,dg

def historical_mutate(work,name):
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
   x=sqlite3.connect(work/'C6R_DOWNSTREAM.sqlite');x.execute("UPDATE effects SET reused_y1='DENY'");x.commit();x.close()
  elif name=='CONSUMER_RESEAL':
   x=sqlite3.connect(work/'C6R_DOWNSTREAM.sqlite');r=x.execute('SELECT op_id,source,source_receipt,request,reused_y1,downstream_output FROM effects').fetchone()
   d={'op_id':r[0],'source':r[1],'source_receipt':r[2],'request':json.loads(r[3]),'reused_y1':'DENY','downstream_output':json.loads(r[5])}
   x.execute('UPDATE effects SET reused_y1=?,committed_sha=?',('DENY',dg(d)));x.commit();x.close()
  elif name=='PAID_E2_LABEL_RESEAL':
   w="id="+"'"+json.loads((work/'SCENARIO.json').read_text())['ids']['mismatch'].replace("'","''")+":REFERENCE:PAID'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['label']='ALLOW'
   c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE '+w,('ALLOW',js(receipt),dg(receipt)))
  elif name=='E1_PHASE':
   w="id="+"'"+json.loads((work/'SCENARIO.json').read_text())['ids']['source'].replace("'","''")+"'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['join_receipt']['phase']=0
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
  elif name=='YCHILD_RECEIVER':c.execute("UPDATE receiver SET label='DENY' WHERE id='C6R:R2:ALLOW'")
  elif name=='YCHILD_OUTBOX':c.execute("UPDATE l_outbox SET source_id='FAKE:SOURCE' WHERE id='C6R:R2:DENY'")
  elif name=='YCHILD_PAID_POST_RESEAL':
   w="id='C6R:R2:ALLOW:POST'";receipt=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);receipt['label']='DENY'
   c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE '+w,('DENY',js(receipt),dg(receipt)))
  elif name=='FALLBACK_UNPAID':c.execute("UPDATE l_inbox SET result=? WHERE id='C6R:OUTSIDE'",(js({'mode':'YCHILD_REUSE','label':'DENY'}),))
  elif name=='PARENT_CORRUPTED':c.execute("UPDATE family SET status='OFF' WHERE domain='SQL' AND revision=2")
  elif name=='EVENT_RECHAIN':
   row=c.execute("SELECT seq,payload FROM events WHERE op='R_Y1_CONSUMED' ORDER BY seq LIMIT 1").fetchone();v=json.loads(row[1]);v['binding_sha']='0'*64
   c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]))
   prev='0'*64
   for seq,domain,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
    val=dg({'domain':domain,'op':op,'payload':json.loads(payload),'prev':prev})
    c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,val,seq));prev=val
  elif name=='MULTIH_DROP_SECOND_H':
   w="domain='JOINT' AND revision=2";m=json.loads(c.execute('SELECT models FROM family WHERE '+w).fetchone()[0]);m.pop();c.execute('UPDATE family SET models=? WHERE '+w,(js(m),))
  elif name=='MULTIH_EMPTY_H':
   c.execute("UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2")
  elif name=='MULTIH_WRONG_SECOND_H_RESEALED':
   w="domain='JOINT' AND revision=2";m=json.loads(c.execute('SELECT models FROM family WHERE '+w).fetchone()[0]);m[1]['threshold']=1
   c.execute('UPDATE family SET models=? WHERE '+w,(js(m),))
  elif name=='REV2_REVIVE_CERT':
   c.execute("UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:2:ALLOW'")
  elif name=='REV3_WRONG_PARENT':
   c.execute("UPDATE family SET parent=1 WHERE domain='JOINT' AND revision=3")
  elif name=='REV3_WRONG_H':
   w="domain='JOINT' AND revision=3";m=json.loads(c.execute('SELECT models FROM family WHERE '+w).fetchone()[0]);m[0]['threshold']+=2
   c.execute('UPDATE family SET models=? WHERE '+w,(js(m),))
  elif name=='DISPUTE_FAKE_LABEL_RESEALED':
   w="id='C6R:DISPUTE:FALLBACK'";rec=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);rec['label']='DENY'
   c.execute('UPDATE paid SET receipt=?,label=?,receipt_sha=? WHERE '+w,(js(rec),'DENY',dg(rec)))
  elif name=='DISPUTE_FAKE_COORD_RESEALED':
   w="id='C6R:DISPUTE:FALLBACK'";rec=json.loads(c.execute('SELECT receipt FROM paid WHERE '+w).fetchone()[0]);rec['coord']['graph']['credit']=28
   c.execute('UPDATE paid SET receipt=?,coord=?,receipt_sha=? WHERE '+w,(js(rec),js(rec['coord']),dg(rec)))
  elif name=='DISPUTE_FORGED_SOURCE':
   c.execute("UPDATE l_inbox SET coord=? WHERE id='C6R:DISPUTE'",(js({'graph':{},'sql':{}}),))
  elif name=='REV3_EVIDENCE_DROP_DISPUTE':
   w="domain='JOINT' AND revision=3";ids=json.loads(c.execute('SELECT evidence FROM family WHERE '+w).fetchone()[0]);ids.remove('C6R:DISPUTE:FALLBACK');c.execute('UPDATE family SET evidence=? WHERE '+w,(js(ids),))
  elif name=='REV3_CERT_SOURCE_SWAP':
   c.execute("UPDATE certificates SET source='REPAIR:1:VALIDATE:DENY' WHERE id='C6D:JOINT:3:ALLOW'")
  elif name=='REV3_RECEIVER':
   c.execute("UPDATE receiver SET label='DENY' WHERE id='C6R:R3:ALLOW'")
  elif name=='REV3_OUTBOX_SOURCE':
   c.execute("UPDATE l_outbox SET source_id='REPAIR:1:VALIDATE:ALLOW' WHERE id='C6R:R3:DENY'")
  elif name=='REV3_ISSUE_STALE':
   c.execute("UPDATE issues SET revision=2 WHERE id='C6R:R3:ALLOW'")
  elif name=='DISPUTE_EVENT_RECHAIN':
   row=c.execute("SELECT seq,payload FROM events WHERE op='C6Q_MULTIH_FALLBACK_DISCRIMINATED'").fetchone()
   rec=json.loads(row[1]);rec['old_certificates_revoked']=1;c.execute('UPDATE events SET payload=? WHERE seq=?',(js(rec),row[0]))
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
 'PARENT_CORRUPTED','EVENT_RECHAIN',
 'MULTIH_DROP_SECOND_H','MULTIH_EMPTY_H','MULTIH_WRONG_SECOND_H_RESEALED',
 'REV2_REVIVE_CERT','REV3_WRONG_PARENT','REV3_WRONG_H',
 'DISPUTE_FAKE_LABEL_RESEALED','DISPUTE_FAKE_COORD_RESEALED','DISPUTE_FORGED_SOURCE',
 'REV3_EVIDENCE_DROP_DISPUTE','REV3_CERT_SOURCE_SWAP','REV3_RECEIVER',
 'REV3_OUTBOX_SOURCE','REV3_ISSUE_STALE','DISPUTE_EVENT_RECHAIN']
RESEALED={'K1_G1_RESEAL','E2_RESEAL_RECEIPT','CONSUMER_RESEAL','PAID_E2_LABEL_RESEAL',
 'E1_PHASE','FAMILY_H_RESEALED','CERT_BOX_RESEAL','YCHILD_PAID_POST_RESEAL','EVENT_RECHAIN',
 'MULTIH_WRONG_SECOND_H_RESEALED','REV3_WRONG_H','DISPUTE_FAKE_LABEL_RESEALED',
 'DISPUTE_FAKE_COORD_RESEALED','DISPUTE_EVENT_RECHAIN'}

NEW_CASES=['SOURCE_SEAL_REHASH','SOURCE_CHECKPOINT_REHASH','SOURCE_COMPONENT_SWAP',
 'REPAIR_NEW_SOURCE_ID','REPAIR_NEW_BRIDGE_SAME_COORD','REPAIR_NEW_CATALOG',
 'REPAIR_REPORTS_SOURCE_CALL','TRIAL_NEW_CP_ID','TRIAL_NEW_CATALOG_REHASH',
 'MATCH_AS_MISMATCH','MATCH_RESULT_FALSE','SOURCE_EVENT_AFTER_E2']
CASES+=NEW_CASES
RESEALED|={'SOURCE_SEAL_REHASH','SOURCE_CHECKPOINT_REHASH','TRIAL_NEW_CATALOG_REHASH'}

def mutate(work,name):
 if name not in NEW_CASES:return historical_mutate(work,name)
 c=sqlite3.connect(work/'MACHINE.sqlite')
 try:
  if name.startswith('SOURCE_'):
   body=json.loads(c.execute('SELECT body FROM r_original_e1').fetchone()[0])
   if name=='SOURCE_SEAL_REHASH':body['bridge']['tag']='new-source-copy'
   elif name=='SOURCE_CHECKPOINT_REHASH':
    cp=body['bridge']['src']['graph_catalog'][2];cp['state']['request']['amount']+=1;cp['state_sha256']=dg(cp['state'])
   elif name=='SOURCE_COMPONENT_SWAP':body['bridge']['src']['sql']['id']='LATE_SOURCE'
   elif name=='SOURCE_EVENT_AFTER_E2':body['source_event']=999
   c.execute('UPDATE r_original_e1 SET body=?,digest=?',(js(body),dg(body)))
  elif name.startswith('REPAIR_'):
   d=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()[0])
   if name=='REPAIR_NEW_SOURCE_ID':d['source']['id']='REPAIR:1:SOURCE:0'
   elif name=='REPAIR_NEW_BRIDGE_SAME_COORD':d['source']['bridge']['tag']='REPAIR:1:SRC:0'
   elif name=='REPAIR_NEW_CATALOG':d['source']['bridge']['src']['graph_catalog'][2]['checkpoint_id']='LATE_CP3'
   elif name=='REPAIR_REPORTS_SOURCE_CALL':d['source_trials']=1
   c.execute("UPDATE l_repairs SET data=? WHERE id='REPAIR:1'",(js(d),))
  elif name.startswith('TRIAL_'):
   r=c.execute('SELECT rowid,record FROM l_subsets WHERE mask=?',(js(['graph.amount']),)).fetchone();v=json.loads(r[1])
   if name=='TRIAL_NEW_CP_ID':v['graph_selected']['selected']='LATE_CP3'
   else:
    cp=v['graph_selected']['catalog'][2];cp['state']['request']['amount']+=1;cp['state_sha256']=dg(cp['state'])
   c.execute('UPDATE l_subsets SET record=? WHERE rowid=?',(js(v),r[0]))
  elif name=='MATCH_AS_MISMATCH':c.execute("UPDATE p1_y1_consumption SET stage='REPAIR_STARTED' WHERE stage='MATCHED'")
  elif name=='MATCH_RESULT_FALSE':
   ident=json.loads((work/'SCENARIO.json').read_text())['ids']['match'];c.execute('UPDATE l_inbox SET result=? WHERE id=?',(js({'mode':'PHYSICAL_FALLBACK'}),ident))
  c.commit()
 finally:c.close()

def run(work,code):
 work=Path(work);code=Path(code);audit(work/'A',code);results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6R_MUTANTS_') as temp:
  for i,name in enumerate(CASES):
   target=Path(temp)/f'M{i:02d}';shutil.copytree(work/'A',target)
   before={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
   mutate(target,name)
   after={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file()}
   if before==after:raise RuntimeError('STOP_C6R_NO_MUTATION_'+name)
   try:audit(target,code,deep=False)
   except AssertionError as e:
    if not str(e).startswith('AUDIT_C6R_'):raise
    results.append({'case':name,'rejected':True,'reason':str(e),'resealed':name in RESEALED})
   else:raise RuntimeError('STOP_C6R_MUTATION_ACCEPTED_'+name)
 summary={'status':'PASS_C6R_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(x['resealed'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6R.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 print(js({k:v for k,v in summary.items() if k!='cases'}),flush=True);return summary

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
