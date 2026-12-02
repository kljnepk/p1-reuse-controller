"""26 semantic falsifications against copies of C6B evidence.
All changes are real; selected cases deliberately re-hash related payloads.
"""
from __future__ import annotations
import argparse,base64,hashlib,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6B import audit,js,dg,ck

def update(c,table,col,where,new):
 row=c.execute(f'SELECT {col} FROM {table} WHERE {where}').fetchone()
 ck(row is not None,'NEGATIVE_TARGET_EXISTS_'+table)
 ck(row[0]!=new,'NEGATIVE_ACTUAL_CHANGE_'+table)
 c.execute(f'UPDATE {table} SET {col}=? WHERE {where}',(new,))
 ck(c.execute('SELECT changes()').fetchone()[0]==1,'NEGATIVE_CHANGED_ONE_'+table)

def getjson(c,sql):return json.loads(c.execute(sql).fetchone()[0])
def mutate(c,work,case):
 if case=='PREFIX_EVENT':update(c,'events','op','seq=1','C6B_FALSIFIED_ORIGINAL')
 elif case=='CONTROL_TENANT':update(c,'fences','status',"tenant='MESH_1'",'OFF')
 elif case=='CP3_STAGE':update(c,'b_cp3','stage','stage=3',2)
 elif case=='CP3_SELECTION':
  sel=getjson(c,'SELECT selection_json FROM b_cp3');sel['selected']='B:SOURCE:CP2'
  update(c,'b_cp3','selection_json','stage=3',js(sel))
 elif case=='CP3_SEQ':update(c,'b_cp3','seq_start','stage=3',1)
 elif case=='CP3_EPOCH':update(c,'b_cp3','epoch','stage=3','FORGED_EPOCH')
 elif case=='CP2_LABEL':update(c,'a_paid','label',"id='B:CP2:DISPUTE'",'ALLOW')
 elif case=='PAID_CP3_REHASH':
  rid="id='B:CP3:AMOUNT31'";data=getjson(c,'SELECT payload FROM a_paid WHERE '+rid)
  data['response']['result']='DENY'
  update(c,'a_paid','payload',rid,js(data));update(c,'a_paid','receipt_sha',rid,dg(data))
 elif case=='FAMILY21_REHASH':
  w='revision=21';m=getjson(c,'SELECT models FROM a_family WHERE '+w);m[0]['q']+=1
  update(c,'a_family','models',w,js(m));update(c,'a_family','h_sha',w,dg(m))
 elif case=='FAMILY22_REHASH':
  w='revision=22';m=getjson(c,'SELECT models FROM a_family WHERE '+w);m[0]['t']+=1
  update(c,'a_family','models',w,js(m));update(c,'a_family','h_sha',w,dg(m))
 elif case=='FAMILY22_PARENT':update(c,'a_family','parent_id','revision=22','FORGED_PARENT')
 elif case=='FAMILY22_EVIDENCE':
  o=getjson(c,'SELECT observations FROM a_family WHERE revision=22');o.pop()
  update(c,'a_family','observations','revision=22',js(o))
 elif case=='CHILD_REOPEN':
  update(c,'a_child','status',"id=(SELECT id FROM a_child WHERE revision=21 ORDER BY id LIMIT 1)",'ACTIVE')
 elif case=='CERT_REOPEN':
  update(c,'a_cert','status',"id=(SELECT id FROM a_cert WHERE revision=21 ORDER BY id LIMIT 1)",'ACTIVE')
 elif case=='CERT_BOX_REHASH':
  q='id=(SELECT id FROM a_cert WHERE revision=22 AND label=\'ALLOW\')'
  box=getjson(c,'SELECT box FROM a_cert WHERE '+q);box['balance'][0]-=1
  update(c,'a_cert','box',q,js(box))
  pf=getjson(c,'SELECT proof FROM a_cert WHERE '+q);pf['box']=box
  update(c,'a_cert','proof',q,js(pf))
 elif case=='ISSUE_LABEL':update(c,'a_issue','label',"id='B:REV22:ALLOW'",'DENY')
 elif case=='ISSUE_PREPARED_SHA':update(c,'a_issue','prepared_sha',"id='B:REV22:ALLOW'",'0'*64)
 elif case=='ISSUE_STALE_INSERT':
  c.execute("INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)",('B:LATE_STALE','MESH_2',
    c.execute('SELECT epoch FROM b_cp3').fetchone()[0],21,'STALE_CERT','{"amount":30,"balance":68,"credit":30,"vip":true}',
    'ALLOW','PENDING',0,'0'*64))
  ck(c.execute('SELECT changes()').fetchone()[0]==1,'NEGATIVE_INSERT_ACTUAL')
 elif case=='CANCELLED_TO_ACK':
  update(c,'effects','status',"id='B:REV21:PENDING'",'ACKED')
  update(c,'effects','ack',"id='B:REV21:PENDING'",1)
 elif case=='POST_LABEL':update(c,'a_post','label',"issue_id='B:REV22:ALLOW'",'DENY')
 elif case=='RECEIVER_LABEL':update(c,'receiver','label',"id='B:REV22:ALLOW'",'DENY')
 elif case=='RECEIPT_REHASH':
  w="id='B:REV22:ALLOW'";obj=getjson(c,'SELECT payload FROM delivery_receipts WHERE '+w);obj['label']='DENY'
  update(c,'delivery_receipts','payload',w,js(obj));update(c,'delivery_receipts','sha256',w,dg(obj))
 elif case=='RACE_SPOOF':
  paths=[work/'B_RACE/FAMILY_A_RESULT.json',work/'B_RACE/FAMILY_B_RESULT.json']
  losers=[(p,json.loads(p.read_text())) for p in paths if json.loads(p.read_text())['status']=='REJECTED_STALE']
  ck(len(losers)==1,'NEGATIVE_RACE_HAS_ONE_LOSER')
  p,r=losers[0];r['status']='PUBLISHED';p.write_text(js(r)+'\n')
 elif case=='RACE_PID':
  p=work/'B_RACE/FAMILY_A_READY.json';r=json.loads(p.read_text());r['pid']+=3;p.write_text(js(r)+'\n')
 elif case=='LATE_ISSUER':
  p=work/'B_RACE/ISSUER_RESULT.json';r=json.loads(p.read_text());r['final_revision']=21;p.write_text(js(r)+'\n')
 elif case=='WIRE_EDIT':
  p=work/'C6B_ORIGIN_SESSION/HTTP.jsonl';lines=p.read_text().splitlines();r=json.loads(lines[8]);r['response']['result']='DENY'
  body=js(r['response']).encode();r['response_sha']=hashlib.sha256(body).hexdigest()
  r['response_wire_b64']=base64.b64encode(body).decode('ascii')
  lines[8]=js(r);p.write_text('\n'.join(lines)+'\n')
 else:raise AssertionError('UNKNOWN_CASE_'+case)

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 audit(work,code,parent,deep=True)
 cases=['PREFIX_EVENT','CONTROL_TENANT','CP3_STAGE','CP3_SELECTION','CP3_SEQ','CP3_EPOCH',
 'CP2_LABEL','PAID_CP3_REHASH','FAMILY21_REHASH','FAMILY22_REHASH','FAMILY22_PARENT','FAMILY22_EVIDENCE',
 'CHILD_REOPEN','CERT_REOPEN','CERT_BOX_REHASH','ISSUE_LABEL','ISSUE_PREPARED_SHA','ISSUE_STALE_INSERT',
 'CANCELLED_TO_ACK','POST_LABEL','RECEIVER_LABEL','RECEIPT_REHASH','RACE_SPOOF','RACE_PID',
 'LATE_ISSUER','WIRE_EDIT']
 result=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6B_MUTANTS_') as temp:
  for i,case in enumerate(cases):
   d=Path(temp)/f'M{i:02d}';shutil.copytree(work,d)
   con=sqlite3.connect(d/'LIVE.sqlite')
   try:
    mutate(con,d,case);con.commit()
   finally:con.close()
   try:
    audit(d,code,parent,deep=False)
   except (AssertionError,ValueError,TypeError,KeyError,IndexError,sqlite3.DatabaseError) as exc:
    reason=str(exc);ck(reason.startswith('AUDIT_C6B_'),'NEGATIVE_WRONG_FAILURE_'+case+':'+reason)
    result.append({'case':case,'rejected':True,'reason':reason,
      'coherent_rehash':case in ('PAID_CP3_REHASH','FAMILY21_REHASH','FAMILY22_REHASH','CERT_BOX_REHASH','RECEIPT_REHASH','WIRE_EDIT')})
   else:raise AssertionError('C6B_MUTATION_NOT_REJECTED_'+case)
 ck(len(result)==len(cases),'ALL_CASES_REJECTED')
 summary={'status':'PASS_C6B_SEMANTIC_FALSIFICATIONS','count':len(cases),
      'rehashed':sum(r['coherent_rehash'] for r in result),'cases':result}
 (work/'NEGATIVE_RESULT_C6B.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
 print(js({'status':summary['status'],'count':summary['count'],'rehashed':summary['rehashed']}),flush=True)
 return summary
if __name__=='__main__':
 p=argparse.ArgumentParser();
 for x in ('work','code','parent'):p.add_argument('--'+x,required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
