"""Actual semantic mutations, including re-sealed data. No original data modified.
Setup errors are never counted as audit rejections. Every case must change bytes.
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,tempfile,shutil,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6M import audit,js,dg

NAMES=['PARENT_FAMILY','PARENT_EPOCH','PAID_LABEL_REHASH','SOURCE_COORD',
 'CP_CATALOG_EPOCH','SUBSET_COORD','SUBSET_STAGE','SUBSET_RECEIPT_SHA',
 'EMPTY_PREFIX_ERASED','NEW_LANGUAGE_FIELDS','NEW_LANGUAGE_MODELS','PUBLISHED_H',
 'EXHAUSTED_REOPENED','EMPTY_MODEL_RESURRECTED','FALLBACK_LABEL','FALLBACK_NOT_PAID',
 'UNRESOLVED_IO','ERASED_IO','VALIDATION_NOT_FRESH','CERT_WRONG_PHASE','CERT_LOSES_SOURCE',
 'CERT_REOPENED','REMOTE_DURABLE_LABEL','OUTBOX_SOURCE','CHILD_SOURCE_WRONG',
 'LATE_MISMATCH_HIDDEN','LATE_REPAIR_REPLAYS_REQUEST','KILL_RETURN_CODE','LANGUAGE_RESTART_HASH',
 'RECHAINED_EXHAUSTION','RECHAINED_ACK_POST_ORDER','RECHAINED_VALIDATION_ORDER',
 'POINT_REPLACED_BY_SOURCE','GUARD_MISSING_PHYSICAL','LANGUAGE_PROOF_EVENT','H_COUNTS_FRAUD',
 'ORPHAN_ISSUE','SQL_RECEIPT_MAC','FALSE_GRAPH_FLOW','UNPAID_EVIDENCE']
RESEALED={'PAID_LABEL_REHASH','NEW_LANGUAGE_MODELS','CERT_LOSES_SOURCE','SQL_RECEIPT_MAC',
 'FALSE_GRAPH_FLOW','RECHAINED_EXHAUSTION','RECHAINED_ACK_POST_ORDER','RECHAINED_VALIDATION_ORDER',
 'LANGUAGE_PROOF_EVENT'}

def modify_json(c,table,field,where,fn):
 row=c.execute(f'SELECT {field} FROM {table} WHERE {where}').fetchone()
 assert row is not None,('MUTATION_TARGET',table,field,where)
 val=json.loads(row[0]);fn(val);s=js(val);assert s!=row[0],('MUTATION_NOOP',table,field)
 c.execute(f'UPDATE {table} SET {field}=? WHERE {where}',(s,));assert c.execute('SELECT changes()').fetchone()[0]==1
 return val

def rechain(c):
 previous='0'*64
 for seq,domain,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  h=dg({'domain':domain,'op':op,'payload':json.loads(payload),'prev':previous})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(previous,h,seq));previous=h

def mutate(c,w,name):
 if name=='PARENT_FAMILY':c.execute("UPDATE family SET models='[]' WHERE domain='GRAPH' AND revision=2")
 elif name=='PARENT_EPOCH':c.execute("UPDATE epochs SET status='ACTIVE' WHERE domain='GRAPH'")
 elif name=='PAID_LABEL_REHASH':
  v=modify_json(c,'paid','receipt',"id='C6M:LATE_LOSS:POST'",lambda x:x.update(label='ALLOW'))
  c.execute("UPDATE paid SET label='ALLOW',receipt_sha=? WHERE id='C6M:LATE_LOSS:POST'",(dg(v),))
 elif name=='SOURCE_COORD':modify_json(c,'l_repairs','data',"id='REPAIR:3'",lambda x:x['source']['coord']['sql'].update(reserved=1))
 elif name=='CP_CATALOG_EPOCH':modify_json(c,'l_repairs','data',"id='REPAIR:3'",lambda x:x['source']['bridge']['src']['graph_catalog'][0].update(epoch='WRONG_EPOCH'))
 elif name=='SUBSET_COORD':
  where="rowid=(SELECT rowid FROM l_subsets WHERE job='REPAIR:3' ORDER BY rowid LIMIT 1)"
  modify_json(c,'l_subsets','coord',where,lambda x:x['sql'].update(stock=x['sql']['stock']+1))
 elif name=='SUBSET_STAGE':
  where="rowid=(SELECT rowid FROM l_subsets WHERE job='REPAIR:3' ORDER BY rowid LIMIT 1)"
  modify_json(c,'l_subsets','record',where,lambda x:x.update(sql_stage=3))
 elif name=='SUBSET_RECEIPT_SHA':
  where="rowid=(SELECT rowid FROM l_subsets WHERE job='REPAIR:3' ORDER BY rowid LIMIT 1)"
  modify_json(c,'l_subsets','record',where,lambda x:x.update(graph_receipt_sha='0'*64))
 elif name=='EMPTY_PREFIX_ERASED':modify_json(c,'m_languages','evidence',"job='REPAIR:3'",lambda x:x.pop(0))
 elif name=='NEW_LANGUAGE_FIELDS':modify_json(c,'m_languages','fields',"job='REPAIR:3'",lambda x:x.remove('sql.reserved'))
 elif name=='NEW_LANGUAGE_MODELS':
  x=modify_json(c,'m_languages','models',"job='REPAIR:3'",lambda x:x[0].update(threshold=x[0]['threshold']+1))
  # Recompute the corresponding claimed digest, but not the actual paid constraints.
  modify_json(c,'m_transitions','body',"job='REPAIR:3' AND kind='LANGUAGE_CONSTRUCTED'",lambda b:b.update(models_sha=dg(x)))
 elif name=='PUBLISHED_H':modify_json(c,'family','models',"domain='JOINT' AND revision=4",lambda x:x[0].update(threshold=30))
 elif name=='EXHAUSTED_REOPENED':c.execute("UPDATE m_languages SET state='RECOVERED' WHERE job='REPAIR:4'")
 elif name=='EMPTY_MODEL_RESURRECTED':
  h=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=4").fetchone()[0])
  modify_json(c,'l_repairs','data',"id='REPAIR:4'",lambda x:x.update(models=h))
 elif name=='FALLBACK_LABEL':modify_json(c,'l_inbox','result',"id='C6M:AFTER_EMPTY'",lambda x:x.update(label='DENY' if x['label']=='ALLOW' else 'ALLOW'))
 elif name=='FALLBACK_NOT_PAID':modify_json(c,'l_inbox','result',"id='C6M:AFTER_EMPTY'",lambda x:x.update(mode='YCHILD_REUSE'))
 elif name=='UNRESOLVED_IO':c.execute("UPDATE l_io SET state='STARTED' WHERE id='C6M:AFTER_EMPTY:FALLBACK'")
 elif name=='ERASED_IO':c.execute("DELETE FROM l_io WHERE id='C6M:AFTER_EMPTY:FALLBACK'")
 elif name=='VALIDATION_NOT_FRESH':c.execute("UPDATE paid SET mode='ADAPTIVE' WHERE id='REPAIR:3:M_VALIDATE:ALLOW'")
 elif name=='CERT_WRONG_PHASE':modify_json(c,'certificates','proof',"id='C6D:JOINT:4:ALLOW'",lambda x:x.update(phase=2))
 elif name=='CERT_LOSES_SOURCE':
  v=modify_json(c,'certificates','proof',"id='C6D:JOINT:4:ALLOW'",lambda x:x['box']['sql'].update(stock=[14,15]))
  c.execute("UPDATE certificates SET box=? WHERE id='C6D:JOINT:4:ALLOW'",(js(v['box']),))
 elif name=='CERT_REOPENED':c.execute("UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:4:ALLOW'")
 elif name=='REMOTE_DURABLE_LABEL':
  x=sqlite3.connect(w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');x.execute("UPDATE receiver SET label='DENY' WHERE id='C6M:R4:ALLOW'");x.commit();x.close()
 elif name=='OUTBOX_SOURCE':modify_json(c,'l_outbox','payload',"id='C6M:R4:ALLOW'",lambda x:x.update(source_sha='0'*64))
 elif name=='CHILD_SOURCE_WRONG':c.execute("UPDATE certificates SET source='C6L:INITIAL:E1' WHERE id='C6D:JOINT:4:ALLOW'")
 elif name=='LATE_MISMATCH_HIDDEN':c.execute("UPDATE paid SET label='ALLOW' WHERE id='C6M:LATE_LOSS:POST'")
 elif name=='LATE_REPAIR_REPLAYS_REQUEST':modify_json(c,'l_repairs','data',"id='REPAIR:3'",lambda x:x.update(resume_state='NEW'))
 elif name=='KILL_RETURN_CODE':
  p=w/'FAULT_RESULTS_C6M.json';v=json.loads(p.read_text());v[2]['returncode']=0;p.write_text(js(v)+'\n')
 elif name=='LANGUAGE_RESTART_HASH':
  p=w/'FAULT_LANGUAGE_EXPANDED_DURABLE.json';v=json.loads(p.read_text());v['models_sha']='0'*64;p.write_text(js(v)+'\n')
 elif name=='RECHAINED_EXHAUSTION':
  row=c.execute("SELECT seq,payload FROM events WHERE op='C6M_LANGUAGE_EXHAUSTED'").fetchone();x=json.loads(row[1]);x['zero_models']=False
  c.execute('UPDATE events SET payload=? WHERE seq=?',(js(x),row[0]))
  modify_json(c,'m_transitions','body',"job='REPAIR:4' AND kind='LANGUAGE_EXHAUSTED'",lambda x:x.update(zero_models=False));rechain(c)
 elif name in ('RECHAINED_ACK_POST_ORDER','RECHAINED_VALIDATION_ORDER'):
  es=[(seq,op,json.loads(p)) for seq,op,p in c.execute('SELECT seq,op,payload FROM events')]
  if name=='RECHAINED_ACK_POST_ORDER':
   a=next(seq for seq,op,p in es if op=='DURABLE_ACK' and p['id']=='C6M:R4:ALLOW');b=next(seq for seq,op,p in es if op=='PAID' and p['id']=='C6M:R4:ALLOW:POST')
  else:
   a=next(seq for seq,op,p in es if op=='PAID' and p['id']=='REPAIR:3:M_VALIDATE:ALLOW');b=next(seq for seq,op,p in es if op=='FAMILY_PUBLISHED' and p['rev']==4)
  c.execute('UPDATE events SET seq=-1 WHERE seq=?',(a,));c.execute('UPDATE events SET seq=? WHERE seq=?',(a,b));c.execute('UPDATE events SET seq=? WHERE seq=-1',(b,));rechain(c)
 elif name=='POINT_REPLACED_BY_SOURCE':
  src=c.execute("SELECT coord FROM paid WHERE id='REPAIR:3:M_VALIDATE:ALLOW'").fetchone()[0]
  c.execute("UPDATE issues SET coord=? WHERE id='C6M:R4:ALLOW'",(src,))
 elif name=='GUARD_MISSING_PHYSICAL':c.execute("UPDATE blind_monitor SET physical_id='NO_RECEIPT' WHERE ticket='C6M:LATE_LOSS:POST_MONITOR'")
 elif name=='LANGUAGE_PROOF_EVENT':
  row=c.execute("SELECT seq,payload FROM events WHERE op='C6M_LANGUAGE_CONSTRUCTED' AND payload LIKE '%REPAIR:3%'").fetchone();v=json.loads(row[1]);v['models_sha']='0'*64;c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]));rechain(c)
 elif name=='H_COUNTS_FRAUD':modify_json(c,'l_repairs','data',"id='REPAIR:3'",lambda x:x.update(expanded_h_counts=[4,2,1]))
 elif name=='ORPHAN_ISSUE':
  values=list(c.execute("SELECT * FROM issues WHERE id='C6M:R4:ALLOW'").fetchone());values[0]='C6M:ORPHAN';c.execute('INSERT INTO issues VALUES('+','.join('?' for _ in values)+')',values)
 elif name=='SQL_RECEIPT_MAC':
  id='C6M:AFTER_EMPTY:FALLBACK'
  v=modify_json(c,'paid','receipt',"id='"+id+"'",lambda x:x['sql_receipt']['origin_receipt'].update(mac='0'*64));c.execute('UPDATE paid SET receipt_sha=? WHERE id=?',(dg(v),id))
 elif name=='FALSE_GRAPH_FLOW':
  id='C6M:AFTER_EMPTY:FALLBACK'
  v=modify_json(c,'paid','receipt',"id='"+id+"'",lambda x:x['graph_receipt']['origin_receipt'].update(max_flow=0));c.execute('UPDATE paid SET receipt_sha=? WHERE id=?',(dg(v),id))
 elif name=='UNPAID_EVIDENCE':modify_json(c,'l_repairs','data',"id='REPAIR:3'",lambda x:x['evidence'].append('NO_PAID_ORIGIN'))
 else:raise AssertionError('UNKNOWN_MUTATION_'+name)

def digest_work(work):return {p.relative_to(work).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in work.rglob('*') if p.is_file()}

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 audit(work,code,parent,deep=True);results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6M_SEMANTIC_') as temp:
  for n,name in enumerate(NAMES):
   dest=Path(temp)/str(n);shutil.copytree(work,dest);before=digest_work(dest)
   c=sqlite3.connect(dest/'MACHINE.sqlite')
   try:mutate(c,dest,name);c.commit()
   finally:c.close()
   if before==digest_work(dest):raise AssertionError('MUTATION_NOOP_'+name)
   try:audit(dest,code,parent,deep=False)
   except AssertionError as exc:
    if not str(exc).startswith('AUDIT_C6M_'):raise
    results.append({'case':name,'rejected':True,'reason':str(exc),'resealed':name in RESEALED})
   else:raise AssertionError('C6M_FALSE_PASS_'+name)
   if (n+1)%10==0:print('C6M_NEGATIVE_PROGRESS='+str(n+1)+'/'+str(len(NAMES)),flush=True)
 result={'status':'PASS_C6M_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(r['resealed'] for r in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6M.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(js({'status':result['status'],'count':result['count'],'resealed':result['resealed']}),flush=True);return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
