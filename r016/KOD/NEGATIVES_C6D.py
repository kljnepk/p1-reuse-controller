"""Mutate independent evidence copies; require audit-specific refusal, never catch arbitrary exceptions.
Includes coherent resealing of selected cryptographic metadata; no mutation of user data.
"""
from __future__ import annotations
import argparse,hashlib,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import audit

def canon(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(v):return hashlib.sha256(canon(v).encode()).hexdigest()

def mutation(dest,name):
 db=dest/'UNIFIED_P1.sqlite'
 c=sqlite3.connect(db)
 try:
  if name=='EPOCH_GRAPH':c.execute("UPDATE epochs SET epoch=? WHERE domain='GRAPH'",('0'*48,))
  elif name=='EPOCH_SQL':c.execute("UPDATE epochs SET source_sha=? WHERE domain='SQL'",('0'*64,))
  elif name=='H_GRAPH':c.execute("UPDATE family SET models='[]' WHERE domain='GRAPH' AND revision=1")
  elif name=='H_SQL':c.execute("UPDATE family SET models='[]' WHERE domain='SQL' AND revision=2")
  elif name=='PARENT_GRAPH':c.execute("UPDATE family SET parent=99 WHERE domain='GRAPH' AND revision=2")
  elif name=='CROSS_DOMAIN_CERT':c.execute("UPDATE certificates SET domain='SQL' WHERE id='C6D:GRAPH:2:DENY'")
  elif name=='CROSS_DOMAIN_PAID':c.execute("UPDATE paid SET domain='GRAPH' WHERE id='SQL:E2'")
  elif name=='CERT_GRAPH_SHA':
   proof=json.loads(c.execute("SELECT proof FROM certificates WHERE id='C6D:GRAPH:1:ALLOW'").fetchone()[0]);proof['code_sha']='0'*64
   c.execute("UPDATE certificates SET proof=? WHERE id='C6D:GRAPH:1:ALLOW'",(canon(proof),))
  elif name=='CERT_SQL_SCOPE_REHASH':
   proof=json.loads(c.execute("SELECT proof FROM certificates WHERE id='C6D:SQL:2:DENY'").fetchone()[0]);proof['box']['stock']=[10,16]
   c.execute("UPDATE certificates SET box=?,proof=? WHERE id='C6D:SQL:2:DENY'",(canon(proof['box']),canon(proof)))
  elif name=='CERT_REOPEN':c.execute("UPDATE certificates SET status='ACTIVE' WHERE id='C6D:GRAPH:1:ALLOW'")
  elif name=='ISSUE_RESURRECT':c.execute("UPDATE issues SET status='ACKED' WHERE id='SQL:OLD_PENDING'")
  elif name=='ISSUE_WRONG_REV':c.execute("UPDATE issues SET revision=1 WHERE id='SQL:NEW_DENY'")
  elif name=='RECEIVER_CROSS':c.execute("UPDATE receiver SET domain='SQL' WHERE id='GRAPH:NEW_DENY'")
  elif name=='RECEIVER_REHASH':
   x=c.execute("SELECT revision,epoch,coord,certificate FROM issues WHERE id='GRAPH:EARLY_ALLOW'").fetchone()
   v={'id':'GRAPH:EARLY_ALLOW','domain':'GRAPH','revision':x[0],'epoch':x[1],'label':'DENY','coord':json.loads(x[2]),'cert':x[3]}
   c.execute("UPDATE receiver SET label='DENY',receipt_sha=? WHERE id='GRAPH:EARLY_ALLOW'",(dg(v),))
  elif name=='PAID_COORD_REHASH':
   row=c.execute("SELECT receipt FROM paid WHERE id='GRAPH:E1'").fetchone();v=json.loads(row[0]);v['coord']['amount']=30
   c.execute("UPDATE paid SET coord=?,receipt=?,receipt_sha=? WHERE id='GRAPH:E1'",(canon(v['coord']),canon(v),dg(v)))
  elif name=='GRAPH_FLOW_REHASH':
   row=c.execute("SELECT receipt FROM paid WHERE id='GRAPH:E1'").fetchone();v=json.loads(row[0]);v['origin_receipt']['max_flow']+=1
   c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='GRAPH:E1'",(canon(v),dg(v)))
  elif name=='SQL_RECEIPT_REHASH':
   row=c.execute("SELECT receipt FROM paid WHERE id='SQL:E1'").fetchone();v=json.loads(row[0]);v['origin_receipt']['label']='DENY'
   c.execute("UPDATE paid SET receipt=?,receipt_sha=? WHERE id='SQL:E1'",(canon(v),dg(v)))
  elif name=='CHECKPOINT_STAGE':c.execute("UPDATE checkpoints SET stage=1 WHERE id='SQL:CP3'")
  elif name=='EVENT_RECHAIN':
   c.execute("UPDATE events SET payload=? WHERE seq=3",(canon({'counterfeit':True}),))
   prev='0'*64
   for seq,d,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
    h=dg({'domain':d,'op':op,'payload':json.loads(payload),'prev':prev})
    c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,seq));prev=h
  elif name=='FENCE_OFF':c.execute("UPDATE epochs SET status='ACTIVE' WHERE domain='GRAPH'")
  elif name=='DIAG_WRONG_SQL':
   p=dest/'SQL_WRONG.sqlite';x=sqlite3.connect(p);x.execute("UPDATE effects SET consumed_label='DENY'");x.commit();x.close()
  elif name=='SQL_ORIGIN_ROW':
   p=dest/'LIVE_SQL/SQL_ORIGIN.sqlite';x=sqlite3.connect(p);x.execute("UPDATE origin_calls SET decision='DENY' WHERE request_id='SQL:E1'");x.commit();x.close()
  elif name=='SQL_TRACE_CP3':
   p=dest/'LIVE_SQL/SQL_HTTP.jsonl';lines=p.read_text().splitlines();v=json.loads(lines[0]);v['request']['id']='SQL:CP3:PAID';lines[0]=canon(v);p.write_text('\n'.join(lines)+'\n')
  elif name=='GRAPH_WIRE_CP3':
   p=dest/'LIVE_GRAPH/GRAPH_HTTP.jsonl';lines=p.read_text().splitlines();v=json.loads(lines[0]);v['service']='opaque_origin';lines[0]=canon(v);p.write_text('\n'.join(lines)+'\n')
  elif name=='SQL_EXPIRED_KEY':
   p=dest/'LIVE_SQL/SQL_EXPIRED_KEY.json';v=json.loads(p.read_text());v['expired_key_hex']='0'*64;p.write_text(canon(v)+'\n')
  else:raise AssertionError('UNKNOWN_MUTATION_'+name)
  c.commit()
 finally:c.close()

NAMES=['EPOCH_GRAPH','EPOCH_SQL','H_GRAPH','H_SQL','PARENT_GRAPH','CROSS_DOMAIN_CERT',
 'CROSS_DOMAIN_PAID','CERT_GRAPH_SHA','CERT_SQL_SCOPE_REHASH','CERT_REOPEN','ISSUE_RESURRECT',
 'ISSUE_WRONG_REV','RECEIVER_CROSS','RECEIVER_REHASH','PAID_COORD_REHASH','GRAPH_FLOW_REHASH',
 'SQL_RECEIPT_REHASH','CHECKPOINT_STAGE','EVENT_RECHAIN','FENCE_OFF','DIAG_WRONG_SQL',
 'SQL_ORIGIN_ROW','SQL_TRACE_CP3','GRAPH_WIRE_CP3','SQL_EXPIRED_KEY']
REHASHED={'CERT_SQL_SCOPE_REHASH','RECEIVER_REHASH','PAID_COORD_REHASH','GRAPH_FLOW_REHASH','SQL_RECEIPT_REHASH','EVENT_RECHAIN'}

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code);results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6D_NEG_') as temp:
  for i,name in enumerate(NAMES):
   dest=Path(temp)/str(i);shutil.copytree(work,dest)
   before={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   mutation(dest,name)
   after={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   if before==after:raise AssertionError('NEGATIVE_NO_OP_'+name)
   try:audit(dest,code)
   except AssertionError as ex:
    if not str(ex).startswith('AUDIT_C6D_'):raise
    results.append({'mutation':name,'reason':str(ex),'rejected':True,'rehash':name in REHASHED})
   else:raise AssertionError('NEGATIVE_FALSE_PASS_'+name)
 result={'status':'PASS_C6D_SEMANTIC_NEGATIVES','count':len(results),'rehash_count':sum(x['rehash'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6D.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'status':result['status'],'count':result['count'],'rehash_count':result['rehash_count']}),flush=True)
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 x=p.parse_args();run(x.work,x.code)
