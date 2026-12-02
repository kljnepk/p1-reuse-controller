"""Semantic falsification of actual C6H evidence. 23 independent isolated
mutations; selected cases consistently reseal hashes/ledger events. A rejection
is accepted only when the *independent* C6H auditor reports a semantic failure.
No raw service is invoked during the mutation suite.
"""
from __future__ import annotations
import argparse,hashlib,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6H import audit,js,dg,ck

def patch_json_line(path,predicate,transform):
 rows=path.read_text().splitlines();new=[];changed=0
 for r in rows:
  v=json.loads(r)
  if predicate(v):
   before=js(v);transform(v);ck(js(v)!=before,'MUTATION_ACTUAL_LINE');changed+=1
  new.append(js(v))
 ck(changed==1,'MUTATION_CHANGED_ONE_LINE')
 path.write_text('\n'.join(new)+'\n')

def reseal_events(c):
 prior='0'*64
 for seq,d,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  val=dg({'domain':d,'op':op,'payload':json.loads(payload),'prev':prior})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prior,val,seq));prior=val

def alter(work,name):
 db=work/'UNIFIED_C6H.sqlite';c=sqlite3.connect(db)
 try:
  if name=='SOURCE_GRAPH_STATE':
   obj=json.loads(c.execute("SELECT value FROM h_source WHERE key='GRAPH_SOURCE'").fetchone()[0]);obj['prepared']['opaque_payload']['credit']=27
   c.execute("UPDATE h_source SET value=? WHERE key='GRAPH_SOURCE'",(js(obj),))
  elif name=='SOURCE_SQL_PREPARED':
   obj=json.loads(c.execute("SELECT value FROM h_source WHERE key='SQL_SOURCE'").fetchone()[0]);obj['prepared']['prepared']['stock']=13
   c.execute("UPDATE h_source SET value=? WHERE key='SQL_SOURCE'",(js(obj),))
  elif name=='DELTA_FIELDS':
   c.execute("UPDATE h_delta SET fields=? WHERE id=?",(js(['g.amount']),'C6H:SUB:G_CREDIT'))
  elif name=='DELTA_GRAPH_STAGE':
   c.execute("UPDATE h_delta SET graph_stage=2 WHERE id='C6H:SUB:0100'")
  elif name=='DELTA_SQL_STAGE':
   c.execute("UPDATE h_delta SET sql_stage=2 WHERE id='C6H:SUB:0001'")
  elif name=='DELTA_LABEL':
   c.execute("UPDATE h_delta SET label='ALLOW' WHERE id='C6H:SUB:G_CREDIT'")
  elif name=='DELTA_COMPONENT_SHA':
   c.execute("UPDATE h_delta SET graph_receipt=? WHERE id='C6H:SUB:G_CREDIT'",('0'*64,))
  elif name=='BRIDGE_CP_RESELECTION':
   patch_json_line(work/'BRIDGE_C6H_RECORDS.jsonl',lambda v:v['id']=='C6H:SUB:0100',
     lambda v:v['graph_selected'].__setitem__('selected','C6H:GRAPH:E1:CP2'))
  elif name=='BRIDGE_REUSED_WRONG_PARENT':
   patch_json_line(work/'BRIDGE_C6H_RECORDS.jsonl',lambda v:v['id']=='C6H:SUB:S_LOCKED',
     lambda v:v.__setitem__('graph_source_id','C6H:G:WRONG'))
  elif name=='GRAPH_CP_RAW_WIRE':
   path=work/'LIVE_GRAPH/GRAPH_HTTP.jsonl';rows=[json.loads(x) for x in path.read_text().splitlines()]
   target=next(int(x['wire_start']) for x in (json.loads(v) for v in (work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl').read_text().splitlines()) if x['id']=='C6H:G:C6H:SUB:0100')
   rows[target-1]['service']='normalize';path.write_text('\n'.join(js(x) for x in rows)+'\n')
  elif name=='GRAPH_ORIGIN_LABEL':
   patch_json_line(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl',lambda v:v['id']=='C6H:GRAPH:E1',
     lambda v:v.__setitem__('label','DENY'))
  elif name=='SQL_DB_DECISION':
   x=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');x.execute("UPDATE origin_calls SET decision='DENY' WHERE request_id='C6H:SQL:E1'");x.commit();x.close()
  elif name=='SQL_MAC_RESEAL_WITH_KEY':
   key=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
   import hmac
   # Forging an individually valid MAC is not sufficient to change the SQL truth.
   def edit(v):
    o=v['origin_receipt'];o['label']='DENY';body={k:x for k,x in o.items() if k!='mac'}
    o['mac']=hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
    v['label']='DENY'
   patch_json_line(work/'LIVE_SQL/SQL_RECORDS.jsonl',lambda v:v['id']=='C6H:SQL:E1',edit)
  elif name=='JOIN_DB_LABEL':
   x=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');x.execute("UPDATE physical SET label='ALLOW' WHERE request_id='C6H:SUB:G_CREDIT'");x.commit();x.close()
  elif name=='JOIN_COMP_RECEIPT':
   patch_json_line(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl',lambda v:v['id']=='C6H:SUB:S_LOCKED',
     lambda v:v.__setitem__('graph_receipt_sha','0'*64))
  elif name=='WRONG_REFERENCE':
   x=sqlite3.connect(work/'WRONG_DIAGNOSTIC.sqlite');x.execute("UPDATE wrong SET reference='ALLOW'");x.commit();x.close()
  elif name=='CP_NO_LEGAL':
   p=work/'CP_FIXTURE_C6H.json';v=json.loads(p.read_text());v['no_legal_checkpoint_refused']=False;p.write_text(js(v)+'\n')
  elif name=='CP_VERSION_STAGE':
   p=work/'CP_FIXTURE_C6H.json';v=json.loads(p.read_text());v['old_version_plan']['selected']='C6H:GRAPH:E1:CP2';p.write_text(js(v)+'\n')
  elif name=='FAMILY_H':
   c.execute("UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=3")
  elif name=='FAMILY_PARENT':
   c.execute("UPDATE family SET parent=1 WHERE domain='JOINT' AND revision=3")
  elif name=='OLD_PENDING_REOPEN':
   c.execute("UPDATE issues SET status='ACKED' WHERE id='C6H:OLD:PENDING'")
  elif name=='ROUTE_CHILD_SOURCE':
   c.execute("UPDATE h_routes SET source_id='C6H:SUB:S_LOCKED' WHERE id='C6H:ROUTE:ALLOW'")
  elif name=='ROUTE_ISSUE_REVISION':
   c.execute("UPDATE h_routes SET revision=2 WHERE id='C6H:ROUTE:DENY'")
  elif name=='CHILD_CERT_BOX_RESEAL':
   row=c.execute("SELECT box,proof FROM certificates WHERE id='C6D:JOINT:3:ALLOW'").fetchone();box=json.loads(row[0]);pf=json.loads(row[1]);box['graph']['credit']=[27,29];pf['box']=box
   c.execute("UPDATE certificates SET box=?,proof=? WHERE id='C6D:JOINT:3:ALLOW'",(js(box),js(pf)))
  elif name=='RECEIVER_LABEL_RESEAL':
   row=c.execute("SELECT * FROM issues WHERE id='C6H:ROUTE:ALLOW'").fetchone();q=json.loads(row[4])
   new=dg({'id':row[0],'domain':'JOINT','revision':row[2],'epoch':row[3],'label':'DENY','coord':q,'cert':row[6]})
   c.execute("UPDATE receiver SET label='DENY',receipt_sha=? WHERE id='C6H:ROUTE:ALLOW'",(new,))
  elif name=='FALLBACK_FORGED_REUSE':
   c.execute("UPDATE h_routes SET kind='YCHILD_REUSE' WHERE id='ROUTE:C6H:FALLBACK:PAID'")
  elif name=='EVENT_RECHAIN':
   row=c.execute("SELECT payload FROM events WHERE op='C6H_CHILD_Y_REUSED' LIMIT 1").fetchone();x=json.loads(row[0]);x['child_source']='FORGED_PAID_ID'
   c.execute("UPDATE events SET payload=? WHERE op='C6H_CHILD_Y_REUSED' AND seq=(SELECT min(seq) FROM events WHERE op='C6H_CHILD_Y_REUSED')",(js(x),))
   reseal_events(c)
  elif name=='PAID_SEMANTIC_REHASH':
   row=c.execute("SELECT receipt FROM paid WHERE id='JOINT:E2'").fetchone();x=json.loads(row[0]);x['label']='ALLOW'
   c.execute("UPDATE paid SET label='ALLOW',receipt=?,receipt_sha=? WHERE id='JOINT:E2'",(js(x),dg(x)))
  else:raise AssertionError('NEG_UNKNOWN_'+name)
  c.commit()
 finally:c.close()

CASES=['SOURCE_GRAPH_STATE','SOURCE_SQL_PREPARED','DELTA_FIELDS','DELTA_GRAPH_STAGE','DELTA_SQL_STAGE',
 'DELTA_LABEL','DELTA_COMPONENT_SHA','BRIDGE_CP_RESELECTION','BRIDGE_REUSED_WRONG_PARENT',
 'GRAPH_CP_RAW_WIRE','GRAPH_ORIGIN_LABEL','SQL_DB_DECISION','SQL_MAC_RESEAL_WITH_KEY',
 'JOIN_DB_LABEL','JOIN_COMP_RECEIPT','WRONG_REFERENCE','CP_NO_LEGAL','CP_VERSION_STAGE',
 'FAMILY_H','FAMILY_PARENT','OLD_PENDING_REOPEN','ROUTE_CHILD_SOURCE','ROUTE_ISSUE_REVISION',
 'CHILD_CERT_BOX_RESEAL','RECEIVER_LABEL_RESEAL','FALLBACK_FORGED_REUSE',
 'EVENT_RECHAIN','PAID_SEMANTIC_REHASH']
REHASH={'SQL_MAC_RESEAL_WITH_KEY','CHILD_CERT_BOX_RESEAL','RECEIVER_LABEL_RESEAL','EVENT_RECHAIN','PAID_SEMANTIC_REHASH'}

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code)
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6H_NEGATIVES_') as td:
  for i,case in enumerate(CASES):
   temp=Path(td)/('M%02d'%i);shutil.copytree(work,temp)
   before={p.relative_to(temp):sha(p.read_bytes()) for p in temp.rglob('*') if p.is_file()}
   alter(temp,case)
   after={p.relative_to(temp):sha(p.read_bytes()) for p in temp.rglob('*') if p.is_file()}
   ck(before!=after,'MUTATION_NOOP_'+case)
   try:audit(temp,code)
   except AssertionError as exc:
    ck(str(exc).startswith('AUDIT_C6H_'),'MUTATION_REJECTED_WRONG_REASON_'+case+':'+str(exc))
    results.append({'case':case,'rejected':True,'reason':str(exc),'rehashed':case in REHASH})
   else:raise AssertionError('NEGATIVE_FALSE_PASS_'+case)
 out={'status':'PASS_C6H_SEMANTIC_FALSIFICATIONS','count':len(results),'rehashed':sum(x['rehashed'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6H.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
 print(js({'status':out['status'],'count':out['count'],'rehashed':out['rehashed']}),flush=True)
 return out

def sha(b):return hashlib.sha256(b).hexdigest()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
