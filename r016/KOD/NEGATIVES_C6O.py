"""C6O semantic falsification on isolated worktree copies.
Do not accept SQLite exceptions/failed mutation setup as successful rejection.
Includes HMAC-resealed remote status and recomputed event-chain attacks.
"""
from __future__ import annotations
import argparse,collections,hashlib,hmac,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6O import audit,js,sha,dg,ck

def con(path):c=sqlite3.connect(path);c.row_factory=sqlite3.Row;return c
def change(c,sql,params=()):
 c.execute(sql,params);ck(c.execute('SELECT changes()').fetchone()[0]>0,'NEGATIVE_MUTATION_NOOP')
def rechain(c):
 p='0'*64
 for row in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq'):
  h=dg({'domain':row['domain'],'op':row['op'],'payload':json.loads(row['payload']),'prev':p})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(p,h,row['seq']));p=h

def adjust_status(c,work,op,expected,new_status):
 row=c.execute('SELECT * FROM o_recovery WHERE op_id=? AND action=?',(op,expected)).fetchone();ck(row is not None,'MISSING_STATUS_MUTATION')
 body=json.loads(row['body']);body['signed_reply']['status']=new_status
 raw={k:v for k,v in body['signed_reply'].items() if k!='mac'}
 key=(work/'REMOTE_RECEIVER/RECEIVER_KEY.bin').read_bytes()
 body['signed_reply']['mac']=hmac.new(key,js(raw).encode(),hashlib.sha256).hexdigest()
 change(c,'UPDATE o_recovery SET body=? WHERE id=?',(js(body),row['id']))
 ev=c.execute('SELECT seq FROM events WHERE op=? AND json_extract(payload,"$.id")=?',('O_'+expected,op)).fetchone()
 ck(ev is not None,'MISSING_RELATED_EVENT');change(c,'UPDATE events SET payload=? WHERE seq=?',(js({'id':op,**body}),ev['seq']))
 rechain(c)

def mutate(work,name):
 c=con(work/'MACHINE.sqlite')
 r=con(work/'REMOTE_RECEIVER/EFFECT_RECEIVER.sqlite')
 try:
  if name=='PARENT_SNAPSHOT':
   q=con(work/'C6N_PARENT_SNAPSHOT/MACHINE.sqlite');change(q,'UPDATE events SET op=? WHERE seq=1',('FORGED_OLD_EVENT',));q.commit();q.close()
  elif name=='HISTORIC_ACK':change(c,"UPDATE l_outbox SET state='REMOTE' WHERE id=(SELECT id FROM l_outbox ORDER BY rowid LIMIT 1)")
  elif name=='HISTORIC_EVENT_RECHAIN':change(c,"UPDATE events SET payload=? WHERE seq=1",(js({'counterfeit':True}),));rechain(c)
  elif name=='THIRD_EPOCH':change(c,"UPDATE n_sessions SET new_epoch=? WHERE generation=3 AND domain='GRAPH'",('0'*48,))
  elif name=='SESSION_SOURCE':change(c,"UPDATE n_sessions SET source_sha=? WHERE generation=3 AND domain='SQL'",('0'*64,))
  elif name=='CERT_REOPEN':change(c,"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:GRAPH:5:ALLOW'")
  elif name=='CERT_CROSS_DOMAIN':change(c,"UPDATE certificates SET domain='SQL' WHERE id='C6D:GRAPH:5:DENY'")
  elif name=='FAMILY_MODEL':change(c,"UPDATE family SET models='[]' WHERE domain='GRAPH' AND revision=5")
  elif name=='PAID_RESEALED_LABEL':
   id='N3:SQL:E1';rec=json.loads(c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone()[0]);rec['label']='DENY'
   change(c,'UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE id=?',('DENY',js(rec),dg(rec),id))
  elif name=='GRAPH_FLOW_RESEALED':
   id='N3:GRAPH:E1';rec=json.loads(c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone()[0]);rec['origin_receipt']['max_flow']+=1
   change(c,'UPDATE paid SET receipt=?,receipt_sha=? WHERE id=?',(js(rec),dg(rec),id))
  elif name=='REMOTE_EFFECT_DELETE':change(r,"DELETE FROM effects WHERE op_id='O:SQL:CLIENT_SIGKILL'")
  elif name=='REMOTE_EFFECT_EXTRA':
   old=r.execute('SELECT * FROM effects WHERE receiver_seq=1').fetchone()
   change(r,'INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',('FORGED_EFFECT',old['request_sha'],old['identity'],1,old['domain'],old['label'],old['coord'],old['cert'],5,old['receipt_sha']))
  elif name=='REMOTE_GENERATION_RESEALED':
   id='O:GRAPH:AFTER_COMMIT';old=r.execute('SELECT * FROM effects WHERE op_id=?',(id,)).fetchone();body={'op_id':id,'request_sha':old['request_sha'],'identity':old['identity'],'generation':2,'domain':old['domain'],'label':old['label'],'coord':json.loads(old['coord']),'cert':old['cert'],'receiver_seq':old['receiver_seq']}
   change(r,'UPDATE effects SET generation=?,receipt_sha=? WHERE op_id=?',(2,sha(js(body).encode()),id))
  elif name=='REMOTE_LABEL_RESEALED':
   id='O:GRAPH:AFTER_COMMIT';old=r.execute('SELECT * FROM effects WHERE op_id=?',(id,)).fetchone();body={'op_id':id,'request_sha':old['request_sha'],'identity':old['identity'],'generation':1,'domain':old['domain'],'label':'DENY','coord':json.loads(old['coord']),'cert':old['cert'],'receiver_seq':old['receiver_seq']}
   change(r,'UPDATE effects SET label=?,receipt_sha=? WHERE op_id=?',('DENY',sha(js(body).encode()),id))
  elif name=='REMOTE_PHYSICAL_LOG':change(r,"UPDATE physical_log SET op=? WHERE op='COMMIT_EFFECT' AND op_id='O:GRAPH:AFTER_COMMIT'",('NOT_COMMITTED',))
  elif name=='PHYSICAL_LOG_RESEALED':
   row=r.execute("SELECT seq,body FROM physical_log WHERE op_id='O:GRAPH:AFTER_COMMIT'").fetchone();body=json.loads(row['body']);body['label']='DENY'
   change(r,'UPDATE physical_log SET body=? WHERE seq=?',(js(body),row['seq']))
  elif name=='SIGNED_COMMIT_BAD_MAC':
   id='O:GRAPH:AFTER_COMMIT';data=json.loads(c.execute('SELECT acknowledged_response FROM o_ops WHERE id=?',(id,)).fetchone()[0]);data['mac']='0'*64
   change(c,'UPDATE o_ops SET acknowledged_response=? WHERE id=?',(js(data),id))
  elif name=='SIGNED_COMMIT_RESEALED_FALSE_LABEL':
   id='O:GRAPH:AFTER_COMMIT';data=json.loads(c.execute('SELECT acknowledged_response FROM o_ops WHERE id=?',(id,)).fetchone()[0]);data['label']='DENY';key=(work/'REMOTE_RECEIVER/RECEIVER_KEY.bin').read_bytes();plain={k:v for k,v in data.items() if k!='mac'}
   data['mac']=hmac.new(key,js(plain).encode(),hashlib.sha256).hexdigest();change(c,'UPDATE o_ops SET acknowledged_response=? WHERE id=?',(js(data),id))
  elif name=='ABSENT_SIGNED_RESEALED_FALSE':adjust_status(c,work,'O:GRAPH:BEFORE_COMMIT','RECEIVER_VERIFIED_ABSENT','COMMITTED')
  elif name=='FENCED_SIGNED_RESEALED_FALSE':adjust_status(c,work,'O:SQL:STALE_GENERATION','RECEIVER_GENERATION_FENCED','ABSENT')
  elif name=='SIGNED_ABSENT_FALSE_ID':
   adjust_status(c,work,'O:SQL:STATUS_UNAVAILABLE','RECEIVER_VERIFIED_ABSENT','ABSENT')
   row=c.execute("SELECT * FROM o_recovery WHERE op_id='O:SQL:STATUS_UNAVAILABLE' AND action='RECEIVER_VERIFIED_ABSENT'").fetchone()
   body=json.loads(row['body']);body['signed_reply']['request_sha']='0'*64
   key=(work/'REMOTE_RECEIVER/RECEIVER_KEY.bin').read_bytes();plain={k:v for k,v in body['signed_reply'].items() if k!='mac'}
   body['signed_reply']['mac']=hmac.new(key,js(plain).encode(),hashlib.sha256).hexdigest()
   change(c,'UPDATE o_recovery SET body=? WHERE id=?',(js(body),row['id']))
   ev=c.execute("SELECT seq FROM events WHERE op='O_RECEIVER_VERIFIED_ABSENT' AND json_extract(payload,'$.id')=?",('O:SQL:STATUS_UNAVAILABLE',)).fetchone()
   change(c,'UPDATE events SET payload=? WHERE seq=?',(js({'id':'O:SQL:STATUS_UNAVAILABLE',**body}),ev['seq']))
   rechain(c)
  elif name=='REMOTE_KEY':(work/'REMOTE_RECEIVER/RECEIVER_KEY.bin').write_bytes(b'0'*32)
  elif name=='RECEIPT_SHA_PAYLOAD':
   id='O:SQL:CLIENT_SIGKILL';payload=json.loads(c.execute('SELECT payload FROM l_outbox WHERE id=?',(id,)).fetchone()[0]);payload['proof_sha']='0'*64
   change(c,'UPDATE l_outbox SET payload=? WHERE id=?',(js(payload),id))
   change(c,'UPDATE o_ops SET request_sha=? WHERE id=?',(sha(js(payload).encode()),id))
  elif name=='ISSUE_LABEL':change(c,"UPDATE issues SET label=? WHERE id='O:GRAPH:AFTER_COMMIT'",('DENY',))
  elif name=='OUTBOX_STATE':change(c,"UPDATE l_outbox SET state='REMOTE' WHERE id='O:SQL:CLIENT_SIGKILL'")
  elif name=='RECOVERY_REMOVE_ABSENT':change(c,"DELETE FROM o_recovery WHERE op_id='O:GRAPH:BEFORE_COMMIT' AND action='RECEIVER_VERIFIED_ABSENT'")
  elif name=='RECEIVER_MIRROR_EXTRA':change(c,'INSERT INTO receiver VALUES(?,?,?,?)',('FORGED_RECEIVER','GRAPH','ALLOW','0'*64))
  elif name=='STALE_EFFECT_INJECT':
   old=r.execute('SELECT * FROM effects WHERE receiver_seq=1').fetchone()
   change(r,'INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,?)',('O:SQL:STALE_GENERATION',old['request_sha'],old['identity'],2,old['domain'],old['label'],old['coord'],old['cert'],5,old['receipt_sha']))
  elif name=='REMOTE_EVENT_RECHAIN':
   ev=c.execute("SELECT seq,payload FROM events WHERE op='O_ACK_REMOTE_COMMIT' LIMIT 1").fetchone();body=json.loads(ev['payload']);body['receipt_sha']='0'*64
   change(c,'UPDATE events SET payload=? WHERE seq=?',(js(body),ev['seq']));rechain(c)
  elif name=='REPORT_RESEAL':
   p=work/'RUN_REPORT_C6O.json';o=json.loads(p.read_text());o['remote_effect_count']=5;p.write_text(json.dumps(o,sort_keys=True)+'\n')
  else:raise AssertionError('NEGATIVE_UNKNOWN_'+name)
  c.commit();r.commit()
 finally:c.close();r.close()

CASES=['PARENT_SNAPSHOT','HISTORIC_ACK','HISTORIC_EVENT_RECHAIN','THIRD_EPOCH','SESSION_SOURCE',
 'CERT_REOPEN','CERT_CROSS_DOMAIN','FAMILY_MODEL','PAID_RESEALED_LABEL','GRAPH_FLOW_RESEALED',
 'REMOTE_EFFECT_DELETE','REMOTE_EFFECT_EXTRA','REMOTE_GENERATION_RESEALED','REMOTE_LABEL_RESEALED',
 'REMOTE_PHYSICAL_LOG','PHYSICAL_LOG_RESEALED','SIGNED_COMMIT_BAD_MAC','SIGNED_COMMIT_RESEALED_FALSE_LABEL',
 'ABSENT_SIGNED_RESEALED_FALSE','FENCED_SIGNED_RESEALED_FALSE','SIGNED_ABSENT_FALSE_ID','REMOTE_KEY',
 'RECEIPT_SHA_PAYLOAD','ISSUE_LABEL','OUTBOX_STATE','RECOVERY_REMOVE_ABSENT','RECEIVER_MIRROR_EXTRA',
 'STALE_EFFECT_INJECT','REMOTE_EVENT_RECHAIN','REPORT_RESEAL']
RESEALED={'HISTORIC_EVENT_RECHAIN','PAID_RESEALED_LABEL','GRAPH_FLOW_RESEALED',
 'REMOTE_GENERATION_RESEALED','REMOTE_LABEL_RESEALED','PHYSICAL_LOG_RESEALED',
 'SIGNED_COMMIT_RESEALED_FALSE_LABEL','ABSENT_SIGNED_RESEALED_FALSE','FENCED_SIGNED_RESEALED_FALSE',
 'SIGNED_ABSENT_FALSE_ID','RECEIPT_SHA_PAYLOAD','REMOTE_EVENT_RECHAIN'}

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent);audit(work,code,parent)
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6O_FALSIFY_') as temp:
  for i,name in enumerate(CASES):
   d=Path(temp)/f'M{i:02d}';shutil.copytree(work,d)
   before={str(p.relative_to(d)):sha(p.read_bytes()) for p in d.rglob('*') if p.is_file()}
   mutate(d,name)
   after={str(p.relative_to(d)):sha(p.read_bytes()) for p in d.rglob('*') if p.is_file()}
   ck(before!=after,'NEGATIVE_NO_BYTES_CHANGED_'+name)
   try:audit(d,code,parent)
   except AssertionError as ex:
    ck(str(ex).startswith('AUDIT_C6O_'),'NEGATIVE_WRONG_REFUSAL_'+name+':'+str(ex))
    results.append({'name':name,'rejected':True,'reason':str(ex),'resealed':name in RESEALED})
   else:raise AssertionError('NEGATIVE_FALSE_ACCEPT_'+name)
 summary={'status':'PASS_C6O_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(x['resealed'] for x in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6O.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 print(js({'status':summary['status'],'count':summary['count'],'resealed':summary['resealed']}),flush=True)
 return summary
if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('work','code','parent'):p.add_argument('--'+n,required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
