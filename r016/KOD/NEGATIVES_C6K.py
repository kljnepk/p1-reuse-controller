"""C6K adversarial copies: 32 distinct semantic falsifications.
The independent verifier must reject an actual mutated artifact; exceptions from
bad setup/SQL are not a successful negative result.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,sqlite3,shutil,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6K import audit,js,dg

CASES=[
 'GRAPH_LABEL','SQL_LABEL','JOIN_MAC','JOIN_PHYSICAL_LABEL','JOIN_SIGNED_LABEL_REHASH',
 'LEASE_MAC','LEASE_SEQUENCE','LEASE_RESEAL','REMOTE_DUPLICATE_EFFECT',
 'REMOTE_DENIAL_ERASE','REMOTE_DENIAL_GENERATION','REMOTE_DENIAL_REMAC',
 'REMOTE_RECEIVER_GENERATION','REMOTE_RECEIVER_LABEL','REMOTE_RECEIVER_REMAC',
 'LOCAL_RECEIVER_LABEL','LOCAL_RECEIVER_REHASH','CANCELLED_TO_ACK',
 'CROSS_CERT_BIND','CERT_BOX_REHASH','CERT_SOURCE_SWAP','CERT_PHASE_REHASH',
 'FAMILY_REV3_REHASH','FAMILY_REV5_REHASH','FAMILY_PARENT','REPAIR_LOG_ERASE',
 'MONITOR_PHYSICAL_SWAP','MONITOR_OLD_PHASE','MONITOR_UNQUARANTINE',
 'ADMIN_SIGNED_RESEAL','PHYSICAL_FLIP_ORDER','EVENT_CHAIN_REHASH',
 'BENCHMARK_FALSE_LABEL','PROOF_MUTATED_SOURCE'
]
REHASHED={
 'JOIN_SIGNED_LABEL_REHASH','LEASE_RESEAL','REMOTE_DENIAL_REMAC',
 'REMOTE_RECEIVER_REMAC','LOCAL_RECEIVER_REHASH','CERT_BOX_REHASH',
 'CERT_PHASE_REHASH','FAMILY_REV3_REHASH','FAMILY_REV5_REHASH',
 'ADMIN_SIGNED_RESEAL','EVENT_CHAIN_REHASH'
}

def newmac(payload,key):return hmac.new(key,js(payload).encode(),hashlib.sha256).hexdigest()
def db_execute(path,query,params=()):
 c=sqlite3.connect(path)
 try:
  c.execute(query,params);c.commit()
 finally:c.close()
def readrows(path,table,where='1=1'):
 c=sqlite3.connect(path);c.row_factory=sqlite3.Row
 try:return [dict(x) for x in c.execute('SELECT * FROM '+table+' WHERE '+where)]
 finally:c.close()
def rep_json(path,fn):
 obj=json.loads(path.read_text());fn(obj);path.write_text(js(obj)+'\n')
def rep_jsonl(path,matcher,fn):
 data=[json.loads(x) for x in path.read_text().splitlines()];matches=[r for r in data if matcher(r)]
 assert len(matches)==1,('NEGATIVE_NOT_SINGLE_ROW',path,len(matches))
 fn(matches[0]);path.write_text('\n'.join(js(x) for x in data)+'\n')
def rechain(path):
 c=sqlite3.connect(path)
 try:
  prev='0'*64
  for seq,d,op,p in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
   v=dg({'domain':d,'op':op,'payload':json.loads(p),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,v,seq));prev=v
  c.commit()
 finally:c.close()

def mutate(w,name):
 p=w/'UNIFIED_C6K.sqlite';j=w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite';s=w/'LIVE_SQL/SQL_ORIGIN.sqlite'
 key=bytes.fromhex(json.loads((w/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
 if name=='GRAPH_LABEL':db_execute(p,"UPDATE paid SET label='DENY' WHERE id='GRAPH:E1'")
 elif name=='SQL_LABEL':db_execute(s,"UPDATE origin_calls SET decision='DENY' WHERE request_id='SQL:E1'")
 elif name=='JOIN_MAC':
  f=w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl';rep_jsonl(f,lambda r:r['id']=='C6K:MON:1D:PAID',lambda r:r['join_receipt'].__setitem__('mac','0'*64))
 elif name=='JOIN_PHYSICAL_LABEL':db_execute(j,"UPDATE physical SET label='ALLOW' WHERE request_id='C6K:MON:1D:PAID'")
 elif name=='JOIN_SIGNED_LABEL_REHASH':
  def edit(r):
   o=r['join_receipt'];o['label']='ALLOW';o['mac']=newmac({k:v for k,v in o.items() if k!='mac'},key);r['label']='ALLOW'
  f=w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl';rep_jsonl(f,lambda r:r['id']=='C6K:MON:1D:PAID',edit)
  o=next(r['join_receipt'] for r in [json.loads(n) for n in f.read_text().splitlines()] if r['id']=='C6K:MON:1D:PAID')
  db_execute(j,"UPDATE physical SET label=?,receipt_sha=? WHERE request_id='C6K:MON:1D:PAID'",('ALLOW',dg(o)))
 elif name=='LEASE_MAC':
  v=readrows(p,'lease_outcomes',"id='C6K:STALE:0'")[0];q=json.loads(v['request']);q['lease']['mac']='0'*64
  db_execute(p,"UPDATE lease_outcomes SET request=? WHERE id='C6K:STALE:0'",(js(q),))
 elif name=='LEASE_SEQUENCE':
  v=readrows(p,'lease_outcomes',"id='C6K:STALE:0'")[0];q=json.loads(v['request']);q['lease']['monitor_seq']+=1
  db_execute(p,"UPDATE lease_outcomes SET request=? WHERE id='C6K:STALE:0'",(js(q),))
 elif name=='LEASE_RESEAL':
  v=readrows(p,'lease_outcomes',"id='C6K:STALE:0'")[0];q=json.loads(v['request']);q['lease']['monitor_seq']+=1
  lease=q['lease'];lease['mac']=newmac({k:lease[k] for k in ('epoch','phase','monitor_id','monitor_seq')},key)
  db_execute(p,"UPDATE lease_outcomes SET request=? WHERE id='C6K:STALE:0'",(js(q),))
 elif name=='REMOTE_DUPLICATE_EFFECT':
  db_execute(j,"INSERT INTO receiver SELECT 'C6K:STALE:0',phase,coord,label,cert_sha,source_sha,lease_sha,receipt FROM receiver WHERE id='C6K:OLD:ACK'")
 elif name=='REMOTE_DENIAL_ERASE':db_execute(j,"DELETE FROM denied WHERE id='C6K:STALE:0'")
 elif name=='REMOTE_DENIAL_GENERATION':db_execute(j,"UPDATE denied SET phase_current=0 WHERE id='C6K:STALE:0'")
 elif name=='REMOTE_DENIAL_REMAC':
  v=readrows(p,'lease_outcomes',"id='C6K:STALE:0'")[0];r=json.loads(v['response']);r['phase_current']=0;r['mac']=newmac({k:x for k,x in r.items() if k!='mac'},key)
  db_execute(p,"UPDATE lease_outcomes SET response=? WHERE id='C6K:STALE:0'",(js(r),))
 elif name=='REMOTE_RECEIVER_GENERATION':db_execute(j,"UPDATE receiver SET phase=1 WHERE id='C6K:OLD:ACK'")
 elif name=='REMOTE_RECEIVER_LABEL':db_execute(j,"UPDATE receiver SET label='DENY' WHERE id='C6K:OLD:ACK'")
 elif name=='REMOTE_RECEIVER_REMAC':
  v=readrows(j,'receiver',"id='C6K:OLD:ACK'")[0];r=json.loads(v['receipt']);r['label']='DENY';r['mac']=newmac({k:x for k,x in r.items() if k!='mac'},key)
  db_execute(j,"UPDATE receiver SET label='DENY',receipt=? WHERE id='C6K:OLD:ACK'",(js(r),))
 elif name=='LOCAL_RECEIVER_LABEL':db_execute(p,"UPDATE receiver SET label='DENY' WHERE id='C6K:OLD:ACK'")
 elif name=='LOCAL_RECEIVER_REHASH':
  v=readrows(p,'issues',"id='C6K:OLD:ACK'")[0];x={'id':v['id'],'domain':'JOINT','revision':v['revision'],'epoch':v['epoch'],'label':'DENY','coord':json.loads(v['coord']),'cert':v['certificate']}
  db_execute(p,"UPDATE receiver SET label='DENY',receipt_sha=? WHERE id='C6K:OLD:ACK'",(dg(x),))
 elif name=='CANCELLED_TO_ACK':db_execute(p,"UPDATE issues SET status='ACKED' WHERE id='C6K:STALE:0'")
 elif name=='CROSS_CERT_BIND':db_execute(p,"UPDATE lease_outcomes SET source_receipt_sha=? WHERE id='C6K:OLD:ACK'",('0'*64,))
 elif name=='CERT_BOX_REHASH':
  v=readrows(p,'certificates',"id='C6D:JOINT:5:ALLOW'")[0];b=json.loads(v['box']);proof=json.loads(v['proof']);b['graph']['credit']=[28,29];proof['box']=b;proof['points']*=2
  db_execute(p,"UPDATE certificates SET box=?,proof=? WHERE id='C6D:JOINT:5:ALLOW'",(js(b),js(proof)))
 elif name=='CERT_SOURCE_SWAP':db_execute(p,"UPDATE certificates SET source='C6K:2:DISPUTE' WHERE id='C6D:JOINT:5:ALLOW'")
 elif name=='CERT_PHASE_REHASH':
  v=readrows(p,'certificates',"id='C6D:JOINT:5:ALLOW'")[0];proof=json.loads(v['proof']);proof['phase']=1
  db_execute(p,"UPDATE certificates SET proof=? WHERE id='C6D:JOINT:5:ALLOW'",(js(proof),))
 elif name=='FAMILY_REV3_REHASH':
  v=readrows(p,'family',"domain='JOINT' AND revision=3")[0];m=json.loads(v['models']);m[0]['threshold']=29
  db_execute(p,"UPDATE family SET models=? WHERE domain='JOINT' AND revision=3",(js(m),))
 elif name=='FAMILY_REV5_REHASH':
  v=readrows(p,'family',"domain='JOINT' AND revision=5")[0];m=json.loads(v['models']);m[0]['threshold']=28
  db_execute(p,"UPDATE family SET models=? WHERE domain='JOINT' AND revision=5",(js(m),))
 elif name=='FAMILY_PARENT':db_execute(p,"UPDATE family SET parent=1 WHERE domain='JOINT' AND revision=4")
 elif name=='REPAIR_LOG_ERASE':db_execute(p,"DELETE FROM repair_log WHERE id='PH2'")
 elif name=='MONITOR_PHYSICAL_SWAP':db_execute(p,"UPDATE blind_monitor SET physical_id='C6K:MON:1:PAID' WHERE ticket='C6K:MON:1D'")
 elif name=='MONITOR_OLD_PHASE':db_execute(p,"UPDATE blind_monitor SET expected='DENY' WHERE ticket='C6K:MON:1D'")
 elif name=='MONITOR_UNQUARANTINE':db_execute(p,"UPDATE blind_monitor SET state='PASS' WHERE ticket='C6K:MON:2D'")
 elif name=='ADMIN_SIGNED_RESEAL':
  path=w/'ADMIN_SECOND.json'
  def f(obj):
   r=obj['reply'];r['phase']=1;r['mac']=newmac({k:v for k,v in r.items() if k!='mac'},key)
  rep_json(path,f)
 elif name=='PHYSICAL_FLIP_ORDER':
  path=w/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl';data=[json.loads(x) for x in path.read_text().splitlines()]
  i=next(i for i,x in enumerate(data) if x['op']=='/control/advance');j=next(j for j,x in enumerate(data) if x['op']=='/join' and x['request']['id']=='C6K:MON:0B:PAID')
  data[i],data[j]=data[j],data[i];path.write_text('\n'.join(js(x) for x in data)+'\n')
 elif name=='EVENT_CHAIN_REHASH':
  c=sqlite3.connect(p);row=c.execute("SELECT seq,payload FROM events WHERE op='LEASE_DENIED_STALE' LIMIT 1").fetchone();v=json.loads(row[1]);v['local_ack']=True
  c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]));c.commit();c.close();rechain(p)
 elif name=='BENCHMARK_FALSE_LABEL':db_execute(p,"UPDATE benchmark SET truth='ALLOW' WHERE id='C6K:GRID:0'")
 elif name=='PROOF_MUTATED_SOURCE':db_execute(p,"UPDATE paid SET domain='SQL' WHERE id='C6K:2:PLUS'")
 else:raise AssertionError('NEGATIVE_UNKNOWN_CASE_'+name)

def run(work,code):
 work=Path(work);code=Path(code)
 audit(work,code,deep=True)
 result=[]
 with tempfile.TemporaryDirectory(prefix='C6K_NEGATIVE_') as temp:
  for i,name in enumerate(CASES):
   dest=Path(temp)/f'N{i:02d}';shutil.copytree(work,dest)
   before={str(p.relative_to(dest)):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   mutate(dest,name)
   after={str(p.relative_to(dest)):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   if before==after:raise AssertionError('NEGATIVE_MUTATION_WAS_NOOP_'+name)
   try:audit(dest,code,deep=False)
   except AssertionError as exc:
    if not str(exc).startswith('AUDIT_C6K_'):raise
    result.append({'name':name,'rejected':True,'reason':str(exc),'selected_rehash':name in REHASHED})
   else:raise AssertionError('NEGATIVE_NOT_REJECTED_'+name)
   if (i+1)%8==0:print('C6K_NEGATIVE_PROGRESS='+str(i+1)+'/'+str(len(CASES)),flush=True)
 out={'status':'PASS_C6K_SEMANTIC_FALSIFICATIONS','count':len(result),'rehash_count':sum(x['selected_rehash'] for x in result),'cases':result}
 (work/'NEGATIVE_RESULT_C6K.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
 print(js({'status':out['status'],'count':out['count'],'rehash_count':out['rehash_count']}),flush=True)
 return out
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();run(a.work,a.code)
