"""Semantic mutations of private HARDLINK snapshots. Never edits source work.
Every changed file is copy-on-write replaced BEFORE mutation, even on macOS.
Audit must reject with an AUDIT_C6G_ semantic reason, not arbitrary SQL errors.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,os,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6G import audit,js,dg

def ck(x,why):
 if not x:raise AssertionError('NEG_C6G_'+why)
def isolate(path):
 path=Path(path);tmp=path.with_name(path.name+'.private')
 ck(not tmp.exists(),'EXTRA_PRIVATE_EXISTS')
 shutil.copy2(path,tmp);os.replace(tmp,path)
def query(path,sql,args=()):
 isolate(path)
 c=sqlite3.connect(path)
 try:
  c.execute(sql,args);ck(c.execute('SELECT changes()').fetchone()[0]>=1,'SQL_MUTATION_NO_CHANGE');c.commit()
 finally:c.close()
def mutate_jsonl(path,id,fn,key='id'):
 isolate(path);lines=path.read_text().splitlines();changed=0
 for i,text in enumerate(lines):
  item=json.loads(text)
  if item.get(key)==id:
   fn(item);lines[i]=js(item);changed+=1
 ck(changed==1,'JSONL_TARGET_COUNT');path.write_text('\n'.join(lines)+'\n')
def jline(path,id,fn):
 isolate(path);lines=path.read_text().splitlines();changed=0
 for i,txt in enumerate(lines):
  obj=json.loads(txt)
  if obj.get('request',{}).get('id')==id and obj.get('op')=='/join':
   fn(obj);lines[i]=js(obj);changed+=1
 ck(changed==1,'JOIN_TRACE_TARGET');path.write_text('\n'.join(lines)+'\n')
def rewrite_chain(work):
 p=work/'UNIFIED_C6G.sqlite';c=sqlite3.connect(p)
 try:
  prev='0'*64
  for seq,dom,op,raw in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
   sig=dg({'domain':dom,'op':op,'payload':json.loads(raw),'prev':prev})
   c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,sig,seq));prev=sig
  c.commit()
 finally:c.close()
def swap(work,op1,op2):
 p=work/'UNIFIED_C6G.sqlite';isolate(p);c=sqlite3.connect(p)
 try:
  a=c.execute('SELECT seq FROM events WHERE op=? ORDER BY seq LIMIT 1',(op1,)).fetchone()[0]
  b=c.execute('SELECT seq FROM events WHERE op=? ORDER BY seq LIMIT 1',(op2,)).fetchone()[0]
  ck(a!=b,'SWAP_SAME_EVENT')
  c.execute('UPDATE events SET seq=? WHERE seq=?',(-a,a))
  c.execute('UPDATE events SET seq=? WHERE seq=?',(a,b))
  c.execute('UPDATE events SET seq=? WHERE seq=?',(b,-a))
  c.commit()
 finally:c.close()
 rewrite_chain(work)
def coherent_fake_join(work):
 # An adversary with the EXPIRED session key coherently rewrites one signed
 # physical result, source-row receipt, raw trace, P1 paid record and event hash.
 # The independent, pinned structural policy must still detect a false label.
 rid='JOINT:E2';key=bytes.fromhex(json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
 p=work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl';isolate(p)
 lines=p.read_text().splitlines();updated=None
 for i,raw in enumerate(lines):
  x=json.loads(raw)
  if x['id']!=rid:continue
  x['label']='ALLOW';x['join_receipt']['label']='ALLOW'
  body={k:v for k,v in x['join_receipt'].items() if k!='mac'}
  x['join_receipt']['mac']=hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
  lines[i]=js(x);updated=x;break
 ck(updated is not None,'E2_IN_JOIN_RECORDS')
 p.write_text('\n'.join(lines)+'\n')
 receipt=updated['join_receipt']
 jline(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl',rid,lambda a:a.update(response=receipt))
 query(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite','UPDATE physical SET label=?,receipt_sha=? WHERE request_id=?',('ALLOW',dg(receipt),rid))
 p=work/'UNIFIED_C6G.sqlite';isolate(p)
 c=sqlite3.connect(p)
 try:
  row=c.execute('SELECT receipt FROM paid WHERE id=?',(rid,)).fetchone();x=json.loads(row[0]);x['label']='ALLOW';x['join_receipt']=receipt
  c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE id=?',('ALLOW',js(x),dg(x),rid))
  for seq,raw in c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='PAID'"):
   data=json.loads(raw)
   if data['id']==rid:
    data.update(label='ALLOW',receipt_sha=dg(x));c.execute('UPDATE events SET payload=? WHERE seq=?',(js(data),seq));break
  c.commit()
 finally:c.close()
 rewrite_chain(work)

def mutate(work,case):
 db=work/'UNIFIED_C6G.sqlite'
 if case=='CHAIN_BROKEN':query(db,'UPDATE events SET digest=? WHERE seq=3',('0'*64,))
 elif case=='CHAIN_REHASH_QUARANTINE':
  isolate(db);c=sqlite3.connect(db)
  r=c.execute("SELECT seq,payload FROM events WHERE op='C6G_SCOPED_QUARANTINE'").fetchone();x=json.loads(r[1]);x['revoked']=0
  c.execute('UPDATE events SET payload=? WHERE seq=?',(js(x),r[0]));c.commit();c.close();rewrite_chain(work)
 elif case=='CHRONOLOGY_REHASH':swap(work,'C6G_REUSED_Y1_DIAGNOSTIC','C6G_SCOPED_QUARANTINE')
 elif case=='PHYSICAL_E2_RESEALED':coherent_fake_join(work)
 elif case=='JOIN_SOURCE_PHASE':query(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite','UPDATE physical SET phase=? WHERE request_id=?',(0,'JOINT:E2'))
 elif case=='GRAPH_FLOW':
  p=work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl';mutate_jsonl(p,'JOIN-G:JOINT:E2',lambda x:x['origin_receipt'].update(max_flow=x['origin_receipt']['max_flow']+1))
 elif case=='GRAPH_WIRE_SUFFIX':
  p=work/'LIVE_GRAPH/GRAPH_HTTP.jsonl';isolate(p);s=p.read_text().splitlines();x=json.loads(s[-1]);x['service']='prepare';s[-1]=js(x);p.write_text('\n'.join(s)+'\n')
 elif case=='SQL_ORIGIN_DB':query(work/'LIVE_SQL/SQL_ORIGIN.sqlite','UPDATE origin_calls SET decision=? WHERE request_id=?',('DENY','JOIN-S:JOINT:PH1:E1'))
 elif case=='SQL_MAC_RESIGNED':
  p=work/'LIVE_SQL/SQL_RECORDS.jsonl';key=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  def f(x):
   x['origin_receipt']['label']='DENY';body={k:v for k,v in x['origin_receipt'].items() if k!='mac'}
   x['origin_receipt']['mac']=hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
  mutate_jsonl(p,'JOIN-S:JOINT:PH1:E1',f)
 elif case=='JOIN_TRACE':jline(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl','JOINT:E2',lambda x:x['response'].update(label='ALLOW'))
 elif case=='JOIN_SIGNATURE':
  p=work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl';mutate_jsonl(p,'JOINT:E2',lambda x:x['join_receipt'].update(mac='0'*64))
 elif case=='JOIN_EPOCH':query(db,"UPDATE epochs SET epoch=? WHERE domain='JOINT'",('0'*64,))
 elif case=='WRONG_CONSUMPTION':query(work/'WRONG_REUSE.sqlite','UPDATE effects SET assigned_y=?',('DENY',))
 elif case=='PENDING_RESURRECT':query(db,"UPDATE issues SET status='ACKED' WHERE id='JOINT:PH0:PENDING'")
 elif case=='CERT_RESURRECT':query(db,"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:1:ALLOW'")
 elif case=='OPERATOR_REWRITE':
  p=db;isolate(p);c=sqlite3.connect(p);r=c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=3").fetchone();a=json.loads(r[0]);a[0]['threshold']=27;c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=3",(js(a),));c.commit();c.close()
 elif case=='EVIDENCE_ERASE':query(db,"UPDATE family SET evidence=? WHERE domain='JOINT' AND revision=3",(js(['JOINT:PH1:E1','JOINT:E2']),))
 elif case=='CERT_PARENT_REHASH':
  p=db;isolate(p);c=sqlite3.connect(p)
  r=c.execute("SELECT proof FROM certificates WHERE id='C6D:JOINT:3:ALLOW'").fetchone();x=json.loads(r[0]);x['parent_bindings'][0]['id']='C6D:SQL:2:ALLOW'
  c.execute("UPDATE certificates SET proof=? WHERE id='C6D:JOINT:3:ALLOW'",(js(x),));c.commit();c.close()
 elif case=='CERT_BOX_REHASH':
  p=db;isolate(p);c=sqlite3.connect(p)
  r=c.execute("SELECT box,proof FROM certificates WHERE id='C6D:JOINT:3:ALLOW'").fetchone();b=json.loads(r[0]);pr=json.loads(r[1]);b['graph']['credit']=[28,29];pr['box']=b
  c.execute("UPDATE certificates SET box=?,proof=? WHERE id='C6D:JOINT:3:ALLOW'",(js(b),js(pr)));c.commit();c.close()
 elif case=='RECEIVER_WRONG_REHASH':
  p=db;isolate(p);c=sqlite3.connect(p)
  c.execute("UPDATE receiver SET label=?,receipt_sha=? WHERE id='JOINT:NEW:ALLOW'",('DENY','0'*64));c.commit();c.close()
 elif case=='CHALLENGE_P1_FALSE':
  p=work/'CHALLENGE_LABELS.jsonl';isolate(p);x=p.read_text().splitlines();r=json.loads(x[4]);r['p1']='DENY' if r['p1']=='ALLOW' else 'ALLOW';x[4]=js(r);p.write_text('\n'.join(x)+'\n')
 elif case=='FROZEN_INPUT_SHA':
  p=work/'FROZEN_CHALLENGE.json';isolate(p);x=json.loads(p.read_text());x['selection_sha']='0'*64;p.write_text(js(x)+'\n')
 elif case=='BASELINE_REHASH':
  p=work/'INDEPENDENT_BASELINE_C6G.json';isolate(p);x=json.loads(p.read_text());x['counts']=[4,1];p.write_text(js(x)+'\n')
 elif case=='GRAPH_PARENT_OFF':query(db,"UPDATE family SET status='OFF' WHERE domain='GRAPH' AND revision=2")
 elif case=='PAID_CROSS_DOMAIN':query(db,"UPDATE paid SET domain='GRAPH' WHERE id='JOINT:E2'")
 elif case=='GRAPH_PARENT_LABEL':query(db,"UPDATE paid SET label='DENY' WHERE id='GRAPH:E1'")
 else:raise AssertionError('NEG_C6G_UNKNOWN_'+case)

CASES=['CHAIN_BROKEN','CHAIN_REHASH_QUARANTINE','CHRONOLOGY_REHASH',
 'PHYSICAL_E2_RESEALED','JOIN_SOURCE_PHASE','GRAPH_FLOW','GRAPH_WIRE_SUFFIX','SQL_ORIGIN_DB',
 'SQL_MAC_RESIGNED','JOIN_TRACE','JOIN_SIGNATURE','JOIN_EPOCH','WRONG_CONSUMPTION',
 'PENDING_RESURRECT','CERT_RESURRECT','OPERATOR_REWRITE','EVIDENCE_ERASE',
 'CERT_PARENT_REHASH','CERT_BOX_REHASH','RECEIVER_WRONG_REHASH','CHALLENGE_P1_FALSE',
 'FROZEN_INPUT_SHA','BASELINE_REHASH','GRAPH_PARENT_OFF','PAID_CROSS_DOMAIN','GRAPH_PARENT_LABEL']
REHASHED={'CHAIN_REHASH_QUARANTINE','CHRONOLOGY_REHASH','PHYSICAL_E2_RESEALED','SQL_MAC_RESIGNED',
 'CERT_PARENT_REHASH','CERT_BOX_REHASH','RECEIVER_WRONG_REHASH'}

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code,deep=True)
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6G_MUTATIONS_') as td:
  for i,case in enumerate(CASES):
   print('C6G_NEGATIVE_START='+case,flush=True)
   dst=Path(td)/f'M{i:02d}'
   shutil.copytree(work,dst,copy_function=os.link)
   # Prevent audit writing through a hardlinked result file into the original.
   (dst/'AUDIT_RESULT_C6G.json').unlink(missing_ok=True)
   mutate(dst,case)
   try:audit(dst,code,deep=False)
   except AssertionError as err:
    reason=str(err)
    ck(reason.startswith('AUDIT_C6G_'),'MUTATION_WRONG_EXCEPTION_'+case+':'+reason)
    results.append({'case':case,'rejected':True,'reason':reason,'partial_or_complete_rehash':case in REHASHED})
    print('C6G_NEGATIVE_PASS='+case+' '+reason,flush=True)
   else:raise AssertionError('NEG_C6G_FALSE_ACCEPT_'+case)
 report={'status':'PASS_C6G_SEMANTIC_MUTATIONS','count':len(CASES),
  'rehash_count':sum(x['partial_or_complete_rehash'] for x in results),'cases':results,
  'note':'Some cases reseal selected fields; only PHYSICAL_E2_RESEALED reseals the full JOIN receipt and authority chain.'}
 (work/'NEGATIVE_RESULT_C6G.json').write_text(js(report)+'\n')
 print(js({'status':report['status'],'count':report['count'],'rehash_count':report['rehash_count']}),flush=True)
 return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
