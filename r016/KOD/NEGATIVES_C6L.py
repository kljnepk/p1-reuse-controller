"""Semantic and recovery-evidence falsifications on disposable copies only.
A mutation must change real bytes and must be rejected by the independent audit.
Preparation errors are not counted as successful refusals.
"""
import argparse,contextlib,hashlib,hmac,io,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6L import audit,js,dg,ck

def edit(c,table,col,where,args,new):
 r=c.execute('SELECT '+col+' FROM '+table+' WHERE '+where,args).fetchone()
 if r is None or r[0]==new:raise AssertionError('MUTATION_NO_TARGET_OR_NOOP_'+table+'_'+col)
 c.execute('UPDATE '+table+' SET '+col+'=? WHERE '+where,(new,*args))
 if c.execute('SELECT changes()').fetchone()[0]!=1:raise AssertionError('MUTATION_NOT_ONE_ROW')
def rechain(c):
 prev='0'*64
 for seq,d,op,p in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  v=dg({'domain':d,'op':op,'payload':json.loads(p),'prev':prev})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,v,seq));prev=v

def remote_reseal(c,work,what):
 id='C6L:R0';p=json.loads(c.execute('SELECT payload FROM l_outbox WHERE id=?',(id,)).fetchone()[0])
 r=json.loads(c.execute('SELECT response FROM l_outbox WHERE id=?',(id,)).fetchone()[0]);r.pop('reconciled',None)
 key=bytes.fromhex(json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
 if what=='SOURCE':p['source_sha']=r['source_sha']='0'*64
 elif what=='LABEL':p['label']=r['label']='DENY'
 elif what=='LEASE':
  p['lease']['phase']=1;p['lease']['mac']=hmac.new(key,js({k:v for k,v in p['lease'].items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
  r['phase']=1;r['lease_sha']=dg(p['lease'])
 r['mac']=hmac.new(key,js({k:v for k,v in r.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
 c.execute('UPDATE l_outbox SET payload=?,response=? WHERE id=?',(js(p),js(r),id))
 rc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
 try:rc.execute('UPDATE receiver SET phase=?,label=?,source_sha=?,lease_sha=?,receipt=? WHERE id=?',(r['phase'],r['label'],r['source_sha'],r['lease_sha'],js(r),id));rc.commit()
 finally:rc.close()

NAMES=['REPAIR_STAGE','SUBSET_REMOVED','SUBSET_MASK','SUBSET_COMPLEMENT','SUBSET_STAGE','CP_SOURCE_EPOCH',
 'H_RESULT','H_COUNT_PATH','H_EVIDENCE_REMOVED','VALIDATION_KIND_RECHAIN','PUBLISH_PARENT',
 'DIAG_ACTUAL','DIAG_PRODUCTION','CERT_REOPEN','CERT_PARENT_REHASH','CERT_BIND_REHASH',
 'OUTBOX_SOURCE_REHASH','OUTBOX_LABEL_REHASH','OUTBOX_LEASE_REHASH','RECEIVER_LABEL','LOCAL_ACK_ERASED',
 'POST_LABEL','REMOTE_EXTRA_EFFECT','RECOVERY_RECONCILED_ERASED','FAULT_SIGKILL_ERASED','FAULT_PREFIX_HASH',
 'BOOT_PID_DUPLICATE','UNCERTAIN_ORIGIN_HIDDEN','CLOSED_EPOCH_REOPENED','INVALID_REQUEST_MADE_DONE',
 'FALLBACK_CALLED_REUSE','EVENT_PAID_RECHAIN','GRAPH_WITNESS_REHASH','SQL_HMAC_REHASH','UNRELATED_PARENT_CHANGED',
 'CP1_STAGE','SERVICE_RESTART_FALSE']
REHASH={'VALIDATION_KIND_RECHAIN','CERT_PARENT_REHASH','CERT_BIND_REHASH','OUTBOX_SOURCE_REHASH',
 'OUTBOX_LABEL_REHASH','OUTBOX_LEASE_REHASH','EVENT_PAID_RECHAIN','GRAPH_WITNESS_REHASH','SQL_HMAC_REHASH'}

def mutate(c,w,name):
 if name=='REPAIR_STAGE':edit(c,'l_repairs','stage','id=?',('REPAIR:1',),'OFF_FINAL')
 elif name in ('SUBSET_MASK','SUBSET_COMPLEMENT','SUBSET_STAGE','CP_SOURCE_EPOCH'):
  row=c.execute('SELECT rowid,mask,coord,record FROM l_subsets ORDER BY rowid LIMIT 1').fetchone()
  if name=='SUBSET_MASK':edit(c,'l_subsets','mask','rowid=?',(row[0],),'[]')
  if name=='SUBSET_COMPLEMENT':
   v=json.loads(row[2]);v['graph']['balance']+=1;edit(c,'l_subsets','coord','rowid=?',(row[0],),js(v))
  if name in ('SUBSET_STAGE','CP_SOURCE_EPOCH'):
   v=json.loads(row[3])
   if name=='SUBSET_STAGE':v['graph_stage']=3
   else:v['graph_selected']['catalog'][0]['epoch']='FAKE'
   edit(c,'l_subsets','record','rowid=?',(row[0],),js(v))
 elif name=='SUBSET_REMOVED':c.execute('DELETE FROM l_subsets WHERE rowid=(SELECT MAX(rowid) FROM l_subsets)')
 elif name in ('H_RESULT','H_COUNT_PATH','H_EVIDENCE_REMOVED'):
  r=c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone();v=json.loads(r[0])
  if name=='H_RESULT':v['models'][0]['threshold']+=1
  if name=='H_COUNT_PATH':v['model_counts']=[4,1]
  if name=='H_EVIDENCE_REMOVED':v['evidence'].pop()
  edit(c,'l_repairs','data','id=?',('REPAIR:1',),js(v))
 elif name=='VALIDATION_KIND_RECHAIN':
  rid='REPAIR:1:VALIDATE:ALLOW';c.execute('UPDATE paid SET mode=? WHERE id=?',('POST_NOT_PROSPECTIVE',rid))
  row=next(r for r in c.execute("SELECT seq,payload FROM events WHERE op='PAID'") if json.loads(r[1]).get('id')==rid)
  v=json.loads(row[1]);v['mode']='POST_NOT_PROSPECTIVE';c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]));rechain(c)
 elif name=='PUBLISH_PARENT':edit(c,'family','parent',"domain='JOINT' AND revision=2",(),99)
 elif name=='DIAG_ACTUAL':
  row=c.execute('SELECT id FROM l_diagnostic WHERE expected<>actual ORDER BY rowid LIMIT 1').fetchone()
  edit(c,'l_diagnostic','actual','id=?',(row[0],),'ALLOW')
 elif name=='DIAG_PRODUCTION':
  # CHECK constraint is not bypassed; mutate the event with a fully rebuilt chain instead.
  row=c.execute("SELECT seq,payload FROM events WHERE op='C6L_DIAGNOSTIC_CONSUMED' ORDER BY seq LIMIT 1").fetchone()
  v=json.loads(row[1]);v['production']=True;c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]));rechain(c)
 elif name=='CERT_REOPEN':edit(c,'certificates','status',"id='C6D:JOINT:1:ALLOW'",(),'ACTIVE')
 elif name in ('CERT_PARENT_REHASH','CERT_BIND_REHASH'):
  id='C6D:JOINT:2:ALLOW';v=json.loads(c.execute('SELECT proof FROM certificates WHERE id=?',(id,)).fetchone()[0])
  if name=='CERT_PARENT_REHASH':v['parent_bindings'][0]['revision']=999
  else:v['phase_control_sha']='0'*64
  c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(v),id))
  row=next(r for r in c.execute("SELECT seq,payload FROM events WHERE op='CERTIFIED'") if json.loads(r[1]).get('id')==id)
  e=json.loads(row[1]);e['proof_sha']=dg(v);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(e),row[0]));rechain(c)
 elif name=='OUTBOX_SOURCE_REHASH':remote_reseal(c,w,'SOURCE')
 elif name=='OUTBOX_LABEL_REHASH':remote_reseal(c,w,'LABEL')
 elif name=='OUTBOX_LEASE_REHASH':remote_reseal(c,w,'LEASE')
 elif name=='RECEIVER_LABEL':edit(c,'receiver','label','id=?',('C6L:R0',),'DENY')
 elif name=='LOCAL_ACK_ERASED':edit(c,'issues','status','id=?',('C6L:R1',),'PENDING')
 elif name=='POST_LABEL':edit(c,'paid','label','id=?',('C6L:R2:POST',),'DENY')
 elif name=='REMOTE_EXTRA_EFFECT':
  r=sqlite3.connect(w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite')
  try:r.execute("INSERT INTO receiver SELECT 'BOGUS_EXTRA',phase,coord,label,cert_sha,source_sha,lease_sha,receipt FROM receiver ORDER BY id LIMIT 1");r.commit()
  finally:r.close()
 elif name=='RECOVERY_RECONCILED_ERASED':
  p=w/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl';ls=p.read_text().splitlines();idx=next(i for i,v in enumerate(ls) if json.loads(v)['op']=='/effect/commit' and json.loads(v)['response'].get('reconciled'))
  v=json.loads(ls[idx]);v['response']['reconciled']=False;ls[idx]=js(v);p.write_text('\n'.join(ls)+'\n')
 elif name in ('FAULT_SIGKILL_ERASED','FAULT_PREFIX_HASH'):
  p=w/'FAULT_RESULTS_C6L.json';v=json.loads(p.read_text())
  if name=='FAULT_SIGKILL_ERASED':v[0]['returncode']=0
  else:v[0]['marker']['events_digest']='0'*64
  p.write_text(js(v)+'\n')
 elif name=='BOOT_PID_DUPLICATE':
  a,b=c.execute('SELECT id,pid FROM l_boots ORDER BY id LIMIT 2').fetchall();edit(c,'l_boots','pid','id=?',(b[0],),a[1])
 elif name=='UNCERTAIN_ORIGIN_HIDDEN':edit(c,'l_io','state','rowid=(SELECT MIN(rowid) FROM l_io)',(),'STARTED')
 elif name=='CLOSED_EPOCH_REOPENED':edit(c,'epochs','status','domain=?',('JOINT',),'ACTIVE')
 elif name=='INVALID_REQUEST_MADE_DONE':edit(c,'l_inbox','state','id=?',('C6L:INVALID',),'DONE')
 elif name=='FALLBACK_CALLED_REUSE':edit(c,'l_inbox','result','id=?',('C6L:RF',),js({'mode':'YCHILD_REUSE','label':'DENY'}))
 elif name=='EVENT_PAID_RECHAIN':
  row=c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='PAID' ORDER BY seq LIMIT 1").fetchone();v=json.loads(row[1]);v['label']='ALLOW' if v['label']=='DENY' else 'DENY'
  c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),row[0]));rechain(c)
 elif name=='GRAPH_WITNESS_REHASH':
  p=w/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl';ls=p.read_text().splitlines();v=json.loads(ls[0]);v['max_flow']+=1;ls[0]=js(v);p.write_text('\n'.join(ls)+'\n')
  r=w/'LIVE_GRAPH/GRAPH_RECORDS.jsonl';rs=r.read_text().splitlines();o=json.loads(rs[0]);o['origin_receipt']=v;rs[0]=js(o);r.write_text('\n'.join(rs)+'\n')
  c.execute('UPDATE paid SET receipt=?,receipt_sha=? WHERE id=?',(js(o),dg(o),o['id']))
  row=next(r for r in c.execute("SELECT seq,payload FROM events WHERE op='PAID'") if json.loads(r[1]).get('id')==o['id'])
  e=json.loads(row[1]);e['receipt_sha']=dg(o);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(e),row[0]));rechain(c)
 elif name=='SQL_HMAC_REHASH':
  p=w/'LIVE_SQL/SQL_RECORDS.jsonl';ls=p.read_text().splitlines();v=json.loads(ls[0]);v['origin_receipt']['sql_row_id']+=1
  key=bytes.fromhex(json.loads((w/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  v['origin_receipt']['mac']=hmac.new(key,js({k:x for k,x in v['origin_receipt'].items() if k!='mac'}).encode(),hashlib.sha256).hexdigest()
  ls[0]=js(v);p.write_text('\n'.join(ls)+'\n')
  c.execute('UPDATE paid SET receipt=?,receipt_sha=? WHERE id=?',(js(v),dg(v),v['id']))
  row=next(r for r in c.execute("SELECT seq,payload FROM events WHERE op='PAID'") if json.loads(r[1]).get('id')==v['id'])
  e=json.loads(row[1]);e['receipt_sha']=dg(v);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(e),row[0]));rechain(c)
 elif name=='UNRELATED_PARENT_CHANGED':edit(c,'family','status',"domain='GRAPH' AND revision=2",(),'OFF')
 elif name=='CP1_STAGE':
  p=w/'CP1_CONTEXT_QUALIFICATION.json';v=json.loads(p.read_text());v['selected_stage']=2;p.write_text(js(v)+'\n')
 elif name=='SERVICE_RESTART_FALSE':
  p=w/'SUPERVISOR_SERVICES.json';v=json.loads(p.read_text());v['starts']=2;p.write_text(js(v)+'\n')
 else:raise AssertionError('UNKNOWN_MUTATION_'+name)

def run(work,code,parent):
 work=Path(work);code=Path(code);parent=Path(parent)
 with contextlib.redirect_stdout(io.StringIO()):audit(work,code,parent)
 results=[]
 with tempfile.TemporaryDirectory(prefix='P1_C6L_NEG_') as tmp:
  for i,name in enumerate(NAMES):
   dest=Path(tmp)/str(i);shutil.copytree(work,dest)
   before={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   c=sqlite3.connect(dest/'MACHINE.sqlite')
   try:mutate(c,dest,name);c.commit()
   finally:c.close()
   after={p.relative_to(dest):hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.rglob('*') if p.is_file()}
   if before==after:raise AssertionError('MUTATION_NOOP_'+name)
   try:
    with contextlib.redirect_stdout(io.StringIO()):audit(dest,code,parent,deep=False)
   except AssertionError as exc:
    if not str(exc).startswith('AUDIT_C6L_'):raise
    results.append({'case':name,'rejected':True,'reason':str(exc),'resealed':name in REHASH})
   else:raise AssertionError('C6L_MUTATION_ACCEPTED_'+name)
 result={'status':'PASS_C6L_SEMANTIC_FALSIFICATIONS','count':len(results),'resealed':sum(r['resealed'] for r in results),'cases':results}
 (work/'NEGATIVE_RESULT_C6L.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print(js({k:result[k] for k in ('status','count','resealed')}),flush=True);return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();run(a.work,a.code,a.parent)
