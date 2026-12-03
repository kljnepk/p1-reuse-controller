"""C6E semantic falsifications. Each case clones the authentic result, mutates
real bytes, optionally reseals the event chain/receipt MAC, and MUST be rejected
by a separate independent auditor. Never mutates the original work directory.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,shutil,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6E import audit,j,sha,dg

def ck(v,msg):
 if not v:raise AssertionError('NEG_C6E_'+msg)
def sql(work,stmt,params=(),name='UNIFIED_P1.sqlite'):
 c=sqlite3.connect(work/name)
 try:
  cur=c.execute(stmt,params);ck(cur.rowcount>0,'MUTATION_NO_ROWS_'+stmt[:50]);c.commit()
 finally:c.close()
def edit_json(work,path,fn):
 p=work/path;before=p.read_bytes();v=json.loads(before);fn(v);after=(j(v)+'\n').encode();ck(before!=after,'MUTATION_NO_DIFF_'+str(path));p.write_bytes(after)
def edit_line(work,path,index,fn):
 p=work/path;old=p.read_bytes();ls=[json.loads(s) for s in p.read_text().splitlines()];fn(ls[index]);new=('\n'.join(j(x) for x in ls)+'\n').encode();ck(old!=new,'LINE_NO_DIFF');p.write_bytes(new)
def update_event(work,domain,op,fn):
 p=work/'UNIFIED_P1.sqlite';c=sqlite3.connect(p)
 try:
  rows=c.execute('SELECT seq,payload FROM events WHERE domain=? AND op=?',(domain,op)).fetchall()
  ck(bool(rows),'MISSING_EVENT_'+op);seq,payload=rows[-1];d=json.loads(payload);fn(d)
  ck(j(d)!=payload,'EVENT_NO_CHANGE');c.execute('UPDATE events SET payload=? WHERE seq=?',(j(d),seq));c.commit()
 finally:c.close()
def rechain(work):
 c=sqlite3.connect(work/'UNIFIED_P1.sqlite')
 try:
  prev='0'*64
  for seq,d,op,pload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
   v=dg({'domain':d,'op':op,'payload':json.loads(pload),'prev':prev})
   c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,v,seq));prev=v
  c.commit()
 finally:c.close()
def paid_reseal(work,id,updates):
 p=work/'UNIFIED_P1.sqlite';c=sqlite3.connect(p)
 try:
  r=c.execute('SELECT receipt FROM paid WHERE id=?',(id,)).fetchone();ck(r is not None,'PAID_ID')
  val=json.loads(r[0]);updates(val);new=dg(val)
  c.execute('UPDATE paid SET label=?,receipt=?,receipt_sha=? WHERE id=?',(val['label'],j(val),new,id))
  rows=c.execute('SELECT seq,payload FROM events WHERE domain=? AND op=?',('JOINT','PAID')).fetchall()
  for seq,pload in rows:
   item=json.loads(pload)
   if item['id']==id:
    item['label']=val['label'];item['receipt_sha']=new
    c.execute('UPDATE events SET payload=? WHERE seq=?',(j(item),seq));break
  else:raise AssertionError('NEG_C6E_PAID_EVENT_MISSING')
  c.commit()
 finally:c.close()
def mutate(work,case):
 db=work/'UNIFIED_P1.sqlite'
 if case=='JOINT_E2_PAID_RESEALED':
  paid_reseal(work,'JOINT:E2',lambda v:v.update(label='ALLOW'));rechain(work)
 elif case=='H_WINNER_RESEALED':
  repl=[{'id':'JOIN_23_1','offset':23,'width':1}]
  sql(work,'UPDATE family SET models=? WHERE domain=? AND revision=2',(j(repl),'JOINT'))
  update_event(work,'JOINT','FAMILY_PUBLISHED',lambda v:v.update(models_sha=dg(repl)));rechain(work)
 elif case=='CERT_PARENT_SHA_RESEALED':
  c=sqlite3.connect(db)
  try:
   id='C6D:JOINT:2:ALLOW';v=json.loads(c.execute('SELECT proof FROM certificates WHERE id=?',(id,)).fetchone()[0]);v['parent_bindings'][1]['proof_sha']='9'*64
   c.execute('UPDATE certificates SET proof=? WHERE id=?',(j(v),id));c.commit()
  finally:c.close()
  # Change CERTIFIED hash as if the modified proof were historically signed.
  c=sqlite3.connect(db)
  try:
   seq,payload=c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='CERTIFIED' AND payload LIKE ?",('%'+id+'%',)).fetchone()
   v=json.loads(payload);v['proof_sha']=dg(json.loads(sqlite3.connect(db).execute('SELECT proof FROM certificates WHERE id=?',(id,)).fetchone()[0]))
   c.execute('UPDATE events SET payload=? WHERE seq=?',(j(v),seq));c.commit()
  finally:c.close()
  rechain(work)
 elif case=='ISSUED_COORD_RESEALED':
  id='JOINT:ISSUE:ALLOW';c=sqlite3.connect(db)
  try:
   r=c.execute('SELECT coord,revision,epoch,label,certificate FROM issues WHERE id=?',(id,)).fetchone();q=json.loads(r[0]);q['sql']['requested']=4
   c.execute('UPDATE issues SET coord=? WHERE id=?',(j(q),id));c.execute('UPDATE receiver SET receipt_sha=? WHERE id=?',(dg({'id':id,'domain':'JOINT','revision':r[1],'epoch':r[2],'label':r[3],'coord':q,'cert':r[4]}),id));
   e=c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='CROSS_PENDING' AND payload LIKE ?",('%'+id+'%',)).fetchone();v=json.loads(e[1]);v['coord']=q;c.execute('UPDATE events SET payload=? WHERE seq=?',(j(v),e[0]));c.commit()
  finally:c.close()
  rechain(work)
 elif case=='JOIN_HTTP_MAC_RESEALED':
  key=bytes.fromhex(json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  def f(v):
   v['response']['label']='ALLOW'
   content=dict(v['response']);content.pop('mac');v['response']['mac']=hmac.new(key,j(content).encode(),hashlib.sha256).hexdigest()
  edit_line(work,'LIVE_JOIN/JOIN_HTTP.jsonl',2,f)
 elif case=='DELIVERED_LABEL_RESEALED':
  id='JOINT:ISSUE:DENY';c=sqlite3.connect(db)
  try:
   r=c.execute('SELECT coord,revision,epoch,certificate FROM issues WHERE id=?',(id,)).fetchone()
   c.execute('UPDATE issues SET label=? WHERE id=?',('ALLOW',id));c.execute('UPDATE receiver SET label=?,receipt_sha=? WHERE id=?',('ALLOW',dg({'id':id,'domain':'JOINT','revision':r[1],'epoch':r[2],'label':'ALLOW','coord':json.loads(r[0]),'cert':r[3]}),id));c.commit()
  finally:c.close()
  rechain(work)
 elif case=='CASCADE_EVENT_RESEALED':
  sql(work,"DELETE FROM events WHERE domain='JOINT' AND op='CASCADE_OFF'");rechain(work)
 elif case=='SCOPE_SNAPSHOT_RESEALED':
  update_event(work,'JOINT','PARENT_SCOPE_SNAPSHOT',lambda v:v.update(graph_allow='OFF',sql_allow='ACTIVE'));rechain(work)
 elif case=='CERT_BOX_EXPANSION':
  c=sqlite3.connect(db)
  try:
   r=c.execute("SELECT box FROM certificates WHERE id='C6D:JOINT:2:ALLOW'").fetchone();q=json.loads(r[0]);q['sql']['requested']=[5,6]
   c.execute("UPDATE certificates SET box=? WHERE id='C6D:JOINT:2:ALLOW'",(j(q),));c.commit()
  finally:c.close()
 elif case=='JOINT_CERT_RESURRECT':sql(work,"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:JOINT:2:DENY'")
 elif case=='GRAPH_PARENT_RESURRECT':sql(work,"UPDATE certificates SET status='ACTIVE' WHERE id='C6D:GRAPH:2:ALLOW'")
 elif case=='OLD_PENDING_RESURRECT':sql(work,"UPDATE issues SET status='PENDING' WHERE id='JOINT:PENDING_OLD'")
 elif case=='PARENT_OFF_PENDING_RESURRECT':sql(work,"UPDATE issues SET status='PENDING' WHERE id='JOINT:BEFORE_PARENT_OFF'")
 elif case=='WRONG_PRODUCTION':sql(work,"UPDATE effects SET production=1 WHERE id='JOINT:WRONG'",name='JOINT_WRONG.sqlite')
 elif case=='WRONG_ERASE':sql(work,"DELETE FROM effects WHERE id='JOINT:WRONG'",name='JOINT_WRONG.sqlite')
 elif case=='JOINT_EPOCH_CHANGE':sql(work,"UPDATE epochs SET epoch=? WHERE domain='JOINT'",('d'*40,))
 elif case=='JOIN_HTTP_ERASE':
  p=work/'LIVE_JOIN/JOIN_HTTP.jsonl';before=p.read_bytes();p.write_text('\n'.join(p.read_text().splitlines()[:-1])+'\n');ck(before!=p.read_bytes(),'NO_CHANGE')
 elif case=='JOIN_HTTP_REPLAY':edit_line(work,'LIVE_JOIN/JOIN_HTTP.jsonl',4,lambda x:x.update(response=json.loads((work/'LIVE_JOIN/JOIN_HTTP.jsonl').read_text().splitlines()[0])['response']))
 elif case=='GRAPH_NATIVE_COORD':edit_line(work,'LIVE_GRAPH/GRAPH_RECORDS.jsonl',16,lambda v:v['coord'].update(amount=29))
 elif case=='GRAPH_NATIVE_FLOW':edit_line(work,'LIVE_GRAPH/GRAPH_ORIGIN.jsonl',16,lambda v:v.update(max_flow=v['max_flow']+1))
 elif case=='SQL_NATIVE_COORD':edit_line(work,'LIVE_SQL/SQL_RECORDS.jsonl',16,lambda v:v['coord'].update(requested=v['coord']['requested']+1))
 elif case=='SQL_PHYSICAL_DB':sql(work,"UPDATE origin_calls SET decision='DENY' WHERE request_id='JOIN-S:JOINT:E2'",name='LIVE_SQL/SQL_ORIGIN.sqlite')
 elif case=='PAID_CROSS_DOMAIN':sql(work,"UPDATE paid SET domain='SQL' WHERE id='JOINT:E1'")
 elif case=='RUN_REPORT_BASELINE':edit_json(work,'JOINT_REPORT.json',lambda v:v.update(naive_conjunction_at_e2='DENY'))
 elif case=='JOINT_PARENT_ID':
  c=sqlite3.connect(db)
  try:
   id='C6D:JOINT:2:DENY';v=json.loads(c.execute('SELECT proof FROM certificates WHERE id=?',(id,)).fetchone()[0]);v['parent_bindings'][1]['id']='C6D:GRAPH:2:ALLOW';c.execute('UPDATE certificates SET proof=? WHERE id=?',(j(v),id));c.commit()
  finally:c.close()
 elif case=='PAID_POST_DUPLICATE':
  row=sqlite3.connect(db).execute("SELECT * FROM paid WHERE id='JOINT:E1'").fetchone()
  c=sqlite3.connect(db)
  try:
   c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?,?,?)',('FAKE:POST',*row[1:]));c.commit()
  finally:c.close()
 else:raise AssertionError('NEG_C6E_UNKNOWN_CASE_'+case)

def run(work,code):
 from AUDIT_C6E import audit
 work=Path(work);code=Path(code)
 baseline=audit(work,code,write=False);ck(baseline['status']=='PASS_INDEPENDENT_OFFLINE_C6E','BASELINE_NOT_PASS')
 cases=['JOINT_E2_PAID_RESEALED','H_WINNER_RESEALED','CERT_PARENT_SHA_RESEALED','ISSUED_COORD_RESEALED',
   'JOIN_HTTP_MAC_RESEALED','DELIVERED_LABEL_RESEALED','CASCADE_EVENT_RESEALED','SCOPE_SNAPSHOT_RESEALED',
   'CERT_BOX_EXPANSION','JOINT_CERT_RESURRECT','GRAPH_PARENT_RESURRECT','OLD_PENDING_RESURRECT',
   'PARENT_OFF_PENDING_RESURRECT','WRONG_PRODUCTION','WRONG_ERASE','JOINT_EPOCH_CHANGE',
   'JOIN_HTTP_ERASE','JOIN_HTTP_REPLAY','GRAPH_NATIVE_COORD','GRAPH_NATIVE_FLOW',
   'SQL_NATIVE_COORD','SQL_PHYSICAL_DB','PAID_CROSS_DOMAIN','RUN_REPORT_BASELINE',
   'JOINT_PARENT_ID','PAID_POST_DUPLICATE']
 rehashed=set(cases[:8]);out=[]
 with tempfile.TemporaryDirectory(prefix='C6E_NEGATIVE_') as tmp:
  for i,case in enumerate(cases):
   child=Path(tmp)/str(i);shutil.copytree(work,child)
   mutate(child,case)
   try:
    audit(child,code,write=False)
   except AssertionError as ex:
    ck(str(ex).startswith('AUDIT_C6E_'),'NOT_SEMANTIC_REJECTION_'+case+'_'+str(ex))
    out.append({'case':case,'rehashed':case in rehashed,'rejected':True,'reason':str(ex)[:170]})
   else:raise AssertionError('NEG_C6E_FALSE_PASS_'+case)
 ck(len(out)==26 and sum(v['rehashed'] for v in out)==8,'TOTAL_NEGATIVE_CASES')
 report={'status':'PASS_C6E_SEMANTIC_FALSIFICATIONS','count':len(out),'rehash_count':sum(v['rehashed'] for v in out),'cases':out}
 (work/'NEGATIVE_RESULT_C6E.json').write_text(j(report)+'\n')
 print(j({'status':report['status'],'count':report['count'],'rehashed':report['rehash_count']}),flush=True)
 return report

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
