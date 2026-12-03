"""Semantic tamper/falsification suite on detached copies of C6I. Any exception
other than an AUDIT_C6I_* refusal is a test infrastructure STOP, not PASS.
"""
from __future__ import annotations
import argparse,hashlib,hmac,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6I import audit,js,dg

def change(c,table,col,where,new):
 old=c.execute(f'SELECT {col} FROM {table} WHERE {where}').fetchone()
 if old is None or old[0]==new:raise AssertionError('NEG_C6I_MUTATION_NO_EFFECT_'+table+'_'+col)
 c.execute(f'UPDATE {table} SET {col}=? WHERE {where}',(new,))
 if c.execute('SELECT changes()').fetchone()[0]!=1:raise AssertionError('NEG_C6I_MUTATION_NOT_ONE_ROW')

def rechain(c):
 prev='0'*64
 for seq,d,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  h=dg({'domain':d,'op':op,'payload':json.loads(payload),'prev':prev})
  c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,seq));prev=h

def patch_jsonl(path,fun):
 p=Path(path);rows=[json.loads(t) for t in p.read_text().splitlines()]
 changed=sum(bool(fun(r)) for r in rows)
 if changed!=1:raise AssertionError('NEG_C6I_EXPECT_ONE_RAW_PATCH_'+str(changed))
 p.write_text('\n'.join(js(r) for r in rows)+'\n')

def mutate(c,w,name):
 if name=='INCIDENT_OLD_LABEL':change(c,'i_incident','old_label',"id='C6I:INCIDENT:1'",'DENY')
 elif name=='INCIDENT_POST_ID':change(c,'i_incident','post_paid_id',"id='C6I:INCIDENT:1'",'C6I:PH1:E1')
 elif name=='INCIDENT_CONTROL_SHA':change(c,'i_incident','admin_receipt_sha',"id='C6I:INCIDENT:1'",'0'*64)
 elif name=='INCIDENT_QUARANTINE_COUNT':change(c,'i_incident','quarantine_cancelled',"id='C6I:INCIDENT:1'",0)
 elif name=='OLD_ACK_REVOKE':change(c,'issues','status',"id='C6I:OLD:ACKED'",'CANCELLED')
 elif name=='PENDING_REOPEN':change(c,'issues','status',"id='C6I:OLD:PENDING'",'ACKED')
 elif name=='PENDING_GHOST_RECEIVER':
  c.execute('INSERT INTO receiver VALUES(?,?,?,?)',('C6I:OLD:PENDING','JOINT','ALLOW','f'*64))
 elif name=='JOIN_PHASE_POST':
  def f(r):
   if r['id']=='C6I:LATE:POST':r['join_receipt']['phase']=0;return True
   return False
  patch_jsonl(w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl',f)
 elif name=='JOIN_SQL_POST_LABEL':
  z=sqlite3.connect(w/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');z.execute('UPDATE physical SET label=? WHERE request_id=?',('ALLOW','C6I:LATE:POST'));z.commit();z.close()
 elif name=='JOIN_SIGNED_RESEAL':
  key=bytes.fromhex(json.loads((w/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text())['expired_key_hex'])
  def f(r):
   if r['id']!='C6I:LATE:POST':return False
   v=r['join_receipt'];v['label']='ALLOW'
   body={k:x for k,x in v.items() if k!='mac'}
   v['mac']=hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
   r['label']='ALLOW';return True
  patch_jsonl(w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl',f)
 elif name=='SQL_SIGNED_RESEAL':
  key=bytes.fromhex(json.loads((w/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  def f(r):
   if r['id']!='JOIN-S:C6I:LATE:POST':return False
   v=r['origin_receipt'];v['label']='DENY' if v['label']=='ALLOW' else 'ALLOW'
   body={k:x for k,x in v.items() if k!='mac'}
   v['mac']=hmac.new(key,js(body).encode(),hashlib.sha256).hexdigest()
   r['label']=v['label'];return True
  patch_jsonl(w/'LIVE_SQL/SQL_RECORDS.jsonl',f)
 elif name=='GRAPH_FLOW_WITNESS':
  def f(r):
   if r['id']!='JOIN-G:C6I:LATE:POST':return False
   r['origin_receipt']['max_flow']+=1;return True
  patch_jsonl(w/'LIVE_GRAPH/GRAPH_RECORDS.jsonl',f)
 elif name=='FAMILY_REV2_MODEL_REHASH':
  row=c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()
  m=json.loads(row[0]);m[0]['threshold']+=1
  change(c,'family','models',"domain='JOINT' AND revision=2",js(m))
  for seq,payload in c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='FAMILY_PUBLISHED'"):
   v=json.loads(payload)
   if v['rev']==2:
    v['models_sha']=dg(m)
    c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),seq))
  rechain(c)
 elif name=='PROOF_PHASE':
  row=c.execute("SELECT proof FROM certificates WHERE id='C6D:JOINT:3:ALLOW'").fetchone()
  pf=json.loads(row[0]);pf['phase']=0
  change(c,'certificates','proof',"id='C6D:JOINT:3:ALLOW'",js(pf))
 elif name=='PROOF_CONTROL_REHASH':
  row=c.execute("SELECT proof FROM certificates WHERE id='C6D:JOINT:3:ALLOW'").fetchone()
  pf=json.loads(row[0]);pf['phase_control_sha']='f'*64
  change(c,'certificates','proof',"id='C6D:JOINT:3:ALLOW'",js(pf))
  for seq,payload in c.execute('SELECT seq,payload FROM events WHERE domain=? AND op=?',('JOINT','CERTIFIED')):
   v=json.loads(payload)
   if v.get('id')=='C6D:JOINT:3:ALLOW':v['proof_sha']=dg(pf);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),seq))
  rechain(c)
 elif name=='PROOF_ANCHOR':change(c,'certificates','source',"id='C6D:JOINT:3:DENY'",'C6I:REPAIR:G')
 elif name=='PROOF_CROSS_PARENT':
  row=c.execute("SELECT proof FROM certificates WHERE id='C6D:JOINT:3:DENY'").fetchone()
  pf=json.loads(row[0]);pf['parent_bindings'][0]['source']='NOT_PHYSICAL'
  change(c,'certificates','proof',"id='C6D:JOINT:3:DENY'",js(pf))
 elif name=='YCHILD_SOURCE':change(c,'i_routes','source_id',"id='C6I:NEW:DENY'",'C6I:E1')
 elif name=='YCHILD_REHASHED_RECEIVER':
  rid='C6I:NEW:ALLOW'
  r=c.execute('SELECT revision,epoch,coord,certificate FROM issues WHERE id=?',(rid,)).fetchone()
  receipt=dg({'id':rid,'domain':'JOINT','revision':r[0],'epoch':r[1],'coord':json.loads(r[2]),'label':'DENY','cert':r[3]})
  change(c,'receiver','label',"id='C6I:NEW:ALLOW'",'DENY')
  change(c,'receiver','receipt_sha',"id='C6I:NEW:ALLOW'",receipt)
  change(c,'i_routes','receiver_sha',"id='C6I:NEW:ALLOW'",receipt)
 elif name=='POSTCHECK_LABEL':
  row=c.execute("SELECT * FROM paid WHERE id='C6I:NEW:ALLOW:POST'").fetchone()
  change(c,'paid','label',"id='C6I:NEW:ALLOW:POST'",'DENY')
 elif name=='PREDETECTION_RECHAIN':
  seq,payload=c.execute('SELECT seq,payload FROM events WHERE op=?',('C6I_PREDETECTION_FENCE_DENIED',)).fetchone()
  v=json.loads(payload);v['receiver_unchanged']=False
  c.execute('UPDATE events SET payload=? WHERE seq=?',(js(v),seq));rechain(c)
 elif name=='INCIDENT_CHRONOLOGY_RECHAIN':
  # Swap two event positions without leaving an invalid SHA chain.
  x=c.execute("SELECT seq FROM events WHERE op='C6I_ADMIN_POLICY_SHIFT'").fetchone()[0]
  y=c.execute("SELECT seq FROM events WHERE op='C6I_LATE_POST_MISMATCH'").fetchone()[0]
  c.execute('UPDATE events SET seq=-1 WHERE seq=?',(x,));c.execute('UPDATE events SET seq=? WHERE seq=?',(x,y));c.execute('UPDATE events SET seq=? WHERE seq=-1',(y,));rechain(c)
 elif name=='GRAPH_PARENT_REVOKED_SCOPED':
  change(c,'i_checks','record',"id='UNRELATED_PARENT'",js({'GRAPH':0,'SQL':2}))
 elif name=='FALLBACK_LABEL':change(c,'paid','label',"id='C6I:FALLBACK:PAID'",'ALLOW')
 elif name=='SIGNED_ADMIN_CONTROL':
  def f(r):
   if r['op']!='/control/flip':return False
   r['response']['mac']='0'*64;return True
  patch_jsonl(w/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl',f)
 elif name=='JOIN_RAW_PARENT_COORD':
  def f(r):
   if r['id']!='C6I:LATE:POST':return False
   r['graph_receipt']['coord']['credit']+=1;return True
  patch_jsonl(w/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl',f)
 else:raise AssertionError('NEG_C6I_UNKNOWN_CASE_'+name)

NAMES=['INCIDENT_OLD_LABEL','INCIDENT_POST_ID','INCIDENT_CONTROL_SHA','INCIDENT_QUARANTINE_COUNT',
 'OLD_ACK_REVOKE','PENDING_REOPEN','PENDING_GHOST_RECEIVER','JOIN_PHASE_POST',
 'JOIN_SQL_POST_LABEL','JOIN_SIGNED_RESEAL','SQL_SIGNED_RESEAL','GRAPH_FLOW_WITNESS',
 'FAMILY_REV2_MODEL_REHASH','PROOF_PHASE','PROOF_CONTROL_REHASH','PROOF_ANCHOR',
 'PROOF_CROSS_PARENT','YCHILD_SOURCE','YCHILD_REHASHED_RECEIVER','POSTCHECK_LABEL',
 'PREDETECTION_RECHAIN','INCIDENT_CHRONOLOGY_RECHAIN','GRAPH_PARENT_REVOKED_SCOPED',
 'FALLBACK_LABEL','SIGNED_ADMIN_CONTROL','JOIN_RAW_PARENT_COORD']
REHASHED={'JOIN_SIGNED_RESEAL','SQL_SIGNED_RESEAL','FAMILY_REV2_MODEL_REHASH','PROOF_CONTROL_REHASH',
          'YCHILD_REHASHED_RECEIVER','PREDETECTION_RECHAIN','INCIDENT_CHRONOLOGY_RECHAIN'}

def run(work,code):
 work=Path(work);code=Path(code);audit(work,code,deep=True);result=[]
 with tempfile.TemporaryDirectory(prefix='C6I_FALSIFICATIONS_') as tmp:
  for i,name in enumerate(NAMES):
   candidate=Path(tmp)/str(i);shutil.copytree(work,candidate)
   before={p.relative_to(candidate):hashlib.sha256(p.read_bytes()).hexdigest() for p in candidate.rglob('*') if p.is_file()}
   con=sqlite3.connect(candidate/'UNIFIED_C6I.sqlite')
   try:mutate(con,candidate,name);con.commit()
   finally:con.close()
   after={p.relative_to(candidate):hashlib.sha256(p.read_bytes()).hexdigest() for p in candidate.rglob('*') if p.is_file()}
   if before==after:raise AssertionError('NEG_C6I_NOOP_'+name)
   try:audit(candidate,code,deep=False)
   except AssertionError as exc:
    if not str(exc).startswith('AUDIT_C6I_'):raise
    result.append({'case':name,'rejected':True,'reason':str(exc),'rehashed':name in REHASHED})
   else:raise AssertionError('NEG_C6I_FALSE_PASS_'+name)
 summary={'status':'PASS_C6I_SEMANTIC_FALSIFICATIONS','count':len(result),'rehashed':sum(bool(x['rehashed']) for x in result),'cases':result}
 (work/'NEGATIVE_RESULT_C6I.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
 print(js({'status':summary['status'],'count':summary['count'],'rehashed':summary['rehashed']}),flush=True)
 return summary

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();run(a.work,a.code)
