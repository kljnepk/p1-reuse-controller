"""Semantic falsification of completed native-schema physical evidence."""
import argparse,hashlib,hmac,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_SCHEMA_C70 import audit_case,js,dg
CASES=['BINDING_REMOVED','PUBLIC_G1_RESEALED','PUBLIC_BUDGET_RESEALED','ORIGINAL_SOURCE_ID_RESEALED','ORIGINAL_COORD_RESEALED','CP_BYTES_RESEALED','CP_STAGE_RESEALED','REPLAY_PATCH_RESEALED','REPLAY_PREPARED_RESEALED','REPLAY_VERSION_RESEALED','REPLAY_SOURCE_RESEALED','SUBSET_UNCHANGED_FIELD','SUBSET_MASK_REMOVED','GRID_POINT_REMOVED','GRID_ACTUAL_FALSE','H_EMPTY','H_WRONG_COEFFICIENT','PROOF_UNIVERSAL_RESEALED','PROOF_EMPTY_SCOPE_RESEALED','PROOF_FALSE_ANCHOR','PARENT_CLASS_CHANGED','ORIGIN_LABEL_RESIGNED','WIRE_PREPARED_REHASHED','MISSING_EFFECT','DUPLICATE_EFFECT','OUTBOX_LABEL','OUTBOX_SOURCE','ACK_FALSE','DISPATCH_FALSE','FAULT_STATUS_FALSE','BOOT_SOURCE_FALSE','REPORT_EFFECTS_FALSE']
def rechain(c):
 prev='0'*64
 for r in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
  h=dg({'domain':r[1],'op':r[2],'payload':json.loads(r[3]),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,r[0]));prev=h

def alter(work,name):
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  if name=='BINDING_REMOVED':c.execute('DELETE FROM c70_binding')
  elif name.startswith('PUBLIC_'):
   p=work/'PUBLIC_CONTRACT.json';config=json.loads(p.read_text())
   if name=='PUBLIC_G1_RESEALED':config['schema']['g1']['value']+=1
   else:config['linear_coefficients']=[-1,1]
   p.write_text(js(config)+'\n');body=json.loads(c.execute('SELECT body FROM c70_binding').fetchone()[0]);body['contract']=config;c.execute('UPDATE c70_binding SET body=?,digest=?',(js(body),dg(body)));c.execute("UPDATE events SET payload=? WHERE op='70_SCHEMA_BOUND'",(js({'digest':dg(body)}),))
  elif name.startswith('ORIGINAL_'):
   body=json.loads(c.execute('SELECT body FROM c70_original').fetchone()[0])
   if name=='ORIGINAL_SOURCE_ID_RESEALED':body['id']='different/source'
   else:
    p=next(iter(body['coord']));body['coord'][p]={}
   c.execute('UPDATE c70_original SET body=?,digest=?',(js(body),dg(body)));c.execute("UPDATE events SET payload=? WHERE op='70_ORIGINAL_E1_SEALED'",(js({'id':body['id'],'digest':dg(body)}),))
  elif name.startswith('CP_'):
   row=c.execute('SELECT * FROM checkpoints ORDER BY stage DESC LIMIT 1').fetchone();cp=json.loads(row['details'])
   if name=='CP_BYTES_RESEALED':cp['body']['prepared'][next(iter(cp['body']['prepared']))]+=1
   else:cp['body']['stage']=1
   cp['digest']=dg(cp['body']);c.execute('UPDATE checkpoints SET details=? WHERE id=?',(js(cp),row['id']))
  elif name.startswith('REPLAY_'):
   row=c.execute('SELECT * FROM c70_replays ORDER BY rowid LIMIT 1').fetchone();r=json.loads(row['body'])
   if name=='REPLAY_PATCH_RESEALED':r['patch'][next(iter(r['patch']))]+=1
   elif name=='REPLAY_PREPARED_RESEALED':r['trial_state']['prepared'][next(iter(r['trial_state']['prepared']))]+=1
   elif name=='REPLAY_VERSION_RESEALED':r['versions_checked']['B']['version']=100
   else:r['source']='different/source';r['source_binding_sha']='0'*64
   c.execute('UPDATE c70_replays SET body=?,digest=? WHERE id=?',(js(r),dg(r),row['id']));c.execute('UPDATE l_subsets SET record=? WHERE paid_id=?',(js(r),row['id']))
   ev=next(e for e in c.execute("SELECT * FROM events WHERE op='70_REPLAY_PLANNED'") if json.loads(e['payload'])['id']==row['id']);body=json.loads(ev['payload']);body['record_sha']=dg(r);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(body),ev['seq']))
  elif name=='SUBSET_UNCHANGED_FIELD':
   row=c.execute('SELECT * FROM l_subsets LIMIT 1').fetchone();q=json.loads(row['coord']);path=json.loads((work/'SCENARIO.json').read_text())['auxiliary_field'];parts=path.split('.');q[parts[0]][parts[1]]=2;c.execute('UPDATE l_subsets SET coord=? WHERE paid_id=?',(js(q),row['paid_id']))
  elif name=='SUBSET_MASK_REMOVED':c.execute('DELETE FROM l_subsets WHERE rowid=(SELECT min(rowid) FROM l_subsets)')
  elif name=='GRID_POINT_REMOVED':c.execute('DELETE FROM u_checks WHERE rowid=(SELECT min(rowid) FROM u_checks)')
  elif name=='GRID_ACTUAL_FALSE':c.execute("UPDATE u_checks SET actual='WRONG' WHERE rowid=(SELECT min(rowid) FROM u_checks)")
  elif name=='H_EMPTY':c.execute("UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=2")
  elif name=='H_WRONG_COEFFICIENT':
   hs=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0]);hs[0]['terms'][0]['coefficient']+=1;c.execute("UPDATE family SET models=? WHERE domain='JOINT' AND revision=2",(js(hs),))
  elif name.startswith('PROOF_'):
   cert=c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY label LIMIT 1").fetchone();proof=json.loads(cert['proof'])
   if name=='PROOF_UNIVERSAL_RESEALED':proof['universal_equivalence_claim']=True
   elif name=='PROOF_EMPTY_SCOPE_RESEALED':
    box=json.loads(cert['box']);box[next(iter(box))]=[9999,9998];proof.update(box=box,points=0);c.execute('UPDATE certificates SET box=? WHERE id=?',(js(box),cert['id']))
   else:proof['anchor_sha']='0'*64
   c.execute('UPDATE certificates SET proof=? WHERE id=?',(js(proof),cert['id']));ev=next(e for e in c.execute("SELECT * FROM events WHERE op='CERTIFIED'") if json.loads(e['payload'])['id']==cert['id']);body=json.loads(ev['payload']);body['proof_sha']=dg(proof);c.execute('UPDATE events SET payload=? WHERE seq=?',(js(body),ev['seq']))
  elif name=='PARENT_CLASS_CHANGED':c.execute("UPDATE family SET models='[]' WHERE domain='PREP_A'")
  elif name in ('ORIGIN_LABEL_RESIGNED','WIRE_PREPARED_REHASHED'):
   p=sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite');p.row_factory=sqlite3.Row;r=p.execute('SELECT * FROM origins ORDER BY seq LIMIT 1').fetchone()
   if name=='ORIGIN_LABEL_RESIGNED':
    raw=json.loads(r['receipt']);raw['label']='DENY' if raw['label']=='ALLOW' else 'ALLOW';key=json.loads((work/'PRIVATE/TARGET.json').read_text())['key'];raw['signature']=hmac.new(key.encode(),js({k:v for k,v in raw.items() if k!='signature'}).encode(),hashlib.sha256).hexdigest();p.execute('UPDATE origins SET receipt=? WHERE id=?',(js(raw),r['id']))
   else:
    request=json.loads(r['request']);request['prepared'][next(iter(request['prepared']))]+=1;p.execute('UPDATE origins SET request=?,request_sha=? WHERE id=?',(js(request),dg(request),r['id']))
   p.commit();p.close()
  elif name in ('MISSING_EFFECT','DUPLICATE_EFFECT'):
   p=sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')
   if name=='MISSING_EFFECT':p.execute('DELETE FROM effects WHERE rowid=(SELECT min(rowid) FROM effects)')
   else:
    r=p.execute('SELECT * FROM effects LIMIT 1').fetchone();p.execute('INSERT INTO effects VALUES(?,?,?)',(r[0]+'/copy',r[1],r[2]))
   p.commit();p.close()
  elif name in ('OUTBOX_LABEL','OUTBOX_SOURCE'):
   row=c.execute('SELECT * FROM l_outbox LIMIT 1').fetchone();b=json.loads(row['payload']);b['label' if name=='OUTBOX_LABEL' else 'source_sha']='WRONG';c.execute('UPDATE l_outbox SET payload=? WHERE id=?',(js(b),row['id']))
  elif name=='ACK_FALSE':c.execute("UPDATE receiver SET receipt_sha='wrong'")
  elif name=='DISPATCH_FALSE':c.execute("UPDATE u_dispatch SET payload_sha='wrong'")
  elif name=='FAULT_STATUS_FALSE':
   p=work/'FAULT_EVIDENCE.json';b=json.loads(p.read_text());b[0]['returncode']=0;p.write_text(js(b)+'\n')
  elif name=='BOOT_SOURCE_FALSE':c.execute("UPDATE c70_boots SET source_sha='wrong'")
  elif name=='REPORT_EFFECTS_FALSE':
   p=work/'RUN_REPORT_C70.json';b=json.loads(p.read_text());b['retained_effects']=3;p.write_text(js(b)+'\n')
  else:raise ValueError(name)
  rechain(c);c.commit()
 finally:c.close()

def run(work,code):
 work=Path(work);code=Path(code);source=work/'NATIVE';audit_case(source,code);cases=[]
 with tempfile.TemporaryDirectory(prefix='C70_MUTANTS_') as tmp:
  for name in CASES:
   dst=Path(tmp)/name;shutil.copytree(source,dst);alter(dst,name)
   try:audit_case(dst,code)
   except AssertionError as e:
    assert str(e).startswith('AUDIT_C70_');cases.append({'case':name,'rejected':True,'resealed':name.endswith(('RESEALED','RESIGNED','REHASHED')),'reason':str(e)})
   else:raise RuntimeError('C70_MUTATION_ACCEPTED_'+name)
   finally:shutil.rmtree(dst)
 result={'status':'PASS_C70_SCHEMA_SEMANTIC_FALSIFICATIONS','count':len(cases),'resealed':sum(c['resealed'] for c in cases),'cases':cases};(work/'NEGATIVE_RESULT_SCHEMA_C70.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
