"""Mutate genuine measurements, including resealed semantic errors and omitted cost."""
import argparse,json,shutil,sqlite3,tempfile,hmac,hashlib,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C72 import audit,ck,read,js,dg

def sql(root,rel,statement,args=()):
 c=sqlite3.connect(root/rel);c.execute(statement,args);c.commit();c.close()
def edit(root,rel,fn):
 p=root/rel;v=read(p);fn(v);p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
def mutate_receipt(root,kind):
 rel='WORLD_0/P1/LIVE_TARGET/PHYSICAL.sqlite';c=sqlite3.connect(root/rel);c.row_factory=sqlite3.Row;r=c.execute('SELECT * FROM origins ORDER BY seq LIMIT 1').fetchone();v=json.loads(r['receipt']);v['label']='DENY' if v['label']=='ALLOW' else 'ALLOW'
 if kind=='reseal':
  key=read(root/'WORLD_0/P1/PRIVATE/TARGET.json')['key'];v['signature']=hmac.new(key.encode(),js({k:x for k,x in v.items() if k!='signature'}).encode(),hashlib.sha256).hexdigest();c.execute("UPDATE wire SET reply=? WHERE path='/origin' AND reply=?",(js(v),r['receipt']))
 c.execute('UPDATE origins SET receipt=? WHERE id=?',(js(v),r['id']));c.commit();c.close()
def negatives(work,code):
 work=Path(work);code=Path(code);expected=audit(work,code);ck(read(work/'AUDIT_RESULT_C72.json')==expected,'NEGATIVE_BASELINE');base='WORLD_0/P1/';phys=base+'LIVE_TARGET/PHYSICAL.sqlite';machine=base+'MACHINE.sqlite';report=base+'RUN_C72.json'
 cases=[
 ('OMITTED_TARGET_COST',lambda r:edit(r,'AUDIT_RESULT_C72.json',lambda v:v['totals']['P1'].__setitem__('target_origins',1))),
 ('OMITTED_CANARY_MODE',lambda r:edit(r,'AUDIT_RESULT_C72.json',lambda v:v['rows'][0]['origin_modes']['TARGET'].pop('GUARD_CANARY',None))),
 ('FALSE_COMPLETED_COUNT',lambda r:edit(r,report,lambda v:v.__setitem__('submitted_requests',23))),
 ('UNREPORTED_CLIENT_FAILURE',lambda r:edit(r,report,lambda v:v['runs'][-1].__setitem__('returncode',1))),
 ('FALSE_CPU_TOTAL',lambda r:edit(r,report,lambda v:v.__setitem__('client_cpu_seconds',0))),
 ('FALSE_WALL_TOTAL',lambda r:edit(r,report,lambda v:v.__setitem__('total_wall_seconds',0))),
 ('STREAM_DIGEST_CHANGED',lambda r:edit(r,report,lambda v:v.__setitem__('request_stream_sha256','0'*64))),
 ('ENGINE_DIGEST_CHANGED',lambda r:edit(r,report,lambda v:v.__setitem__('engine_sha256','0'*64))),
 ('INPUT_CHANGED',lambda r:edit(r,base+'INPUTS/0.json',lambda v:v.__setitem__('id','replacement'))),
 ('PUBLIC_LANGUAGE_CHANGED',lambda r:edit(r,base+'PUBLIC_CONTRACT.json',lambda v:v.__setitem__('max_linear_terms',1))),
 ('PRIVATE_RULE_CHANGED',lambda r:edit(r,base+'PRIVATE/TARGET.json',lambda v:v['policy'].__setitem__('threshold',-999))),
 ('ORIGIN_RECEIPT_CHANGED',lambda r:mutate_receipt(r,'raw')),
 ('ORIGIN_FALSE_LABEL_RESEALED',lambda r:mutate_receipt(r,'reseal')),
 ('ORIGIN_COST_ERASED',lambda r:sql(r,phys,"DELETE FROM origins WHERE seq=(SELECT min(seq) FROM origins)")),
 ('WIRE_COST_ERASED',lambda r:sql(r,phys,"DELETE FROM wire WHERE seq=(SELECT min(seq) FROM wire WHERE path='/origin')")),
 ('FAILED_CALL_COST_INSERTED',lambda r:sql(r,phys,"INSERT INTO wire(path,body,status,reply) VALUES('/origin','{}',409,'{}')")),
 ('PAID_COST_ERASED',lambda r:sql(r,machine,"DELETE FROM paid WHERE id=(SELECT id FROM paid WHERE domain='JOINT' LIMIT 1)")),
 ('FALSE_PAID_DIGEST',lambda r:sql(r,machine,"UPDATE paid SET receipt_sha='0' WHERE domain='JOINT'")),
 ('EVENT_CHAIN_BROKEN',lambda r:sql(r,machine,"UPDATE events SET digest='0' WHERE seq=1")),
 ('INBOX_REQUEST_CHANGED',lambda r:sql(r,machine,"UPDATE l_inbox SET coord='{}' WHERE id='request/0'")),
 ('FALSE_FINISHED_REQUEST',lambda r:sql(r,machine,"UPDATE l_inbox SET state='NEW' WHERE id='request/0'")),
 ('EXACT_HIT_WRONG_SOURCE',lambda r:sql(r,'WORLD_0/EXACT/BASELINE.sqlite',"UPDATE requests SET source='request/0' WHERE mode='EXACT_HIT'")),
 ('EXACT_HIT_WRONG_GENERATION',lambda r:sql(r,'WORLD_0/EXACT/BASELINE.sqlite',"UPDATE requests SET generation='{}' WHERE mode='EXACT_HIT'")),
 ('BASELINE_WRONG_LABEL',lambda r:sql(r,'WORLD_0/FULL/BASELINE.sqlite',"UPDATE requests SET label='UNKNOWN' WHERE id='request/0'")),
 ('WRONG_RETURN_SUMMARY',lambda r:edit(r,'AUDIT_RESULT_C72.json',lambda v:v['totals']['P1'].__setitem__('wrong_returned_labels',-1))),
 ('FALSE_EXTERNAL_BENCHMARK',lambda r:edit(r,'CHALLENGE_C72.json',lambda v:v.__setitem__('external_private_benchmark',True))),
 ]
 passed=[]
 for name,fn in cases:
  with tempfile.TemporaryDirectory(prefix='C72_NEG_',dir=work.parent) as d:
   target=Path(d)/'MEASUREMENT';shutil.copytree(work,target);fn(target)
   try:ck(audit(target,code)==read(target/'AUDIT_RESULT_C72.json'),'SUMMARY_RECOMPUTATION')
   except AssertionError as e:
    ck(str(e).startswith('AUDIT_C72_'),'EXPECTED_AUDIT_REFUSAL');passed.append({'name':name,'rejection':str(e)})
   else:raise AssertionError('UNEXPECTED_ACCEPT_'+name)
 result={'status':'PASS_C72_MEASUREMENT_FALSIFICATIONS','count':len(passed),'resealed_false_physical_label':1,'cases':passed};(work/'NEGATIVE_RESULT_C72.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();negatives(a.work,a.code)
