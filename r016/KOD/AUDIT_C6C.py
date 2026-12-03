"""Independent C6C offline audit. No import of RUN, CORE or SQL service.
C6B graph archive is verified separately and remains immutable.
"""
import argparse,hashlib,hmac,itertools,json,sqlite3
from pathlib import Path

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(o):return sha(js(o).encode())
def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6C_'+msg)
def independent(q):return 'ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
def pred(h,q):return 'ALLOW' if q['stock']-q['reserved']-q['requested']-h['a']*q['locked']>=h['t'] else 'DENY'
def candidate(obs):
 return [{'id':f'linear_{a}_{t}','a':a,'t':t} for a in (0,1,2) for t in range(-4,5) if all(pred({'a':a,'t':t},q)==y for q,y in obs)]
def domain():
 for s,r,l,n in itertools.product(range(10,17),range(1,5),range(9),range(4,10)):
  if s>=r+l:yield {'stock':s,'reserved':r,'locked':l,'requested':n}
def choose(models,seen):
 got={tuple(q[k] for k in ('stock','reserved','locked','requested')) for q,y in seen};out=[]
 for q in domain():
  if tuple(q[k] for k in ('stock','reserved','locked','requested')) in got:continue
  a=sum(pred(h,q)=='ALLOW' for h in models);b=len(models)-a
  if a>0 and b>0:out.append(((-min(a,b),-a*b,tuple(q[k] for k in ('stock','reserved','locked','requested'))),q))
 return min(out)[1] if out else None

def audit(work,code):
 work=Path(work);code=Path(code)
 cx=sqlite3.connect(work/'P1_TRANSFER.sqlite');cx.row_factory=sqlite3.Row
 sx=sqlite3.connect(work/'PHYSICAL_SQL.sqlite');sx.row_factory=sqlite3.Row
 dx=sqlite3.connect(work/'DIAGNOSTIC_RECEIVER.sqlite')
 try:
  for db in (cx,sx,dx):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  q=cx.execute('SELECT * FROM events ORDER BY seq').fetchall();ck(len(q)>=26,'EVENT_COUNT')
  prev='0'*64
  for e in q:
   payload=json.loads(e['payload']);ck(e['prev']==prev and e['sha']==dg({'op':e['op'],'payload':payload,'prev':prev}),'EVENT_CHAIN')
   prev=e['sha']
  ops=[e['op'] for e in q]
  ck(ops.index('DIAGNOSTIC_WRONG_CONSUMED')<next(i for i,e in enumerate(q) if e['op']=='PHYSICAL_ORIGIN' and json.loads(e['payload'])['id']=='SQL:E2'),'WRONG_BEFORE_E2')
  w=cx.execute('SELECT * FROM wrong').fetchall();ck(len(w)==1 and w[0]['consumer']=='ALLOW' and w[0]['actual']=='DENY' and w[0]['deliverable']==0,'DIAGNOSTIC_DELTA')
  ck(dx.execute('SELECT consumed_label,production FROM effects').fetchall()==[('ALLOW',0)],'DIAG_PHYSICAL_CONSUMPTION')
  key=json.loads((work/'SQL_EXPIRED_KEY.json').read_text());ready=json.loads((work/'SQL_READY.json').read_text())
  ck(key['epoch']==ready['epoch'],'KEY_SCOPE')
  ck(sha(bytes.fromhex(key['expired_key_hex']))==ready['epoch'],'EPOCH_KEY_BIND')
  origins=list(cx.execute('SELECT * FROM origin ORDER BY rowid'))
  sqlrows=list(sx.execute('SELECT * FROM origin_calls ORDER BY id'))
  ck(len(origins)==len(sqlrows)==11,'PHYSICAL_SQL_COUNT')
  trace=[json.loads(x) for x in (work/'HTTP_SQL.jsonl').read_text().splitlines()]
  ck(len(trace)==31 and len([x for x in trace if x['endpoint']=='/origin'])==11,'WIRE_TRACES')
  phys=[]
  for i,(r,s) in enumerate(zip(origins,sqlrows)):
   coord=json.loads(r['q']);ck(type(coord) is dict and set(coord)=={'stock','reserved','locked','requested'} and all(type(v) is int for v in coord.values()),'ORIGIN_Q_SCHEMA');got=independent(coord);receipt=json.loads(r['receipt'])
   ck(got==r['label']==s['decision']==receipt['label'],'SQL_DECISION_'+str(i))
   ck(r['id']==s['request_id']==receipt['request_id'] and all(coord[k]==s[k] for k in coord),'SQL_COORDINATES')
   ck(r['epoch']==receipt['epoch']==ready['epoch'],'EPOCH_RECEIPT')
   body={k:receipt[k] for k in ('label','request_id','sql_row_id','prepared_sha','epoch')}
   ck(receipt['sql_row_id']==s['id'] and receipt['prepared_sha']==s['prepared_sha'],'SQL_ROW_BIND')
   mac=hmac.new(bytes.fromhex(key['expired_key_hex']),js(body).encode(),hashlib.sha256).hexdigest()
   ck(receipt['mac']==mac and dg(receipt)==r['receipt_sha'],'MAC_RECEIPT')
   actuals=[t for t in trace if t['endpoint']=='/origin' and t['request']['id']==r['id']]
   ck(len(actuals)==1 and actuals[0]['response']==receipt,'HTTP_RECEIPT_PROVENANCE')
   ck(actuals[0]['request']['q']==coord,'HTTP_INPUT_BIND')
   prep={k:coord[k] for k in ('stock','reserved','locked')}
   ck(actuals[0]['request']['prepared']==prep and actuals[0]['request']['prepared_sha']==dg(prep),'DUAL_PREPARED_ORIGIN')
   phys.append((coord,r['label'],r['id']))
  cp3=next(t for t in trace if t['endpoint']=='/origin' and t['request']['id']=='SQL:CP3:PAID')
  cp2=next(t for t in trace if t['endpoint']=='/origin' and t['request']['id']=='SQL:CP2:PAID')
  ck(not any(t['request']['id']=='SQL:CP3:PAID' and t['endpoint']!='/origin' for t in trace),'CP3_SUFFIX_ONLY')
  ck(not any(t['request']['id']=='SQL:CP2:PAID' and t['endpoint']=='/normalize' for t in trace),'CP2_NO_EARLIER_STAGE')
  ck(len([t for t in trace if t['request']['id']=='SQL:CP2:PAID' and t['endpoint']=='/prepare'])==1,'CP2_REPREPARED')
  ck(cp3['request']['q']['requested']==9 and cp2['request']['q']['locked']==5,'CP_REAL_CHANGES')
  cp=list(cx.execute('SELECT * FROM checkpoints'))
  ck(len(cp)==2 and {r['stage'] for r in cp}=={2,3},'CP_SOURCES')
  ck(next(r for r in cp if r['stage']==3)['state_sha']==dg({'stock':14,'reserved':3,'locked':1}),'CP3_SOURCE_PREPARED')
  obs=[(coord,label) for coord,label,id in phys if id in ('SQL:E1','SQL:E2','SQL:CP3:PAID','SQL:CP2:PAID')]
  ck(len(obs)==4,'SEED_OBSERVATIONS')
  f=list(cx.execute('SELECT * FROM family ORDER BY revision'));ck(len(f)==2 and [r['revision'] for r in f]==[1,2],'FAMILY_LINEAGE')
  for n in range(3):
   cands=candidate(obs);p=choose(cands,obs);ck(p is not None,'ADAPTIVE_MISSING_'+str(n))
   got=next(r for r in phys if r[2]==('SQL:DISPUTE' if n==2 else 'SQL:PROBE:'+str(n)))
   ck(got[0]==p,'ADAPTIVE_QUERY_MATCH_'+str(n));obs.append((got[0],got[1]))
   if n==1:ck(json.loads(f[0]['models'])==candidate(obs) and len(candidate(obs))==2,'REV1_H_TWO')
   if n==2:ck(json.loads(f[1]['models'])==candidate(obs) and len(candidate(obs))==1,'REV2_H_ONE')
  ck(f[0]['status']=='OFF' and f[1]['status']=='ACTIVE' and f[1]['parent']==1,'REVISION_CAS')
  ck(json.loads(f[1]['source_refs'])==['SQL:DISPUTE','SQL:VALIDATE:0','SQL:VALIDATE:1'],'PAID_VALIDATION_LINEAGE')
  revision2_seq=next(e['seq'] for e in q if e['op']=='REV2_NEW_FAMILY_AND_CANCEL_OLD')
  for i in range(2):
   rr=next(e for e in q if e['op']=='PHYSICAL_ORIGIN' and json.loads(e['payload'])['id']=='SQL:VALIDATE:'+str(i))
   ck(rr['seq']<revision2_seq,'VALIDATION_BEFORE_ACTIVATION')
  ck(json.loads(f[1]['models'])[0]['id']=='linear_1_0','FAMILY_TRUE_MODEL')
  service_sha=sha((code/'SERVICE_SQL_C6C.py').read_bytes())
  certs=list(cx.execute('SELECT * FROM certificates'));ck(len(certs)==4,'CERT_COUNT')
  examined=0
  for ct in certs:
   proof=json.loads(ct['proof']);box=json.loads(ct['box']);label=ct['label']
   ck(proof['code_sha']==service_sha and proof['epoch']==ready['epoch'] and proof['revision']==ct['revision'] and proof['label']==label and proof['box']==box,'CERT_BIND')
   points=[p for p in domain() if all(box[k][0]<=p[k]<=box[k][1] for k in box)]
   ck(len(points)>0,'CERT_EMPTY')
   models=json.loads(f[ct['revision']-1]['models'])
   ck(all(independent(p)==label and len({pred(h,p) for h in models})==1 and pred(models[0],p)==label for p in points),'CERT_ALL_POINTS')
   if label=='ALLOW':bound=box['stock'][0]-box['reserved'][1]-box['locked'][1]-box['requested'][1];ck(bound>=0,'ALLOW_BOUND')
   else:bound=box['stock'][1]-box['reserved'][0]-box['locked'][0]-box['requested'][0];ck(bound<0,'DENY_BOUND')
   ck(proof['bound']==bound and ct['status']==('REVOKED' if ct['revision']==1 else 'ACTIVE'),'CERT_FINAL_STATUS')
   examined+=len(points)
  issues=list(cx.execute('SELECT * FROM issues'));ck({r['id'] for r in issues}=={'SQL:ALLOW_R1','SQL:OLD_PENDING','SQL:DENY_R2'},'ISSUES_SET')
  ck({r['id']:r['status'] for r in issues}=={'SQL:ALLOW_R1':'ACKED','SQL:OLD_PENDING':'CANCELLED','SQL:DENY_R2':'ACKED'},'ISSUE_FINAL_STATUS')
  deliveries=list(cx.execute('SELECT * FROM receiver'));ck(len(deliveries)==2,'DELIVERY_COUNT')
  issued={r['id']:r for r in issues}
  for r in deliveries:
   i=issued[r['id']];coord=json.loads(i['q']);label=i['label']
   ck(label==r['label']==independent(coord),'DELIVERY_ORIGIN_RECOMPUTE')
   ck(r['receipt_sha']==dg({'id':r['id'],'label':label,'q':coord,'revision':i['revision'],'cert':i['cert']}),'DELIVERY_PROVENANCE')
   ev=next(e['seq'] for e in q if e['op']=='ISSUE_PENDING' and json.loads(e['payload'])['id']==r['id'])
   ack=next(e['seq'] for e in q if e['op']=='DURABLE_ACK' and json.loads(e['payload'])['id']==r['id'])
   post=next(e['seq'] for e in q if e['op']=='PHYSICAL_ORIGIN' and json.loads(e['payload'])['id']=='SQL:POST:'+r['id'])
   ck(ev<ack<post,'ISSUE_ACK_POST_ORDER')
   ck(not any(e['seq']<ev and e['op']=='PHYSICAL_ORIGIN' and json.loads(e['payload'])['q']==coord for e in q),'ISSUE_SEMANTIC_NEW')
  ck('EXPECTED_STALE_DENIAL' in ops,'STALE_FENCE_CHECK')
  ck(next(e['seq'] for e in q if e['op']=='REV1_2H_PUBLISHED')<next(e['seq'] for e in q if e['op']=='REV2_NEW_FAMILY_AND_CANCEL_OLD'),'REVISION_CHRONOLOGY')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6C','domain':'INVENTORY_SQL','parent_domain':'GRAPH_MAX_FLOW_C6B_PINNED_NOT_REEXECUTED',
    'physical_sql_origins':len(phys),'sql_prepare_stage_traces':len(trace),'checked_certificate_points':examined,
    'family_sizes':[2,1],'wrong_consumed_before_e2':True,'physical_cp2_cp3':True,
    'certified_new_effects':len(deliveries),'post_issue_matches':2,'trust_limit':'LOCAL_SQL_SOURCE_PINNED_PROOFS'}
  (work/'AUDIT_RESULT_C6C.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
  print(js(result),flush=True);return result
 finally:
  cx.close();sx.close();dx.close()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
 x=a.parse_args();audit(x.work,x.code)
