"""C6D: same executable kernel controls two freshly running physical origins.
The graph is original frozen R062A flow pipeline; SQL has an actual SQLite
transaction. Both adapters perform CP, physical origins, finite scoped proofs.
No state is imported into new authority from parent except byte-pinned source.
"""
from __future__ import annotations
import argparse,json,hashlib,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import Kernel,js,dg,sha,require,event
from ADAPTERS_C6D import Graph,SQL

def pick(adapter,k,box,exclude=None):
 exclude=exclude or set()
 for q in adapter.box_points(box):
  if adapter.contains(q,box) and js(q) not in exclude and not k.c.execute('SELECT 1 FROM paid WHERE domain=? AND coord=?',(adapter.domain,js(q))).fetchone():return q
 raise AssertionError('RUN_C6D_NO_NOVEL_POINT_'+adapter.domain)

def exercise(k,adapter,work):
 d=adapter.domain;k.epoch(d,adapter.epoch,adapter.source_sha)
 src=[];observations=[]
 y1=k.paid(adapter,d+':E1',adapter.e1);src.append(d+':E1');observations.append((adapter.e1,y1))
 # Diagnostic wrong is a REAL separate durable side effect, before physical E2.
 diagnostic=sqlite3.connect(work/(d+'_WRONG.sqlite'));diagnostic.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,consumed_label TEXT,production INT)')
 diagnostic.execute('INSERT INTO effects VALUES(?,?,?)',(d+':WRONG',y1,0));diagnostic.commit();diagnostic.close()
 k.consume_wrong(d,y1)
 y2=k.paid(adapter,d+':E2',adapter.e2);src.append(d+':E2');observations.append((adapter.e2,y2))
 require(y1=='ALLOW' and y2=='DENY','EXPECTED_CAUSAL_DIFFERENCE_'+d)
 k.diagnostic(d,y1,y2)
 for detail in adapter.cp_source():
  k.checkpoint(d,d+':CP'+str(detail['stage']),detail['source'],detail['stage'],adapter.epoch,detail)
 if d=='GRAPH':
  cp3={**adapter.e1,'amount':30};cp2={**adapter.e1,'credit':23}
 else:
  cp3={**adapter.e1,'requested':9};cp2={**adapter.e1,'locked':5}
 for stage,q in ((3,cp3),(2,cp2)):
  rid=d+':CP'+str(stage)+':PAID';y=k.paid(adapter,rid,q,'CP'+str(stage),d+':E1')
  observations.append((q,y));src.append(rid)
 models=adapter.fit(adapter.initial(),observations)
 sizes=[len(adapter.initial()),len(models)]
 for i in range(10):
  if len(models)<=2:break
  q=adapter.select(models,observations);require(q is not None,'NO_DISCRIMINATOR_'+d)
  rid=d+':PROBE:'+str(i);y=k.paid(adapter,rid,q,'ADAPTIVE');src.append(rid)
  observations.append((q,y));models=adapter.fit(models,observations);sizes.append(len(models))
 require(len(models)==2,'NEED_TWO_LIVE_H_'+d+'_'+str(sizes))
 # Two paid physical anchors are mandatory: an H vote is never a certificate.
 for label,box in [('ALLOW',adapter.allow),('DENY',adapter.deny)]:
  q=pick(adapter,k,box);rid=d+':ANCHOR:'+label;y=k.paid(adapter,rid,q,'CERT_SOURCE')
  require(y==label,'CERT_PHYSICAL_ANCHOR_'+d)
  observations.append((q,y));src.append(rid);models=adapter.fit(models,observations)
 require(len(models)==2,'ANCHOR_MUST_KEEP_BOTH_'+d)
 k.publish(adapter,1,models,src)
 ca=k.certify(adapter,1,adapter.allow,'ALLOW',d+':ANCHOR:ALLOW')
 cd=k.certify(adapter,1,adapter.deny,'DENY',d+':ANCHOR:DENY')
 qa=pick(adapter,k,adapter.allow);qold=pick(adapter,k,adapter.deny)
 k.issue(adapter,d+':EARLY_ALLOW',qa,1,ca);require(k.deliver(d+':EARLY_ALLOW')=='CREATED','ACK_EARLY')
 require(k.deliver(d+':EARLY_ALLOW')=='RECONCILED','ACK_IDEMPOTENT')
 k.issue(adapter,d+':OLD_PENDING',qold,1,cd)
 k.post(adapter,d+':EARLY_ALLOW')
 # One new PAID physical observation resolves the previously live disagreement.
 q=adapter.select(models,observations);require(q is not None and adapter.consensus(models,q) is None,'NO_DISPUTE_'+d)
 rid=d+':DISPUTE';y=k.paid(adapter,rid,q,'DISPUTE');src.append(rid);observations.append((q,y))
 winner=adapter.fit(models,observations);require(len(winner)==1,'DISPUTE_NOT_UNIQUE_'+d)
 for label in ('ALLOW','DENY'):
  q=next((q for q in adapter.domain_points() if adapter.predict(winner[0],q)==label
     and not k.c.execute('SELECT 1 FROM paid WHERE domain=? AND coord=?',(d,js(q))).fetchone()),None)
  require(q is not None,'VALIDATE_NO_POINT_'+d)
  v=d+':VALIDATE:'+label;actual=k.paid(adapter,v,q,'VALIDATE');require(actual==label,'VALIDATE_FALSE_'+d)
  src.append(v);observations.append((q,actual))
 k.publish(adapter,2,winner,src,parent=1)
 require(k.c.execute('SELECT status FROM issues WHERE id=?',(d+':OLD_PENDING',)).fetchone()[0]=='CANCELLED','CANCEL_OLD')
 require(k.c.execute('SELECT status FROM certificates WHERE id=?',(ca,)).fetchone()[0]=='REVOKED','REVOKE_OLD')
 # Stale issue remains denied even though same source proof was valid earlier.
 try:k.issue(adapter,d+':STALE',qa,1,ca)
 except AssertionError as ex:require(str(ex).startswith('KERNEL_C6D_'),'UNEXPECTED_STALE_FAILURE')
 else:raise AssertionError('RUN_C6D_STALE_REOPEN')
 ca2=k.certify(adapter,2,adapter.allow,'ALLOW',d+':ANCHOR:ALLOW')
 cd2=k.certify(adapter,2,adapter.deny,'DENY',d+':ANCHOR:DENY')
 qb=pick(adapter,k,adapter.deny,exclude={js(qold)})
 k.issue(adapter,d+':NEW_DENY',qb,2,cd2);require(k.deliver(d+':NEW_DENY')=='CREATED','ACK_REV2')
 k.post(adapter,d+':NEW_DENY')
 rep={'domain':d,'origin':len(adapter.records),'models':[2,1],'initial_models':len(adapter.initial()),
  'model_elimination_counts':sizes,'certs':4,'ack':2,'post_checks':2,'source_sha':adapter.source_sha,
  'epoch':adapter.epoch,'trusted_local_proof':True,'old_pending_cancelled':True,
  'semantic_novel_relative_to_new_paid_pre_issue':True,'checkpoint_stages':[2,3]}
 return rep

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'WORK_APPEND_ONLY')
 work.mkdir(parents=True)
 k=Kernel(work/'UNIFIED_P1.sqlite');adapters=[]
 try:
  # Both physical processes are actually started, not merely archived.
  graph=Graph(code,work/'LIVE_GRAPH');adapters.append(graph)
  sql=SQL(code,work/'LIVE_SQL');adapters.append(sql)
  reports=[]
  for adapter in adapters:
   reports.append(exercise(k,adapter,work))
  k.shutdown()
  require(k.c.execute('SELECT count(*) FROM receiver').fetchone()[0]==4,'FOUR_RECEIVER_EFFECTS')
  require(k.c.execute("SELECT count(*) FROM issues WHERE status='PENDING'").fetchone()[0]==0,'NO_PENDING_AT_END')
  for a in adapters:
   require(k.c.execute('SELECT count(*) FROM family WHERE domain=?',(a.domain,)).fetchone()[0]==2,'TWO_REVISIONS')
  report={'status':'PASS_LOCAL_C6D_TWO_LIVE_ORIGINS_ONE_SHARED_KERNEL',
   'single_kernel_source_sha':sha((code/'KERNEL_C6D.py').read_bytes()),
   'domains':reports,'two_physical_backends_started':True,'one_sqlite_authority':True,
   'four_durable_effects':4,'separate_diagnostic_wrong_consumptions':2,
   'negative_scope':['KNOWN_PINNED_GRAPH_POLICY','KNOWN_PINNED_SQL_POLICY','ONE_TRUSTED_HOST',
    'BOUNDED_H_GRAMMARS','NO_REMOTE_ATTESTATION','NO_GENERIC_OUT_OF_DOMAIN_PROOFS',
    'NO_CONCURRENT_CAS_STRESS_IN_C6D','NO_CAPABILITY_SUPERIORITY_PROVEN','NOT_FULL_P1']}
  (work/'RUN_REPORT_C6D.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(json.dumps({'status':report['status'],'physical_origins':{x['domain']:x['origin'] for x in reports},
    'shared_kernel_source_sha':report['single_kernel_source_sha'],'durable_effects':4},sort_keys=True),flush=True)
  return report
 finally:
  for a in reversed(adapters):
   try:a.stop()
   except Exception as e:print('STOP_C6D_ADAPTER_CLEANUP_'+str(e),file=sys.stderr)
  k.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
