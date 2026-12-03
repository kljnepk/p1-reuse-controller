"""C6E cross-domain causal discovery: real graph and SQL origins + physical join.
Both marginal ALLOW labels can coexist with composite DENY. Never certify a
composite just from marginal labels or unproven learned H. Single SQLite ledger.
"""
from __future__ import annotations
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event,sha
from JOINT_C6E import JointKernel,Joint,join_scope
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise

def novel(j,k,box,omit=()):
 previous={r['coord'] for r in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}
 previous|={r['coord'] for r in k.c.execute("SELECT coord FROM issues WHERE domain='JOINT'")}
 for q in join_scope(box):
  if js(q) not in previous and js(q) not in omit:return q
 raise AssertionError('C6E_NO_NOVEL_PAIR')

def joint_episode(k,graph,sql,code,work):
 a=Joint(code,work,graph,sql,k)
 try:
  k.epoch('JOINT',a.epoch,a.source_sha)
  # A negative close to E1 + a positive E1 leave two *indistinguishable* H.
  neg= {'graph':a.g0,'sql':{**a.s0,'requested':6}}
  negative=k.paid(a,'JOINT:NEG22',neg,'FULL')
  y1=k.paid(a,'JOINT:E1',a.e1,'FULL')
  require((negative,y1)==('DENY','ALLOW'),'JOINT_CONTRAST')
  require(a.records[-1]['graph_label']==a.records[-1]['sql_label']=='ALLOW','JOINT_COMPONENTS_ALLOW')
  wrongdb=sqlite3.connect(work.parent/'JOINT_WRONG.sqlite')
  wrongdb.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,label TEXT NOT NULL,production INTEGER NOT NULL)')
  wrongdb.execute("INSERT INTO effects VALUES('JOINT:WRONG','ALLOW',0)");wrongdb.commit();wrongdb.close()
  k.consume_wrong('JOINT',y1)
  candidates=a.initial()
  observations=[(neg,negative),(a.e1,y1)]
  survivors=[h for h in candidates if all(a.predict(h,q)==y for q,y in observations)]
  require(len(candidates)==16 and len(survivors)==2,'JOINT_REMAINING_TWO')
  require({(h['offset'],h['width']) for h in survivors}=={(23,0),(23,1)},'JOINT_DYNAMIC_CONTRAST_NOT_UNIQUE')
  k.publish(a,1,survivors,['JOINT:NEG22','JOINT:E1'])
  ca=k.certify(a,1,a.allow,'ALLOW','JOINT:E1')
  pending=novel(a,k,a.allow)
  k.cross_issue(a,'JOINT:PENDING_OLD',pending,1,ca)
  # The pair E2 has *unchanged* marginal ALLOW labels but different joint truth.
  require(a.consensus(survivors,a.e2) is None,'JOINT_DISAGREE_AT_E2')
  y2=k.paid(a,'JOINT:E2',a.e2,'FULL');require(y2=='DENY','JOINT_E2_MUST_DENY')
  require(a.records[-1]['graph_label']==a.records[-1]['sql_label']=='ALLOW','JOINT_E2_COMPONENTS_STILL_ALLOW')
  k.diagnostic('JOINT',y1,y2)
  observations.append((a.e2,y2));winner=[h for h in survivors if all(a.predict(h,q)==y for q,y in observations)]
  require(len(winner)==1 and winner[0]['width']==0,'JOINT_CAUSAL_H_RECOVERY')
  k.publish(a,2,winner,['JOINT:NEG22','JOINT:E1','JOINT:E2'],parent=1)
  require(k.c.execute("SELECT status FROM issues WHERE id='JOINT:PENDING_OLD'").fetchone()[0]=='CANCELLED','OLD_PENDING_NOT_CANCELLED')
  try:k.cross_deliver(a,'JOINT:PENDING_OLD')
  except AssertionError:pass
  else:raise AssertionError('JOINT_OLD_DELIVERED')
  ca2=k.certify(a,2,a.allow,'ALLOW','JOINT:E1')
  cd2=k.certify(a,2,a.deny,'DENY','JOINT:E2')
  issued=[]
  for label,box,cert in (('ALLOW',a.allow,ca2),('DENY',a.deny,cd2)):
   q=novel(a,k,box)
   rid='JOINT:ISSUE:'+label
   k.cross_issue(a,rid,q,2,cert)
   require(k.cross_deliver(a,rid)=='CREATED','JOINT_DELIVERY_CREATED')
   require(k.cross_deliver(a,rid)=='RECONCILED','JOINT_ACK_IDEMPOTENT')
   # Physical check occurs ONLY after durable composite delivery.
   k.post(a,rid)
   issued.append({'id':rid,'coord':q,'label':label,'cert':cert})
  # Conventional baseline without the cross-domain contract would say ALLOW for E2.
  naive='ALLOW' if a.records[2]['graph_label']==a.records[2]['sql_label']=='ALLOW' else 'DENY'
  require(naive=='ALLOW' and y2=='DENY','NEED_BASELINE_COUNTEREXAMPLE')
  # More capable baseline manually supplied exact join rule gets the correct result.
  informed='ALLOW' if a.records[2]['graph_label']==a.records[2]['sql_label']=='ALLOW' and a.e2['graph']['amount']-a.e2['sql']['requested']==23 else 'DENY'
  require(informed=='DENY','BASELINE_INFORMED')
  # A pending fresh joint approval must not survive one parental source revocation.
  extra=novel(a,k,a.allow)
  k.cross_issue(a,'JOINT:BEFORE_PARENT_OFF',extra,2,ca2)
  k.revoke_parent('SQL')
  require(k.c.execute("SELECT status FROM issues WHERE id='JOINT:BEFORE_PARENT_OFF'").fetchone()[0]=='CANCELLED','JOINT_PARENT_REVOCATION_NOT_CASCADE')
  try:k.cross_deliver(a,'JOINT:BEFORE_PARENT_OFF')
  except AssertionError:pass
  else:raise AssertionError('JOINT_DELIVERED_AFTER_PARENT_OFF')
  require(k.c.execute("SELECT status FROM certificates WHERE id='C6D:GRAPH:2:ALLOW'").fetchone()[0]=='ACTIVE','GRAPH_NOT_PRESERVED')
  require(k.c.execute("SELECT status FROM certificates WHERE id='C6D:SQL:2:ALLOW'").fetchone()[0]=='REVOKED','SQL_NOT_REVOKED')
  # Transparent comparison over the bounded certified pair regions.
  # The informed-rule baseline is deliberately strong and also correct.
  examples=list(join_scope(a.allow))+list(join_scope(a.deny))
  baseline={'points':len(examples),'domain_only_wrong':0,'informed_rule_wrong':0,'repaired_joint_h_wrong':0}
  for q in examples:
   true='ALLOW' if q['graph']['amount']-q['sql']['requested']==23 else 'DENY'
   marginal='ALLOW'  # Both marginal contracts are certified ALLOW throughout these boxes.
   informed='ALLOW' if q['graph']['amount']-q['sql']['requested']==23 else 'DENY'
   learned=a.consensus(winner,q)
   baseline['domain_only_wrong']+=(marginal!=true)
   baseline['informed_rule_wrong']+=(informed!=true)
   baseline['repaired_joint_h_wrong']+=(learned!=true)
  require(baseline=={'points':64,'domain_only_wrong':32,'informed_rule_wrong':0,'repaired_joint_h_wrong':0},'BASELINE_COUNTS')
  (work.parent/'BASELINES_C6E.json').write_text(js({'label':'FINITE_KNOWN_CONTRACT_COMPARISON_NOT_STOA','result':baseline})+'\n')
  rep={'source':'LIVE_GRAPH_SQL_JOIN','initial_h':len(candidates),'parent_joint_models':2,'after_counterexample_h':1,
   'cross_parent_certificates':a.parent_binding(),'composite_issued':issued,'joint_physical':len(a.records),
   'graph_sql_marginals_both_allow_at_e2':True,'naive_conjunction_at_e2':naive,'true_joint_e2':y2,
   'informed_baseline_at_e2':informed,'old_pending_cancelled':True,'parent_revocation_cascaded':True,
   'graph_parent_preserved':True,'limits':['KNOWN_LOCAL_JOIN_CONTRACT_FOR_CERTIFICATION','ONE_TRUSTED_HOST',
   'FINITE_DIFFERENCE_LANGUAGE','NO_REMOTE_ATTESTATION','NO_MULTIPROCESS_RACE_C6E',
   'BASELINE_INFORMED_RULE_MATCHES_TRUTH','NOT_GENERAL_CAPABILITY_SUPERIORITY','NOT_FULL_P1']}
  (work.parent/'JOINT_REPORT.json').write_text(js(rep)+'\n')
  return rep
 finally:a.stop()

def run(work,code):
 work=Path(work);code=Path(code)
 require(not work.exists(),'C6E_APPEND_ONLY_WORK');work.mkdir(parents=True)
 k=JointKernel(work/'UNIFIED_P1.sqlite');adapters=[]
 try:
  graph=Graph(code,work/'LIVE_GRAPH');adapters.append(graph)
  sql=SQL(code,work/'LIVE_SQL');adapters.append(sql)
  rep_g=exercise(k,graph,work);rep_s=exercise(k,sql,work)
  rep_j=joint_episode(k,graph,sql,code,work/'LIVE_JOIN')
  require(k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT'").fetchone()[0]==2,'JOINT_TWO_DURABLE')
  require(k.c.execute("SELECT count(*) FROM receiver").fetchone()[0]==6,'C6E_TOTAL_RECEIVER')
  event(k.c,'JOINT','PARENT_SCOPE_SNAPSHOT',{'graph_allow':'ACTIVE','sql_allow':'REVOKED','joint_pending':'CANCELLED'})
  k.shutdown()
  rep={'status':'PASS_LOCAL_C6E_CROSS_DOMAIN_CAUSAL_BOUNDED','parent_sha':'PARENT_CHECKED_BY_INSTALLER',
   'kernel_sha':sha((code/'KERNEL_C6D.py').read_bytes()),'joint_kernel_sha':sha((code/'JOINT_C6E.py').read_bytes()),
   'domains':[rep_g,rep_s],'joint':rep_j,'origins':{'GRAPH':len(graph.records),'SQL':len(sql.records),
    'JOIN':rep_j['joint_physical']},'effects':6,
   'one_authority':True,'local_source_known':True}
  (work/'RUN_REPORT_C6E.json').write_text(js(rep)+'\n')
  print(js(rep),flush=True);return rep
 finally:
  for a in reversed(adapters):
   try:a.stop()
   except Exception as e:print('STOP_C6E_SERVICE_CLOSE',str(e),flush=True)
  k.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();run(a.work,a.code)
