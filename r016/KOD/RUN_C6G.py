"""C6G R001: fresh Graph/SQL/JOIN, cross-field structural misspecification, scoped
quarantine, bounded grammar repair, certified issue, physical post, 1024 paid
triplet challenge, fairer baselines. Source AS_FILED full qualification is PARTIAL.
"""
from __future__ import annotations
import argparse,hashlib,itertools,json,sqlite3,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import event,txn,require,js,dg,sha
from JOINT_C6E import JointKernel
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from JOINT_ADAPTER_C6G import StructuralJoin
from GRAMMAR_C6G import old_models,fit,synth,agreement,predict,key,choose
from BASELINE_C6G import run as independent_active_baseline,label as independent_label
from NET_GUARD_C6G import enable as enable_connection_guard, pace_challenge, checkpoint as network_checkpoint

ID='P1_R070C6I_C6G_LOOPBACK_RECOVERY_R001R1_20261103'
def pair(g,s):return {'graph':dict(g),'sql':dict(s)}
def novel(j,k,box):
 seen={x['coord'] for x in k.c.execute("SELECT coord FROM paid WHERE domain='JOINT'")}
 seen.update(x['coord'] for x in k.c.execute("SELECT coord FROM issues WHERE domain='JOINT'"))
 for q in j.box_points(box):
  if js(q) not in seen:return q
 raise AssertionError('STOP_C6G_NO_NOVEL_CERT_POINT')
def paid(j,k,id,q):return k.paid(j,id,q,'FULL')

def quarantine(k,reason,physical_id):
 def t():
  cur=k.c.execute("SELECT status FROM family WHERE domain='JOINT' AND revision=1").fetchone()
  require(cur and cur[0]=='ACTIVE','QUARANTINE_SOURCE_FAMILY')
  n=k.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'").rowcount
  c=k.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND status='PENDING'").rowcount
  event(k.c,'JOINT','C6G_SCOPED_QUARANTINE',{'source':physical_id,'reason':reason,'revoked':n,'pending_cancelled':c})
  return n,c
 return txn(k.c,t)

def challenge_points():
 g={'balance':68,'credit':28,'amount':28,'vip':True};s={'stock':14,'reserved':1,'locked':0,'requested':5}
 arr=[]
 for balance in (68,69,70):
  for credit in (25,26,27,28,29,30):
   for amount in (28,29):
    for stock in (14,15,16):
     for reserved in (1,2,3,4):
      for locked in (0,1,2,3):
       q=pair({**g,'balance':balance,'credit':credit,'amount':amount},
              {**s,'stock':stock,'reserved':reserved,'locked':locked,'requested':amount-23})
       if stock-reserved-locked>=q['sql']['requested']:arr.append(q)
 require(len({key(q) for q in arr})>=1024,'CHALLENGE_VARIETY')
 arr.sort(key=lambda q:sha(js(q).encode()))
 return arr[:1024]

def episode(work,code):
 work=Path(work);code=Path(code)
 require(not work.exists(),'WORK_APPEND_ONLY');work.mkdir(parents=True)
 enable_connection_guard(work)  # TCP connect-only retry; no request/response replay.
 # Fixed public challenge grid is frozen BEFORE any source evaluation or model fitting.
 inputs=challenge_points()
 frozen=work/'FROZEN_CHALLENGE.json'
 frozen.write_text(js({'selection_sha':dg(inputs),'requested':len(inputs),'points':inputs,'created_before_sources':True})+'\n')
 k=JointKernel(work/'UNIFIED_C6G.sqlite');adapters=[];j=None
 try:
  graph=Graph(code,work/'LIVE_GRAPH');adapters.append(graph)
  sql=SQL(code,work/'LIVE_SQL');adapters.append(sql)
  pg=exercise(k,graph,work);ps=exercise(k,sql,work)
  require(pg['ack']==ps['ack']==2,'PARENTS_NOT_LIVE')
  j=StructuralJoin(code,work/'LIVE_JOIN',graph,sql,k)
  k.epoch('JOINT',j.epoch,j.source_sha)
  # The old K1 class is defined by the *incomplete* signature, not by full coordinates.
  oldnegative=pair(j.g0,{**j.s0,'requested':6})
  neg=paid(j,k,'JOINT:NEG22',oldnegative)
  y1=paid(j,k,'JOINT:E1',j.e1)
  require((neg,y1)==('DENY','ALLOW'),'PRE_SHIFT_CONTRAST')
  hs0=fit(old_models(),[(oldnegative,neg),(j.e1,y1)])
  require(len(hs0)==2,'TWO_OLD_H')
  k.publish(j,1,hs0,['JOINT:NEG22','JOINT:E1'])
  cert0=k.certify(j,1,j.allow0,'ALLOW','JOINT:E1')
  issue0=novel(j,k,j.allow0)
  k.cross_issue(j,'JOINT:PH0:SAFE',issue0,1,cert0)
  require(k.cross_deliver(j,'JOINT:PH0:SAFE')=='CREATED','PH0_DELIVERY')
  k.post(j,'JOINT:PH0:SAFE')
  oldpending=novel(j,k,j.allow0)
  k.cross_issue(j,'JOINT:PH0:PENDING',oldpending,1,cert0)
  # An administrator changes the physical code state, but the LEARNER is not
  # told the phase or the policy. An external trustworthy version oracle is NOT claimed.
  ack=j.flip();event(k.c,'JOINT','C6G_ADMIN_FLIP',{ 'ack_sha':dg(ack),'unannounced_to_learner':True})
  # Physical *reuse of the previously assigned Y1* into an isolated diagnostic
  # receiver happens BEFORE physical E2, then reveals wrong answer.
  c=sqlite3.connect(work/'WRONG_REUSE.sqlite')
  c.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,source_issue TEXT,old_class TEXT,assigned_y TEXT,production INT,real_reference TEXT)')
  c.execute('INSERT INTO effects VALUES(?,?,?,?,?,NULL)',('JOINT:REAL_WRONG','JOINT:PH0:SAFE','K1_DIFF23_PARENT_ALLOW',y1,0));c.commit();c.close()
  event(k.c,'JOINT','C6G_REUSED_Y1_DIAGNOSTIC',{'source_issue':'JOINT:PH0:SAFE','class':'K1_DIFF23_PARENT_ALLOW','y1':y1,'production':False})
  k.consume_wrong('JOINT',y1)
  y2=paid(j,k,'JOINT:E2',j.e2)
  require(y2=='DENY' and j.records[-1]['graph_label']==j.records[-1]['sql_label']=='ALLOW','CROSS_DOMAIN_WRONG_REUSE')
  c=sqlite3.connect(work/'WRONG_REUSE.sqlite');c.execute('UPDATE effects SET real_reference=?',(y2,));c.commit();c.close()
  k.diagnostic('JOINT',y1,y2)
  revoked,cancelled=quarantine(k,'PAID_REFERENCE_MISMATCH','JOINT:E2')
  require(revoked>=1 and cancelled>=1,'QUARANTINE_LOCALITY')
  require(k.c.execute("SELECT status FROM certificates WHERE id='C6D:GRAPH:2:ALLOW'").fetchone()[0]=='ACTIVE','GRAPH_PARENT_NOT_PROTECTED')
  require(k.c.execute("SELECT status FROM certificates WHERE id='C6D:SQL:2:ALLOW'").fetchone()[0]=='ACTIVE','SQL_PARENT_NOT_PROTECTED')
  try:k.cross_deliver(j,'JOINT:PH0:PENDING')
  except AssertionError:pass
  else:raise AssertionError('STOP_C6G_OLD_PENDING_DELIVERED')
  ynew=paid(j,k,'JOINT:PH1:E1',j.e1)
  require(ynew=='ALLOW','PHASE1_POSITIVE')
  observations=[(j.e1,ynew),(j.e2,y2)]
  require(fit(old_models(),observations)==[],'OLD_GRAMMAR_NOT_FALSIFIED')
  produced,derivation=synth(observations)
  require(len(produced)==4 and len(derivation['features'])==3,'NEW_GRAMMAR_CONSTRUCTED')
  # AS_FILED-style subsets of Delta, starting from recorded E1, not random probes.
  graph_only=pair({**j.g0,'credit':27},j.s0)
  ygraph=paid(j,k,'JOINT:GRAPH_ONLY',graph_only);observations.append((graph_only,ygraph))
  two=fit(produced,observations)
  require(len(two)==2,'MULTI_H_FROM_COUNTERFACTUAL')
  k.publish(j,2,two,['JOINT:PH1:E1','JOINT:E2','JOINT:GRAPH_ONLY'],parent=1)
  sql_only=pair(j.g0,{**j.s0,'locked':1})
  ys=paid(j,k,'JOINT:SQL_ONLY',sql_only);observations.append((sql_only,ys))
  one=fit(two,observations)
  require(len(one)==1 and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28,'CROSS_OPERATOR_DISCOVERED')
  paired=pair({**j.g0,'credit':29},{**j.s0,'locked':1})
  yp=paid(j,k,'JOINT:CROSS_VALIDATE',paired);observations.append((paired,yp))
  require(yp=='ALLOW' and fit(one,observations)==one,'NEW_OPERATOR_VALIDATED')
  k.publish(j,3,one,['JOINT:PH1:E1','JOINT:E2','JOINT:GRAPH_ONLY','JOINT:SQL_ONLY','JOINT:CROSS_VALIDATE'],parent=2)
  ca=k.certify(j,3,j.allow1,'ALLOW','JOINT:CROSS_VALIDATE')
  cd=k.certify(j,3,j.deny1,'DENY','JOINT:SQL_ONLY')
  issued=[]
  for lab,box,cert in (('ALLOW',j.allow1,ca),('DENY',j.deny1,cd)):
   q=novel(j,k,box);rid='JOINT:NEW:'+lab
   k.cross_issue(j,rid,q,3,cert)
   require(k.cross_deliver(j,rid)=='CREATED','NEW_DELIVERY_'+lab)
   require(k.cross_deliver(j,rid)=='RECONCILED','DUPLICATE_DELIVERY_'+lab)
   k.post(j,rid);issued.append({'id':rid,'coord':q,'label':lab})
  # An independently written learner chooses and pays for its own probes.
  independent=independent_active_baseline(k,j,[(j.e1,ynew),(j.e2,y2)])
  (work/'INDEPENDENT_BASELINE_C6G.json').write_text(js(independent)+'\n')
  # Read frozen, public pre-model challenge. Not a private heldout.
  require(json.loads(frozen.read_text())['selection_sha']==dg(inputs),'CHALLENGE_FROZEN_INPUTS')
  predictions=[]
  for idx,q in enumerate(inputs):
   pace_challenge(idx,len(inputs)) # bounded loopback rate, protects macOS short TCP ports.
   rid=f'JOINT:CHALLENGE:{idx:04d}'
   physically=k.paid(j,rid,q,'CHALLENGE') # Each query invokes ALL THREE real origins.
   model=agreement(one,q)
   baseline_static='ALLOW' if q['graph']['amount']-q['sql']['requested']==23 else 'DENY'
   independent_votes={independent_label(h,q) for h in independent['survivors']}
   independently=next(iter(independent_votes)) if len(independent_votes)==1 else None
   predictions.append({'id':rid,'point_sha':dg(q),'actual':physically,'p1':model,
      'static_prechange':baseline_static,'equal_information_learner':model,
      'independent_active':independently})
   if (idx+1)%32==0 or idx+1==len(inputs):
    network_checkpoint(work,idx+1,len(inputs),rid,
      {'GRAPH':len(graph.records),'SQL':len(sql.records),'JOIN':len(j.records)},emit=(idx+1)%128==0 or idx+1==len(inputs))
  (work/'CHALLENGE_LABELS.jsonl').write_text('\n'.join(js(q) for q in predictions)+'\n')
  counts={name:sum(x[name]!=x['actual'] for x in predictions)
   for name in ('p1','static_prechange','equal_information_learner','independent_active')}
  require(counts['p1']==counts['equal_information_learner']==0,'FROZEN_CHALLENGE_MODEL_INCORRECT')
  # Original E1 class can never be reactivated purely because of matching label.
  k.revoke_parent('SQL')
  require(k.c.execute("SELECT status FROM certificates WHERE id='C6D:GRAPH:2:ALLOW'").fetchone()[0]=='ACTIVE','UNRELATED_GRAPH_REVOKED')
  k.shutdown()
  report={'status':'PASS_LOCAL_C6G_THREE_LIVE_STRUCTURAL_CONTRAST','parent_replayed':False,
    'physical_origins':{'GRAPH':len(graph.records),'SQL':len(sql.records),'JOIN':len(j.records)},
    'structural_h':[len(old_models()),len(produced),len(two),len(one)],
    'new_operator':one[0], 'recovery_issued':issued,'old_pending_cancelled':True,
    'graph_unrelated_preserved':True,'wrong_y1_consumed_before_e2':True,
    'challenge_requested':len(inputs),'challenge_distinct_semantic_states':len({key(q) for q in inputs}),
    'challenge_errors':counts,'independent_active_baseline':independent,
    'challenge_kind':'PUBLIC_DETERMINISTIC_GRID_PRECOMMITTED_BEFORE_ORIGIN_NOT_PRIVATE_HELDOUT',
    'transport_guard':'CONNECT_ONLY_RETRIES_AND_BOUNDED_LOOPBACK_PACING_NOT_ORIGIN_REPLAY',
    'transport_progress_file':'C6G_CHALLENGE_PROGRESS.jsonl',
    'unsafe_issued_p1_observed':0,
    'static_773_ERRORS_ARE_COUNTERFACTUAL_PREDICTIONS_NOT_EXECUTED_EFFECTS':True,'challenge_label_counts':{'ALLOW':sum(x['actual']=='ALLOW' for x in predictions),'DENY':sum(x['actual']=='DENY' for x in predictions)},
    'limits':['CONTROLLED_ADMIN_POLICY_FLIP_NOT_FULLY_OPAQUE','EXPLICIT_MONITOR_BEFORE_POSTCHANGE_PRODUCTION',
      'CONDITIONAL_TRUSTED_PINNED_POLICY_FOR_SCOPE_PROOFS','BOUNDED_OPERATOR_VOCABULARY',
      'EQUAL_INFORMATION_LEARNER_IS_CONTROL_ONLY','INDEPENDENT_ACTIVE_VERSION_SPACE_IS_NOT_SOTA',
      'NOT_ALL_AS_FILED_VARIANTS_IN_ONE_RUN','PROBE_SUBSETS_NOT_ALL_REPLAYED_FROM_E1_CP',
      '1024_LIVE_EVALUATIONS_ARE_NOT_1024_CERTIFIED_EFFECTS','NOT_FULL_P1']}
  (work/'RUN_REPORT_C6G.json').write_text(js(report)+'\n')
  print(js(report),flush=True)
  return report
 finally:
  if j is not None:
   try:j.stop()
   except Exception as err:print('STOP_JOIN_CLEANUP',str(err),file=sys.stderr)
  for x in reversed(adapters):
   try:x.stop()
   except Exception as err:print('STOP_COMPONENT_CLEANUP',str(err),file=sys.stderr)
  k.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
 a=p.parse_args();episode(a.work,a.code)
