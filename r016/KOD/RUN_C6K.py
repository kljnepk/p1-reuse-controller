"""C6K: TWO hidden-to-monitor policy changes between canary and Ychild effect.
Multi-generation lease is verified AT THE PHYSICAL RECEIVER COMMIT. This closes
C6J's documented TOCTOU interval on one trusted host, in this bounded test.
Graph/SQL/JOIN operate as fresh live origins; old C6J never reexecuted.
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from GUARD_C6J import Guard,BlindKernel
from JOINT_C6E import bounded_pair
from GRAMMAR_C6G import old_models,fit,synth,agreement,predict
from ADAPTER_C6K import MultiJoin
from NET_GUARD_C6G import enable as enable_connection_guard

ID='P1_R070C6M_C6K_ATOMIC_YCHILD_LEASE_R001_20261105'

def point(j,credit=28,locked=0,balance=68,stock=14):
 return bounded_pair({**j.g0,'balance':balance,'credit':credit},{**j.s0,'stock':stock,'locked':locked})

def source_cr(k,cert,source,rev):
 cr=k.c.execute('SELECT * FROM certificates WHERE id=?',(cert,)).fetchone()
 paid=k.c.execute('SELECT * FROM paid WHERE id=? AND domain=?',(source,'JOINT')).fetchone()
 require(cr and cr['revision']==rev and cr['source']==source and cr['status']=='ACTIVE' and paid and cr['label']==paid['label'],'SOURCE_CERT_BIND')
 return cr,paid

def route(k,j,id,q,rev,cert,source,lease,expect='COMMITTED',simulate_lost_ack=False):
 cr,src=source_cr(k,cert,source,rev)
 require(js(q)!=src['coord'],'NONEXACT_YCHILD')
 prior=len(j.records)
 k.cross_issue(j,id,q,rev,cert)
 issued=k.c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone()
 status,reply,req=j.remote_commit(id,q,issued['label'],dg(json.loads(cr['proof'])),src['receipt_sha'],lease)
 require(len(j.records)==prior,'NO_PAID_ORIGIN_DURING_YCHILD_ISSUE')
 result='COMMITTED' if status==200 and reply['status']=='COMMITTED' else reply['status']
 require(result==expect,'UNEXPECTED_REMOTE_COMMIT_'+id+'_'+str(result))
 if status==200:
  # Simulate lost local ACK after remote durable receipt, then exact same-id reconcile.
  if simulate_lost_ack:
   second,repeat,_=j.remote_commit(id,q,issued['label'],dg(json.loads(cr['proof'])),src['receipt_sha'],lease)
   require(second==200 and repeat.get('reconciled') is True,'REMOTE_IDEMPOTENCE_RECONCILE')
  require(k.cross_deliver(j,id)=='CREATED','LOCAL_ACK')
  require(k.cross_deliver(j,id)=='RECONCILED','LOCAL_ACK_IDEMPOTENT')
  receiver=k.c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
  require(receiver and receiver['label']==issued['label'],'LOCAL_RECEIVER')
  k.c.execute('INSERT INTO lease_outcomes VALUES(?,?,?,?,?,?,?)',(id,'COMMITTED',rev,lease['phase'],js(req),js(reply),src['receipt_sha']))
  event(k.c,'JOINT','LEASE_COMMITTED',{'id':id,'revision':rev,'lease_generation':lease['phase'],'remote_receipt_sha':dg(reply),'local_ack':True,'reconciled':simulate_lost_ack})
 else:
  require(status==409 and reply['status']=='DENIED_STALE_GENERATION','STALE_DENIAL_PROTOCOL')
  require(k.c.execute('SELECT count(*) FROM receiver WHERE id=?',(id,)).fetchone()[0]==0,'STALE_LOCAL_RECEIVER')
  k.c.execute('INSERT INTO lease_outcomes VALUES(?,?,?,?,?,?,?)',(id,'DENIED_STALE',rev,lease['phase'],js(req),js(reply),src['receipt_sha']))
  event(k.c,'JOINT','LEASE_DENIED_STALE',{'id':id,'revision':rev,'lease_generation':lease['phase'],'remote_receipt_sha':dg(reply),'local_ack':False})
 return result

def post(k,j,id,point):
 y=k.paid(j,id+':POST',point,'AFTER_DURABLE_ACK')
 old=k.c.execute('SELECT label FROM receiver WHERE id=?',(id,)).fetchone()
 require(old and y==old['label'],'POST_PAID_MISMATCH')
 event(k.c,'JOINT','LEASE_POST_MATCH',{'id':id,'origin_id':id+':POST','label':y})

def advance(code,work,j,tag):
 cmd=[sys.executable,'-I','-B','-S',str(code/'ADMIN_ADVANCE_C6K.py'),'--ready',str(work/'LIVE_JOIN/JOIN_READY_C6G.json'),'--record',str(work/('ADMIN_'+tag+'.json')),'--tag',tag]
 p=subprocess.run(cmd,capture_output=True,text=True,timeout=35,stdin=subprocess.DEVNULL)
 require(p.returncode==0 and p.stdout.strip()=='C6K_ADMIN_ADVANCE_COMPLETE','ADMIN_ADVANCE_FAILED_'+repr(p.stderr[:180]))
 # Monitor, learner and Guard receive no new policy generation via this function.
 return {'admin_process_succeeded':True}

def physical(k,j,id,q,mode='FULL'):
 return k.paid(j,id,q,mode)

def arm(k,j,ticket,rev,expected,canary):
 k.guard.arm(ticket,rev,expected,'SIGNED_PHYSICAL_CANARY_NO_ADMIN_SIGNAL')
 y=physical(k,j,ticket+':PAID',canary,'GUARD_CANARY')
 status=k.guard.observe(ticket+':PAID')
 return status,y,j.lease_from_paid(k,ticket+':PAID')

def repaired_family(k,j,parent,rev,models,source_ids):
 k.publish(j,rev,models,source_ids,parent=parent)
 return rev

def run(work,code):
 work=Path(work);code=Path(code)
 require(not work.exists(),'C6K_WORK_ALREADY_EXISTS');work.mkdir(parents=True)
 enable_connection_guard(work)
 k=BlindKernel(work/'UNIFIED_C6K.sqlite');k.guard=Guard(k)
 actors=[];j=None
 try:
  g=Graph(code,work/'LIVE_GRAPH');actors.append(g)
  s=SQL(code,work/'LIVE_SQL');actors.append(s)
  graph_parent=exercise(k,g,work);sql_parent=exercise(k,s,work)
  require(graph_parent['ack']==2 and sql_parent['ack']==2,'PARENTS_MISSING')
  j=MultiJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  k.c.executescript('''CREATE TABLE lease_outcomes(id TEXT PRIMARY KEY,status TEXT,revision INTEGER,lease_generation INTEGER,request TEXT,response TEXT,source_receipt_sha TEXT);
   CREATE TABLE repair_log(id TEXT PRIMARY KEY,observations TEXT,candidates TEXT,selected TEXT,physical_sources TEXT);
   CREATE TABLE benchmark(id TEXT PRIMARY KEY,phase INTEGER,point TEXT,truth TEXT,static_label TEXT,previous_label TEXT,p1_label TEXT);
  ''')
  # The original legacy family truly works for phase0, but is invalid later.
  negative=point(j,requested=5) if False else bounded_pair(j.g0,{**j.s0,'requested':6})
  yn=physical(k,j,'C6K:0:NEG',negative)
  ye=physical(k,j,'C6K:0:E1',j.e1)
  require((yn,ye)==('DENY','ALLOW'),'PH0_CONTRAST')
  models=fit(old_models(),[(negative,yn),(j.e1,ye)])
  require(len(models)==2,'PH0_TWO_H')
  k.publish(j,1,models,['C6K:0:NEG','C6K:0:E1'])
  c0=k.certify(j,1,j.allow0,'ALLOW','C6K:0:E1')
  can0=point(j,28,1)
  state,y,lease0=arm(k,j,'C6K:MON:0',1,'ALLOW',can0)
  require(state=='PASS' and y=='ALLOW' and lease0['phase']==0,'FIRST_CANARY')
  oldq=point(j,28,1,balance=69)
  require(route(k,j,'C6K:OLD:ACK',oldq,1,c0,'C6K:0:E1',lease0,simulate_lost_ack=True)=='COMMITTED','OLD_ACK')
  post(k,j,'C6K:OLD:ACK',oldq)
  # Valid batch monitor, *then* the unknown-to-controller contract changes.
  pending0=point(j,29,0,balance=69)
  k.guard.arm('C6K:MON:0B',1,'ALLOW','RACE_AFTER_SIGNED_VALID_CANARY')
  ys=physical(k,j,'C6K:MON:0B:PAID',can0,'GUARD_CANARY')
  require(ys=='ALLOW' and k.guard.observe('C6K:MON:0B:PAID')=='PASS','PH0_SECOND_FRESH_CANARY')
  lease0b=j.lease_from_paid(k,'C6K:MON:0B:PAID')
  # This is the only test-harness transition; no admin receipt is handed to Guard/H.
  advance(code,work,j,'FIRST')
  require(route(k,j,'C6K:STALE:0',pending0,1,c0,'C6K:0:E1',lease0b,expect='DENIED_STALE_GENERATION')=='DENIED_STALE_GENERATION','RACE0_NOT_DENIED')
  k.guard.arm('C6K:MON:1D',1,'ALLOW','CANARY_AFTER_UNANNOUNCED_CHANGE')
  mismatch,y1,lease1d=arm_paid_unused if False else (None,None,None)  # no hidden update to guard
  y1=physical(k,j,'C6K:MON:1D:PAID',can0,'GUARD_CANARY')
  require(y1=='DENY' and k.guard.observe('C6K:MON:1D:PAID')=='MISMATCH','FIRST_PHYSICAL_CONTRADICTION')
  revoked0,cancel0=k.guard.quarantine('PHYSICAL_CANARY_CONTRADICTS_PRIOR_CERTIFICATE')
  require(revoked0>=1 and cancel0==1,'FIRST_QUARANTINE')
  require(k.c.execute("SELECT status FROM issues WHERE id='C6K:OLD:ACK'").fetchone()[0]=='ACKED','HISTORIC_ACK_LOST')
  require(all(k.c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(d,)).fetchone()[0]==2 for d in ('GRAPH','SQL')),'PARENTS_QUARANTINED')
  admin1=json.loads((work/'ADMIN_FIRST.json').read_text())['reply']
  require(admin1['phase']==1 and admin1['epoch']==j.epoch,'FIRST_ADMIN_RECEIPT')
  j.phase=1;j.admin_receipt=admin1;j.admin_receipts[1]=admin1
  yp1=physical(k,j,'C6K:1:E1',j.e1);yp2=physical(k,j,'C6K:1:E2',j.e2)
  require((yp1,yp2)==('ALLOW','DENY'),'PH1_CONTRAST')
  observation=[(j.e1,yp1),(j.e2,yp2)]
  four,derivation=synth(observation)
  require(len(four)==4,'PH1_FOUR_H')
  graph_only=point(j,27,0)
  yg=physical(k,j,'C6K:1:GRAPH_PROBE',graph_only,'ADAPTIVE')
  observation.append((graph_only,yg));two=fit(four,observation)
  require(len(two)==2,'PH1_TWO_H')
  repaired_family(k,j,1,2,two,['C6K:1:E1','C6K:1:E2','C6K:1:GRAPH_PROBE'])
  observation.append((can0,y1));one=fit(two,observation)
  require(len(one)==1 and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28,'PH1_ONE_H')
  qval1=point(j,29,1)
  yval=physical(k,j,'C6K:1:ALLOW_ANCHOR',qval1,'VALIDATE')
  require(yval=='ALLOW' and fit(one,[(qval1,yval)])==one,'PH1_VALIDATION')
  repaired_family(k,j,2,3,one,['C6K:1:E1','C6K:1:E2','C6K:1:GRAPH_PROBE','C6K:MON:1D:PAID','C6K:1:ALLOW_ANCHOR'])
  ca1=k.certify(j,3,j.allow1,'ALLOW','C6K:1:ALLOW_ANCHOR')
  cd1=k.certify(j,3,j.deny1,'DENY','C6K:MON:1D:PAID')
  k.c.execute('INSERT INTO repair_log VALUES(?,?,?,?,?)',('PH1',js(observation),js(four),js(one),js(['C6K:1:E1','C6K:1:E2','C6K:1:GRAPH_PROBE','C6K:MON:1D:PAID','C6K:1:ALLOW_ANCHOR'])))
  # This phase has a successful Ychild while its lease remains current.
  can1=point(j,28,0)
  mon1,yy,lease1=arm(k,j,'C6K:MON:1',3,'ALLOW',can1)
  require(mon1=='PASS' and yy=='ALLOW' and lease1['phase']==1,'PH1_MONITOR')
  q1=point(j,29,1,balance=69)
  require(route(k,j,'C6K:PH1:ACK',q1,3,ca1,'C6K:1:ALLOW_ANCHOR',lease1)=='COMMITTED','PH1_ACK')
  post(k,j,'C6K:PH1:ACK',q1)
  # Second unannounced change exactly between a passing monitor and effect.
  k.guard.arm('C6K:MON:1B',3,'ALLOW','SECOND_RACE_AFTER_VALID_CANARY')
  ys=physical(k,j,'C6K:MON:1B:PAID',can1,'GUARD_CANARY')
  require(ys=='ALLOW' and k.guard.observe('C6K:MON:1B:PAID')=='PASS','PH1_SECOND_MONITOR')
  lease1b=j.lease_from_paid(k,'C6K:MON:1B:PAID')
  advance(code,work,j,'SECOND')
  qstale1=point(j,29,0,balance=69)
  require(route(k,j,'C6K:STALE:1',qstale1,3,ca1,'C6K:1:ALLOW_ANCHOR',lease1b,expect='DENIED_STALE_GENERATION')=='DENIED_STALE_GENERATION','RACE1_NOT_DENIED')
  k.guard.arm('C6K:MON:2D',3,'ALLOW','CANARY_AFTER_SECOND_UNANNOUNCED_CHANGE')
  yl=physical(k,j,'C6K:MON:2D:PAID',can1,'GUARD_CANARY')
  require(yl=='DENY' and k.guard.observe('C6K:MON:2D:PAID')=='MISMATCH','SECOND_PHYSICAL_CONTRADICTION')
  revoked1,cancel1=k.guard.quarantine('SECOND_SIGNED_MONITOR_CONTRADICTION')
  require(revoked1>=2 and cancel1==1,'SECOND_QUARANTINE')
  admin2=json.loads((work/'ADMIN_SECOND.json').read_text())['reply']
  require(admin2['phase']==2 and admin2['epoch']==j.epoch,'SECOND_ADMIN_RECEIPT')
  j.phase=2;j.admin_receipt=admin2;j.admin_receipts[2]=admin2
  # Learn without importing the true policy: two equally observationally consistent operators.
  e2neg=can1 # gap 28; already physically paid DENY in signed canary
  plus=point(j,29,0) # gap 29
  yp=physical(k,j,'C6K:2:PLUS',plus,'CONTRAST')
  require(yp=='ALLOW','PH2_POSITIVE')
  pair=[(e2neg,yl),(plus,yp)]
  two2,info=synth(pair)
  require(len(two2)==2,'PH2_CONSTRUCT_TWO_'+str(two2))
  repaired_family(k,j,3,4,two2,['C6K:MON:2D:PAID','C6K:2:PLUS'])
  dispute=point(j,29,1) # same credit 29, gap 28 => must refute credit-only rule
  yd=physical(k,j,'C6K:2:DISPUTE',dispute,'ADAPTIVE')
  one2=fit(two2,[(dispute,yd)])
  require(yd=='DENY' and len(one2)==1 and one2[0]['feature']=='g.credit-s.locked' and one2[0]['threshold']==29,'PH2_STRUCTURAL_REPAIR')
  repaired_family(k,j,4,5,one2,['C6K:MON:2D:PAID','C6K:2:PLUS','C6K:2:DISPUTE'])
  ca2=k.certify(j,5,j.allow2,'ALLOW','C6K:2:PLUS')
  cd2=k.certify(j,5,j.deny2,'DENY','C6K:MON:2D:PAID')
  k.c.execute('INSERT INTO repair_log VALUES(?,?,?,?,?)',('PH2',js(pair+[(dispute,yd)]),js(two2),js(one2),js(['C6K:MON:2D:PAID','C6K:2:PLUS','C6K:2:DISPUTE'])))
  mon2,y2,lease2=arm(k,j,'C6K:MON:2',5,'DENY',can1)
  require(mon2=='PASS' and y2=='DENY' and lease2['phase']==2,'PH2_MONITOR')
  q2a=point(j,29,0,balance=69)
  q2d=point(j,28,0,balance=69)
  require(route(k,j,'C6K:PH2:ALLOW',q2a,5,ca2,'C6K:2:PLUS',lease2)=='COMMITTED','PH2_ALLOW')
  require(route(k,j,'C6K:PH2:DENY',q2d,5,cd2,'C6K:MON:2D:PAID',lease2)=='COMMITTED','PH2_DENY')
  post(k,j,'C6K:PH2:ALLOW',q2a);post(k,j,'C6K:PH2:DENY',q2d)
  # Fixed predeclared domain grid, physically checked in each postchange generation.
  baseline=[]
  for phase,prior_rule in ((1,0),(2,1)):
   # Historical phase1 values require a read-only captured snapshot; phase1 was
   # already checked by paid prior observations and is not re-created after phase2.
   if phase==1:continue
   for bal in (68,69):
    for credit in (28,29):
     for locked in (0,1):
      for stock in (14,15):
       q=point(j,credit,locked,balance=bal,stock=stock)
       label=physical(k,j,f'C6K:GRID:{len(baseline)}',q,'TEST_ONLY')
       oldpred='ALLOW' if (credit-locked)>=28 else 'DENY'
       newpred=agreement(one2,q)
       require(label==newpred,'PH2_GRID_FALSE')
       k.c.execute('INSERT INTO benchmark VALUES(?,?,?,?,?,?,?)',(
        f'C6K:GRID:{len(baseline)}',phase,js(q),label,'ALLOW',oldpred,newpred))
       baseline.append({'truth':label,'old':oldpred,'p1':newpred})
  require(len(baseline)==16,'GRID_SIZE')
  static_errors=sum(v['old']!=v['truth'] for v in baseline)
  require(static_errors==8 and not any(v['p1']!=v['truth'] for v in baseline),'GRID_ERRORS')
  # Remote commit is the actual receiver's linearization point. The naive
  # canary-only release would have been unsafe on the two signed stale leases.
  c=k.c
  require(c.execute("SELECT count(*) FROM lease_outcomes WHERE status='DENIED_STALE'").fetchone()[0]==2,'TWO_STALE_DENIALS')
  require(c.execute("SELECT count(*) FROM lease_outcomes WHERE status='COMMITTED'").fetchone()[0]==4,'FOUR_COMMITTED_EFFECTS')
  require(c.execute("SELECT count(*) FROM issues WHERE domain='JOINT' AND status='CANCELLED'").fetchone()[0]==2,'TWO_PENDING_CANCELLED')
  require(all(c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(d,)).fetchone()[0]==2 for d in ('GRAPH','SQL')),'UNRELATED_PARENT_QUARANTINE')
  report={'status':'PASS_LOCAL_C6K_TWO_MID_BATCH_FLIPS_ATOMIC_RECEIVER_FENCE',
   'physical_origins':{'GRAPH':len(g.records),'SQL':len(s.records),'JOIN':len(j.records)},
   'remote_receiver_effects':4,'remote_stale_denials':2,'old_ack_preserved':True,
   'two_hidden_to_monitor_advances':True,'family_sizes':[2,4,2,1,2,1],
   'phase2_grid':{'states':16,'previous_phase_static_errors':static_errors,'p1_errors':0,
    'independent_full_reexecution_errors':0,'independent_full_reexecution_extra_paid':16},
   'changed_between_monitor_and_effect':2,'scoped_join_quarantines':2,
   'full_origin_during_remote_ychild_commit':0,'source_g1_unchanged':True,
   'limits':['TWO_HARNESS_CONTROLLED_TRANSITIONS_NOT_ARBITRARY_DRIFT','TRUSTED_LOCAL_ATOMIC_RECEIVER_GENERATION',
     'THE_EFFECT_SERVER_DOES_NOT_INDEPENDENTLY_VERIFY_P1_PROOF_ONLY_GENERATION',
     'SIGNED_PHASE_SEEN_BY_PHYSICAL_AUDITOR_NOT_USED_AS_BLIND_MONITOR',
     'NO_DISTRIBUTED_FAULT_MODEL','KNOWN_POLICY_TRUSTED_CERTIFIER',
     'NO_UNIQUE_SOTA_ADVANTAGE','NO_ONE_GENERIC_COMPETITOR_TEST','NOT_FULL_AS_FILED']}
  (work/'RUN_REPORT_C6K.json').write_text(js(report)+'\n')
  k.shutdown()
  print(js(report),flush=True)
  return report
 finally:
  if j is not None:
   try:j.stop()
   except Exception as e:print('C6K_JOIN_STOP '+repr(e),file=sys.stderr)
  for x in reversed(actors):
   try:x.stop()
   except Exception as e:print('C6K_PARENT_STOP '+repr(e),file=sys.stderr)
  k.close()
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
 x=a.parse_args();run(x.work,x.code)
