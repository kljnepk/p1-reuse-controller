"""C6H R001: original E1 checkpoint replay for every nonempty subset of a
four-field structural delta, followed by certified real Ychild reuse (not an
origin call) and a paid fallback on a request outside trusted child regions.
Three physical localhost origins; AS_FILED *partial* where not demonstrated.
"""
from __future__ import annotations
import argparse,itertools,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg,event
from JOINT_C6E import JointKernel,bounded_pair
from ADAPTERS_C6D import Graph,SQL
from JOINT_ADAPTER_C6G import StructuralJoin
from RUN_C6D import exercise
from RUN_C6G import quarantine,novel
from GRAMMAR_C6G import old_models,synth,fit,agreement
from CPBRIDGE_C6H import Bridge
from CP_C5R import plan,execute

ID='P1_R070C6J_C6H_ASFILED_CP_SUBSETS_CHILD_REUSE_R001_20261104'
DELTA={'g.credit':27,'g.amount':29,'s.locked':1,'s.requested':6}
KEYS=('g.credit','g.amount','s.locked','s.requested')

def target(source,subset):
 g=dict(source['graph']);s=dict(source['sql'])
 for field in subset:
  if field.startswith('g.'):g[field[2:]]=DELTA[field]
  else:s[field[2:]]=DELTA[field]
 return {'graph':g,'sql':s}

def model_consistent(hs,observations):return fit(hs,observations)==hs

def route_child(k,j,work,uid,q,revision,cert,source):
 r=k.c.execute('SELECT label,receipt_sha,coord,epoch FROM paid WHERE id=? AND domain=?',(source,'JOINT')).fetchone()
 require(r is not None,'CHILD_SOURCE_NOT_PAID')
 cr=k.c.execute('SELECT * FROM certificates WHERE id=? AND domain=?',(cert,'JOINT')).fetchone()
 require(cr and cr['source']==source and cr['status']=='ACTIVE' and cr['revision']==revision,'CHILD_SOURCE_CERT')
 require(r['label']==cr['label'] and r['epoch']==cr['epoch'] and r['coord']!=js(q),'CHILD_NEW_COORD')
 for other in ('GRAPH','SQL'):
  require(k.c.execute("SELECT count(*) FROM certificates WHERE domain=? AND status='ACTIVE'",(other,)).fetchone()[0]>=1,'PARENT_UNRELATED_REVOKED')
 before=len(j.graph.records),len(j.sql.records),len(j.records)
 k.cross_issue(j,uid,q,revision,cert)
 require(k.cross_deliver(j,uid)=='CREATED' and k.cross_deliver(j,uid)=='RECONCILED','CHILD_DURABLE_ACK')
 after=len(j.graph.records),len(j.sql.records),len(j.records)
 require(before==after,'CHILD_ROUTING_PAID_UNNECESSARILY')
 out=k.c.execute('SELECT label,receipt_sha FROM receiver WHERE id=?',(uid,)).fetchone()
 require(out and out['label']==r['label'],'CHILD_NOT_SOURCE_LABEL')
 k.c.execute('INSERT INTO h_routes VALUES(?,?,?,?,?,?,?,?,?)',(uid,'YCHILD_REUSE',source,cert,revision,js(q),r['label'],r['receipt_sha'],out['receipt_sha']))
 event(k.c,'JOINT','C6H_CHILD_Y_REUSED',{'id':uid,'child_source':source,'source_receipt_sha':r['receipt_sha'],
   'target_sha':dg(q),'revision':revision,'cert':cert,'label':r['label'],'no_physical_origin':True})
 return {'id':uid,'label':r['label'],'source':source,'mode':'YCHILD_REUSE'}

def fallback(k,j,uid,q):
 require(j.valid(q),'FALLBACK_G1')
 result=k.paid(j,uid,q,'FULL')
 r=k.c.execute('SELECT receipt_sha FROM paid WHERE id=?',(uid,)).fetchone()
 k.c.execute('INSERT INTO h_routes VALUES(?,?,?,?,?,?,?,?,?)',('ROUTE:'+uid,'PAID_ORIGIN',uid,None,0,js(q),result,r['receipt_sha'],r['receipt_sha']))
 event(k.c,'JOINT','C6H_ORIGIN_FALLBACK',{'id':'ROUTE:'+uid,'paid_id':uid,'label':result,'q_sha':dg(q)})
 return {'id':'ROUTE:'+uid,'label':result,'mode':'PAID_ORIGIN'}

def run(work,code):
 work=Path(work);code=Path(code)
 require(not work.exists(),'WORK_ALREADY_EXISTS');work.mkdir(parents=True)
 k=JointKernel(work/'UNIFIED_C6H.sqlite');actors=[];j=None
 try:
  g=Graph(code,work/'LIVE_GRAPH');actors.append(g)
  s=SQL(code,work/'LIVE_SQL');actors.append(s)
  parent_g=exercise(k,g,work);parent_s=exercise(k,s,work)
  require(parent_g['ack']==parent_s['ack']==2,'PARENT_NO_LIVE_CERTIFIED_EFFECTS')
  j=StructuralJoin(code,work/'LIVE_JOIN',g,s,k)
  k.epoch('JOINT',j.epoch,j.source_sha)
  k.c.executescript('''CREATE TABLE h_routes(id TEXT PRIMARY KEY,kind TEXT,source_id TEXT,certificate TEXT,
   revision INTEGER,coord TEXT,label TEXT,source_sha TEXT,receiver_sha TEXT);
   CREATE TABLE h_delta(id TEXT PRIMARY KEY,fields TEXT,coord TEXT,label TEXT,
   graph_stage INTEGER,sql_stage INTEGER,graph_receipt TEXT,sql_receipt TEXT);
   CREATE TABLE h_source(key TEXT PRIMARY KEY,value TEXT);''')
  # E1-sourced component checkpoints. Each source is a real physical origin.
  bridge=Bridge(j,g,s,code,work)
  oldneg=bounded_pair(j.g0,{**j.s0,'requested':6})
  yn=k.paid(j,'C6H:OLDNEG',oldneg,'FULL')
  y1=k.paid(bridge,'C6H:JOIN:E1',j.e1,'SOURCE')
  require(yn=='DENY' and y1=='ALLOW','PRECHANGE_OLD_SIGNATURE')
  e1src=bridge.src
  for key,value in [('E1_SOURCE_POINT',j.e1),('GRAPH_SOURCE',e1src['graph_source']),
       ('SQL_SOURCE',e1src['sql_source']),('GRAPH_EPOCH',g.epoch),('SQL_EPOCH',s.epoch),('JOIN_EPOCH',j.epoch)]:
   k.c.execute('INSERT INTO h_source VALUES(?,?)',(key,js(value)))
  oldhs=fit(old_models(),[(oldneg,yn),(j.e1,y1)])
  require(len(oldhs)==2,'OLD_H_TWO')
  k.publish(j,1,oldhs,['C6H:OLDNEG','C6H:JOIN:E1'])
  oldcert=k.certify(j,1,j.allow0,'ALLOW','C6H:JOIN:E1')
  oldissue=novel(j,k,j.allow0)
  k.cross_issue(j,'C6H:OLD:DELIVERED',oldissue,1,oldcert)
  require(k.cross_deliver(j,'C6H:OLD:DELIVERED')=='CREATED','OLD_Y1_PRODUCTION_DELIVERED')
  pending=novel(j,k,j.allow0)
  k.cross_issue(j,'C6H:OLD:PENDING',pending,1,oldcert)
  phase=j.flip()
  event(k.c,'JOINT','C6H_ADMIN_SHIFT',{'ack_sha':dg(phase),'unannounced_to_learner':True})
  # Isolated wrong-result consumption BEFORE the physical E2 reference.
  diag=sqlite3.connect(work/'WRONG_DIAGNOSTIC.sqlite')
  diag.execute('CREATE TABLE wrong(id TEXT PRIMARY KEY,source_issue TEXT,old_label TEXT,reference TEXT,production INT)')
  diag.execute('INSERT INTO wrong VALUES(?,?,?,?,?)',('WRONG_Y1','C6H:OLD:DELIVERED',y1,None,0))
  diag.commit();diag.close()
  event(k.c,'JOINT','C6H_DIAGNOSTIC_Y1_CONSUMED',{'source_issue':'C6H:OLD:DELIVERED','label':y1,'production':False})
  k.consume_wrong('JOINT',y1)
  mask_all=frozenset(KEYS);e2=target(j.e1,mask_all)
  y2=k.paid(bridge,'JOINT:E2',e2,'DELTA_SUBSET','C6H:JOIN:E1')
  require(y2=='DENY' and bridge.entries[-1]['graph_stage']==2 and bridge.entries[-1]['sql_stage']==2,'PHYSICAL_E2')
  diag=sqlite3.connect(work/'WRONG_DIAGNOSTIC.sqlite');diag.execute('UPDATE wrong SET reference=? WHERE id=?',(y2,'WRONG_Y1'));diag.commit();diag.close()
  k.diagnostic('JOINT',y1,y2)
  revoked,cancelled=quarantine(k,'C6H_PAID_E2_MISMATCH','JOINT:E2')
  require(revoked>=1 and cancelled>=1,'SCOPED_QUARANTINE_FAILED')
  try:k.cross_deliver(j,'C6H:OLD:PENDING')
  except AssertionError:pass
  else:raise AssertionError('STOP_C6H_STALE_DELIVERY')
  # Physical new-phase E1 is a complete source observation, separate from
  # any use of its old label. Learner never receives the service's policy.
  ynew=k.paid(j,'C6H:PH1:E1',j.e1,'FULL')
  require(ynew=='ALLOW','NEW_PHASE_E1_LABEL')
  observations=[(j.e1,ynew),(e2,y2)]
  require(fit(old_models(),observations)==[],'OLD_GRAMMAR_NOT_FALSIFIED')
  allnew,derivation=synth(observations);require(len(allnew)==4,'NEW_FAMILY_FOUR')
  subset_points={mask:target(j.e1,mask) for n in range(1,len(KEYS)+1) for mask in itertools.combinations(KEYS,n)}
  require(len(subset_points)==15 and len({dg(p) for p in subset_points.values()})==15,'DELTA_EXHAUSTIVE_15')
  # Two chosen contrasts restore the original discriminating repair pathway.
  mgraph=('g.credit',);msql=('s.locked',)
  yg=k.paid(bridge,'C6H:SUB:G_CREDIT',subset_points[mgraph],'DELTA_SUBSET','C6H:JOIN:E1')
  observations.append((subset_points[mgraph],yg));two=fit(allnew,observations)
  require(len(two)==2,'AFTER_GRAPH_DELTA_TWO_H')
  k.publish(j,2,two,['C6H:PH1:E1','JOINT:E2','C6H:SUB:G_CREDIT'],parent=1)
  ys=k.paid(bridge,'C6H:SUB:S_LOCKED',subset_points[msql],'DELTA_SUBSET','C6H:JOIN:E1')
  observations.append((subset_points[msql],ys));one=fit(two,observations)
  require(len(one)==1 and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28,'NEW_OPERATOR_ONE')
  paid_subsets={tuple(KEYS):('JOINT:E2',y2),mgraph:('C6H:SUB:G_CREDIT',yg),msql:('C6H:SUB:S_LOCKED',ys)}
  for mask in sorted(subset_points,key=lambda t:(len(t),t)):
   if mask in paid_subsets:continue
   ident='C6H:SUB:'+''.join('1' if x in mask else '0' for x in KEYS)
   y=k.paid(bridge,ident,subset_points[mask],'DELTA_SUBSET','C6H:JOIN:E1')
   require(fit(one,[(subset_points[mask],y)])==one,'CROSS_H_NOT_FIT_SUBSET_'+str(mask))
   paid_subsets[mask]=(ident,y);observations.append((subset_points[mask],y))
  require(len(paid_subsets)==15 and set(paid_subsets)==set(subset_points),'SUBSETS_COMPLETE')
  # Physical contrast beyond the E1->E2 delta is required to anchor a nontrivial
  # ALLOW child region. The DENY child comes directly from a CP-subset origin.
  allowed=bounded_pair({**j.g0,'credit':29},{**j.s0,'locked':1})
  ya=k.paid(bridge,'C6H:ANCHOR:ALLOW',allowed,'DELTA_SUBSET','C6H:JOIN:E1')
  require(ya=='ALLOW' and fit(one,[(allowed,ya)])==one,'ALLOW_ANCHOR_PHYSICAL')
  observations.append((allowed,ya))
  k.publish(j,3,one,['C6H:PH1:E1','JOINT:E2','C6H:SUB:G_CREDIT',
      'C6H:SUB:S_LOCKED','C6H:ANCHOR:ALLOW'],parent=2)
  ca=k.certify(j,3,j.allow1,'ALLOW','C6H:ANCHOR:ALLOW')
  cd=k.certify(j,3,j.deny1,'DENY','C6H:SUB:S_LOCKED')
  # Multiple legal CP mutations, including invalid version/context. An old CP2
  # must force the frozen selector down to CP1; no legal CP must fail closed.
  source=bridge.src['graph_source'];catalog=bridge.src['graph_catalog']
  _,_,_,selected_old,old_plan=plan(g.proto,source,catalog,['credit'],{'credit':27},'CP2_OLD_VERSION',None)
  require(selected_old and selected_old['stage_index']==1,'OLD_VERSION_MUST_FALL_TO_CP1')
  before=len(g.http.events)
  _,actual_cp1=execute(g.proto,source,catalog,['credit'],{'credit':27},'CP2_OLD_VERSION',g.http)
  require(actual_cp1 and actual_cp1['stage']==1 and len(g.http.events)==before+3,'PHYSICAL_CP1_SUFFIX')
  fixture_origin=json.loads((g.work/'GRAPH_ORIGIN.jsonl').read_text().splitlines()[-1])
  _,_,_,unavailable,rejected=plan(g.proto,source,catalog,['credit'],{'credit':27},'ALL_BAD_CONTEXT',None)
  require(unavailable is None and rejected['error']=='NO_LEGAL_E1_CHECKPOINT','NO_LEGAL_CHECKPOINT_REFUSAL')
  (work/'CP_FIXTURE_C6H.json').write_text(js({'old_version_selected_stage':1,'old_version_label':actual_cp1['label'],
      'graph_start':before+1,'graph_end':len(g.http.events),'origin_receipt':fixture_origin,
      'old_version_plan':old_plan,'all_bad_context_plan':rejected,'no_legal_checkpoint_refused':True})+'\n')
  # Two distinct class members are executed via the corresponding Ychild rather
  # than paying again for the origin. Physically paid postchecks happen *after* ACK.
  qa=novel(j,k,j.allow1)
  qd=novel(j,k,j.deny1)
  ra=route_child(k,j,work,'C6H:ROUTE:ALLOW',qa,3,ca,'C6H:ANCHOR:ALLOW')
  rd=route_child(k,j,work,'C6H:ROUTE:DENY',qd,3,cd,'C6H:SUB:S_LOCKED')
  k.post(j,'C6H:ROUTE:ALLOW');k.post(j,'C6H:ROUTE:DENY')
  # A request for which there is no child certificate uses a new physical
  # origin. It is *not* silently assigned a Ychild by H consensus.
  fq=bounded_pair({**j.g0,'credit':27},{**j.s0,'locked':2})
  fb=fallback(k,j,'C6H:FALLBACK:PAID',fq)
  require(fb['label']=='DENY','PAID_FALLBACK_RESULT')
  # Durable subset attestations: all 15 are independent JOIN origin invocations.
  byid={r['id']:r for r in bridge.entries}
  for mask,(id,label) in paid_subsets.items():
   r=byid[id]
   require(label==r['label'],'BRIDGE_LABEL_MISMATCH')
   k.c.execute('INSERT INTO h_delta VALUES(?,?,?,?,?,?,?,?)',(id,js(list(mask)),js(subset_points[mask]),label,
      r['graph_stage'],r['sql_stage'],r['graph_receipt_sha'],r['sql_receipt_sha']))
  (work/'BRIDGE_C6H_RECORDS.jsonl').write_text('\n'.join(js(x) for x in bridge.entries)+'\n')
  k.shutdown()
  report={'status':'PASS_LOCAL_C6H_FROZEN_CP_SUBSETS_REAL_YCHILD',
   'source_e1_sha':dg(j.e1),'all_four_delta_fields':list(KEYS),'nonempty_subsets_physically_paid':len(paid_subsets),
   'source_checkpoint_counts':{'GRAPH':3,'SQL':2},'graph_cp1_fixture_paid':True,
   'not_legal_cp_refused':True,'structural_h':[len(old_models()),len(allnew),len(two),len(one)],
   'source_ychild':{'ALLOW':'C6H:ANCHOR:ALLOW','DENY':'C6H:SUB:S_LOCKED'},
   'production_ychild_reuses':[ra,rd],'paid_origin_fallback':fb,
   'postchecks_paid':2,'parent_unrelated_active_at_routes':True,
   'no_paid_origin_during_ychild_issue':True,'old_pending_cancelled':True,
   'different_semantic_point_from_source_child':True,
   'limitations':['ASFILED_PARTIAL_NOT_FULL_P1','NO_WRONG_PRODUCTION_Y1_PRE_SHIFT_ONLY_DIAGNOSTIC',
     'BOUNDED_FOUR_FIELD_DELTA_15_SUBSETS','FROZEN_GRAPH_CP1_CP2_CP3','KNOWN_TRUSTED_JOIN_POLICY_FOR_PROOFS',
     'ONE_HOST_NO_DISTRIBUTED_ATTESTATION','REUSE_ONLY_WITH_CURRENT_REVISION_SOURCE_PROOF',
     'NO_FULL_CONTEXT_VERSION_SPACE','NO_PRIVATE_HELDOUT_OR_SOTA_ADVANTAGE_CLAIM']}
  (work/'RUN_REPORT_C6H.json').write_text(js(report)+'\n')
  print(js(report),flush=True)
  return report
 finally:
  if j is not None:
   try:j.stop()
   except Exception as e:print('STOP_C6H_JOIN_CLEANUP '+repr(e),file=sys.stderr)
  for a in reversed(actors):
   try:a.stop()
   except Exception as e:print('STOP_C6H_COMPONENT_CLEANUP '+repr(e),file=sys.stderr)
  k.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();run(a.work,a.code)
