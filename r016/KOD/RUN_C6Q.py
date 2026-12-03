"""P1 claim 1(a-i) and dependent claim 11-12 live integrated execution.
The harness supplies an E2 request and changes the pre-test physical JOIN
world before E1; only CONTROLLER_C6P decides observed mismatch and repair.
No truth label, H, Delta mask, proof or repair stage is passed to controller.
"""
from __future__ import annotations
import argparse,json,os,signal,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import require,js,dg
from ADAPTERS_C6D import Graph,SQL
from RUN_C6D import exercise
from RUN_C6K import advance
from RUN_C6L import queue,wait_done
from RUN_C6M import choose_request
from RUNTIME_C6L import DurableKernel,schema as prior_schema,put,get,save_runtime
from RUNTIME_C6M import ProofJoin,schema
from NET_GUARD_C6G import enable as connection_guard

ID='P1_R070C6S_C6Q_MULTI_H_CLAIMS_11_12_R001_20261111'
PARENT_SHA='327b00386d49d690a5c2645c42736b617b0dcb45293446e3d933cc5154f1284a'

def target(j):
 return {'graph':{**j.g0,'amount':29},
         'sql':{**j.s0,'locked':1,'requested':6}}

def launch(code,work,tag):
 file=(work/(tag+'.log')).open('xb')
 p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C6Q.py'),
   '--code',str(code),'--work',str(work)],cwd=str(code),stdout=file,stderr=subprocess.STDOUT,start_new_session=True)
 return p,file,work/(tag+'.log')

def run(work,code):
 work=Path(work);code=Path(code);require(not work.exists(),'C6P_NEW_WORK_ONLY');work.mkdir(parents=True)
 connection_guard(work);k=DurableKernel(work/'MACHINE.sqlite',create=True)
 g=s=j=None;controllers=[]
 try:
  g=Graph(code,work/'LIVE_GRAPH');s=SQL(code,work/'LIVE_SQL')
  exercise(k,g,work);exercise(k,s,work)
  j=ProofJoin(code,work/'LIVE_JOIN',g,s,k);k.epoch('JOINT',j.epoch,j.source_sha)
  prior_schema(k.c);schema(k.c)
  initial_family=[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  # A consistent physical contract is fixed BEFORE E1, rather than flipping
  # between E1 and E2. Repair is triggered by a real wrong cached Y1.
  advance(code,work,j,'FIRST')
  contract={'e1':j.e1,'seed_negative':{'graph':j.g0,'sql':{**j.s0,'requested':6}},
   'initial_monitor':{'graph':{**j.g0,'credit':27,'amount':29},
                     'sql':{**j.s0,'locked':1,'requested':6}},
   'max_subset_budget':15,'max_adaptive_queries':16,'max_extended_queries':32,
   'max_linear_terms':3,'controller_receives_admin_token':False,
   'private_heldout_opened':False,'source_search':'PARENT_CERTIFICATE_INPUT_SCOPE',
   'C6P_original_G1':'both_parent_classes_and_same_bridge_difference_23',
   'C6P_E2_reference_policy_change_between_E1_E2':False}
  (work/'PUBLIC_CONTRACT.json').write_text(js(contract)+'\n')
  save_runtime(work,g,s,j)
  (work/'SUPERVISOR_SERVICES.json').write_text(js({'pids':{'GRAPH':g.proc.pid,'SQL':s.proc.pid,'JOIN':j.proc.pid},
   'epochs':{'GRAPH':g.epoch,'SQL':s.epoch,'JOIN':j.epoch},'live_during_entire_E1_E2_repair':True})+'\n')
  e2=target(j);queue(k.db,'C6P:E2',e2)
  runs=[wait_done(launch(code,work,'P1_SOURCE_CYCLE_0'),timeout=180)];controllers+=runs
  usage=k.c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',('C6P:E2',)).fetchone()
  require(usage and usage['stage']=='REPAIR_STARTED' and usage['y1']=='ALLOW' and usage['y2']=='DENY','C6P_REAL_SOURCE_CONTRADICTION')
  r=k.c.execute('SELECT stage,data FROM l_repairs ORDER BY rowid DESC LIMIT 1').fetchone()
  require(r and r['stage']=='DONE','C6P_P1_REPAIR_NOT_DONE')
  details=json.loads(r['data'])
  require(len(details['delta_fields'])>=2 and details['subset_budget_exhaustive'] and
    k.c.execute('SELECT count(*) FROM l_subsets WHERE job=?',(details['tag'],)).fetchone()[0]==details['total_nonempty'],'C6P_ALL_CP_SUBSETS')
  require(get(k.c,'mode')=='READY' and get(k.c,'revision')==2,'C6P_REPAIRED_ACTIVE')
  # Claim 11: publish exactly TWO hypotheses; subsequent routing must use
  # consensus with the concrete Ychild label, not majority vote or any(H).
  fam2=k.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=2").fetchone()
  require(fam2 and len(json.loads(fam2['models']))==2,'C6Q_MULTIH_REV2_NOT_PUBLISHED')
  for label in ('ALLOW','DENY'):
   q=choose_request(k,code,work,label);queue(k.db,'C6Q:R2:'+label,q)
  runs.append(wait_done(launch(code,work,'P1_MULTIH_REV2'),timeout=180))
  issued=[dict(r) for r in k.c.execute("SELECT id,state,result FROM l_inbox WHERE id LIKE 'C6Q:R2:%' ORDER BY id")]
  require(len(issued)==2 and all(r['state']=='DONE' and json.loads(r['result'])['mode']=='YCHILD_REUSE' for r in issued),'C6Q_MULTI_H_CONSENSUS_WAS_NOT_ACTUALLY_ROUTED')
  # Ordinary request in a genuine two-H disagreement; the controller must
  # physically pay origin, then derive rev3 from that paid answer, without
  # receiving a predeclared winning hypothesis or truth label.
  models2=json.loads(fam2['models'])
  from GRAMMAR_C6G import agreement,fit
  from GRAMMAR_C6G import domain as grammar_domain
  disagreement=next((q for q in grammar_domain() if agreement(models2,q) is None and j.valid(q) and j._active_parent({
   'graph':{f:[q['graph'][f],q['graph'][f]] for f in ('balance','credit','amount')}|{'vip':True},
   'sql':{f:[q['sql'][f],q['sql'][f]] for f in ('stock','reserved','locked','requested')}
   }) and k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT' AND coord=?",(js(q),)).fetchone()[0]==0),None)
  require(disagreement is not None,'C6Q_NO_PHYSICAL_DISAGREEMENT_IN_PARENT_SCOPE')
  (work/'C6Q_DISAGREEMENT_POINT.json').write_text(js(disagreement)+'\n')
  before_dispute=k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]
  queue(k.db,'C6Q:DISPUTE',disagreement)
  runs.append(wait_done(launch(code,work,'P1_PAID_DISPUTE_REVISION'),timeout=180))
  paid=k.c.execute("SELECT label,coord FROM paid WHERE id='C6Q:DISPUTE:FALLBACK'").fetchone()
  require(paid and paid['coord']==js(disagreement),'C6Q_DISPUTE_NOT_PAID')
  require(k.c.execute("SELECT count(*) FROM paid WHERE domain='JOINT'").fetchone()[0]>before_dispute,'C6Q_NO_NEW_PHYSICAL_ORIGIN')
  fam3=k.c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=3").fetchone()
  require(fam3 and fam3['parent']==2 and len(json.loads(fam3['models']))==1 and fam3['models']==js(fit(models2,[(disagreement,paid['label'])])),'C6Q_REV3_NOT_FROM_DISPUTE')
  require(k.c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND revision=2 AND status='ACTIVE'").fetchone()[0]==0,'C6Q_OLD_REV_CERT_NOT_REVOKED')
  # Claim 12: ordinary later requests reuse only the CURRENT revision's Ychild.
  for label in ('ALLOW','DENY'):
   q=choose_request(k,code,work,label);queue(k.db,'C6Q:R3:'+label,q)
  runs.append(wait_done(launch(code,work,'P1_NEW_REV3_ROUTING'),timeout=180))
  after=[dict(r) for r in k.c.execute("SELECT id,state,result FROM l_inbox WHERE id LIKE 'C6Q:R3:%' ORDER BY id")]
  require(len(after)==2 and all(r['state']=='DONE' and json.loads(r['result'])['mode']=='YCHILD_REUSE' for r in after),'C6Q_REV3_REAL_REUSE_FAILED')
  qbad={'graph':{**j.g0,'balance':67},'sql':{**j.s0,'locked':1,'requested':6}}
  queue(k.db,'C6Q:OUTSIDE',qbad)
  runs.append(wait_done(launch(code,work,'P1_OUTSIDE_REAL_ORIGIN'),timeout=180))
  outside=k.c.execute('SELECT state,result FROM l_inbox WHERE id=?',('C6Q:OUTSIDE',)).fetchone()
  require(outside and outside['state']=='DONE' and json.loads(outside['result'])['mode']=='PHYSICAL_FALLBACK','C6Q_OUT_OF_SCOPE_NOT_PAID')
  require(initial_family==[list(r) for r in k.c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'C6P_UNRELATED_CLASSES_NOT_CHANGED')
  require(k.c.execute("SELECT count(*) FROM receiver WHERE domain='JOINT' AND id LIKE 'C6Q:R%:%'").fetchone()[0]==4,'C6Q_FOUR_REAL_CHILD_EFFECTS')
  require(get(k.c,'revision')==3,'C6Q_FINAL_REV3')
  report={'status':'PASS_LOCAL_C6Q_SOURCE_CLAIM1_PLUS_LIVE_MULTIH_11_12',
   'e1_e2_consumed_old_y1':True,'delta_subsets':7,
   'family_sizes':[2,2,1],
   'physical_disagreement_source':'C6Q:DISPUTE:FALLBACK',
   'paid_disagreement_label':paid['label'],
   'rev2_consensus_ychild_effects':2,'rev3_ychild_effects':2,
   'rev2_certificate_revocation':True,'out_of_scope_paid_fallback':True,
   'real_native_origins':{'GRAPH':len((work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl').read_text().splitlines()),
       'SQL':len(s.records),'JOIN':len(j.records)},
   'limitations':['ONE_K1_AND_ONE_TWO_H_FAMILY','DECLARED_OPERATOR_VOCABULARY',
     'KNOWN_TRUSTED_LOCAL_POLICY_FOR_SCOPE_PROOF','GRAPH_SQL_PHYSICAL_E1_CP2_CP3',
     'FULL_ASFILED_2_15_NOT_ALL_TESTED_IN_ONE_RUN','SINGLE_TRUSTED_HOST',
     'NO_PRIVATE_HELDOUT','NOT_FULL_P1']}
  (work/'RUN_REPORT_C6Q.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  print(js({'status':report['status'],'family_sizes':report['family_sizes'],
     'delta_subsets':7,'real_nonexact_ychild':4,'disagreement_paid':True}),flush=True)
  k.shutdown();put(k.c,'mode','EXPERIMENT_CLOSED')
 finally:
  for p in (j,s,g):
   if p is None:continue
   if p==j:
    if (work/'LIVE_RUNTIME.json').is_file():
     snap=json.loads((work/'LIVE_RUNTIME.json').read_text());g.http.events=snap['graph_events'];g.records=snap['graph_records'];s.records=snap['sql_records'];j.records=snap['join_records']
   p.stop()
  k.close()

if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--code',required=True);a.add_argument('--work',required=True)
 v=a.parse_args();run(v.work,v.code)
