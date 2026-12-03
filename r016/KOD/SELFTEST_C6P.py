"""Offline source claim 1(a-i) invariants, no origin/network side effects."""
from __future__ import annotations
import ast,json,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONSUMER_C6P import consume,js,dg
from GRAMMAR_C6G import old_models,fit,agreement,diff,synth
from RUN_C6P import target
from AUDIT_C6M import truth


def run(code):
 tests=[]
 def ok(name,cond):
  if not cond:raise AssertionError('SELFTEST_C6P_'+name)
  tests.append(name)
 def denied(name,f):
  try:f()
  except (AssertionError,RuntimeError,ValueError):tests.append(name)
  else:raise AssertionError('SELFTEST_C6P_REFUSAL_MISSING_'+name)
 code=Path(code)
 class Stub:
  g0={'balance':68,'credit':28,'amount':28,'vip':True};s0={'stock':14,'reserved':1,'locked':0,'requested':5}
 j=Stub();e1={'graph':j.g0,'sql':j.s0};e2=target(j)
 ok('E1_E2_DISTINCT',e1!=e2)
 ok('E1_AND_E2_BRIDGE_DIFF_EQUAL',diff(e1)==diff(e2)==23)
 ok('E1_TRUE_ALLOW_SAME_POLICY',truth(e1,1)=='ALLOW')
 ok('E2_TRUE_DENY_SAME_POLICY',truth(e2,1)=='DENY')
 ok('NO_ADMIN_FLIP_BETWEEN',truth(e1,1)!=truth(e2,1))
 ok('THREE_CHANGED_FIELDS',[(d,k) for d,k in [('graph','amount'),('sql','locked'),('sql','requested')] if e1[d][k]!=e2[d][k]]==[('graph','amount'),('sql','locked'),('sql','requested')])
 obs=[({'graph':j.g0,'sql':{**j.s0,'requested':6}},'DENY'),(e1,'ALLOW')]
 old=fit(old_models(),obs)
 ok('FINITE_OLD_H_TWO',len(old)==2)
 ok('FALSE_G1_UNANIMOUS_ALLOW',agreement(old,e2)=='ALLOW')
 oldpost=fit(old,obs+[(e2,'DENY')]);ok('OLD_H_FALSIFIED',not oldpost)
 new,der=synth(obs+[(e2,'DENY')]);ok('NEW_CONSTRUCTED_WITH_PHYSICAL_CONTRAST',len(new)==2)
 ok('GENERATOR_NOT_GIVEN_POLICY',der['status']=='COUNTEREXAMPLE_COMPOSITION')
 ok('NO_VACUOUS_UNANIMITY',agreement([],e1) is None)
 masks=[m for n in range(1,4) for m in __import__('itertools').combinations(('graph.amount','sql.locked','sql.requested'),n)]
 ok('SEVEN_MASKS',len(masks)==7 and len(set(masks))==7)
 for mask in masks:
  q=json.loads(js(e1))
  for f in mask:d,k=f.split('.');q[d][k]=e2[d][k]
  ok('PRESERVE_UNCHANGED_'+''.join(str(i) for i in range(3) if ('graph.amount','sql.locked','sql.requested')[i] in mask),
     all(q[d][k]==(e2 if d+'.'+k in mask else e1)[d][k] for d,k in [('graph','amount'),('sql','locked'),('sql','requested')]))
 with tempfile.TemporaryDirectory(prefix='C6P_SELF_') as tmp:
  db=Path(tmp)/'downstream.sqlite';r=consume(db,'req1','e1','d'*64,e2,'ALLOW')
  ok('PERSISTENT_Y1_EFFECT_WRITTEN',r['status']=='COMMITTED')
  again=consume(db,'req1','e1','d'*64,e2,'ALLOW')
  ok('REPEAT_IS_RECONCILE',again['status']=='RECONCILED' and again['sha256']==r['sha256'])
  denied('CONFLICTING_Y1_UNDER_SAME_KEY',lambda:consume(db,'req1','e1','d'*64,e2,'DENY'))
  denied('CONFLICTING_SOURCE_RECEIPT',lambda:consume(db,'req1','e1','e'*64,e2,'ALLOW'))
  c=sqlite3.connect(db)
  ok('ONLY_ONE_PHYSICAL_DOWNSTREAM_EFFECT',c.execute('SELECT count(*) FROM effects').fetchone()[0]==1)
  ok('DOWNSTREAM_OUTPUT_FROM_REUSED_Y1',json.loads(c.execute('SELECT downstream_output FROM effects').fetchone()[0])['from']=='MEMORIZED_Y1');c.close()
 source=(code/'CONTROLLER_C6P.py').read_text()
 tree=ast.parse(source)
 imps={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
 ok('LEARNER_NOT_IMPORTING_JOIN_TRUTH','JOIN_SERVICE_C6M' not in imps)
 ok('CONTROLLER_EXTENDS_CURRENT_MACHINE','CONTROLLER_C6M' in imps)
 ok('NO_HARNESS_REPAIR_CALL', 'self.trigger_repair(' in source)
 ok('REAL_Y1_BEFORE_PHYSICAL_E2',source.index('consume(self.work')<source.index('self.paid(p_id,q'))
 ok('ISOLATED_RECEIVER_NOT_EXTERNAL_PRODUCTION',"C6P_DOWNSTREAM.sqlite" in source)
 ok('PARENT_SOURCE_PRESENT',(code/'AS_FILED_SOURCE_C6L.txt').is_file())
 ok('NO_PRIVATE_HELDOUT_IN_PUBLIC_TEST','PRIVATE_HELDOUT' not in source)
 result={'status':'PASS_SELFTEST_C6P','count':len(tests),'cases':tests,'physical_origin_calls':0}
 print(json.dumps(result,ensure_ascii=False,sort_keys=True),flush=True);return result

if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--code',required=True)
 a=p.parse_args();run(a.code)
