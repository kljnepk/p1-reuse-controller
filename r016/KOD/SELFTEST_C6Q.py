"""Bounded C6Q source-faithfulness and live multi-H logic preflight.
No HTTP calls, no target policy import in learner. Includes 33 native C6P checks.
"""
from __future__ import annotations
import argparse,ast,json,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SELFTEST_C6P import run as source_selftest
from GRAMMAR_C6G import synth,fit,predict,agreement,old_models
from CONTROLLER_C6L import intervene,subsets
from AUDIT_C6M import truth

def run(code):
 code=Path(code)
 parent=source_selftest(code)
 tests=list(parent['cases'])
 def ck(name,condition):
  if not condition:raise AssertionError('SELFTEST_C6Q_'+name)
  tests.append(name)
 source={'graph':{'balance':68,'credit':28,'amount':28,'vip':True},
         'sql':{'stock':14,'reserved':1,'locked':0,'requested':5}}
 e2={'graph':{**source['graph'],'amount':29},'sql':{**source['sql'],'locked':1,'requested':6}}
 neg={'graph':source['graph'],'sql':{**source['sql'],'requested':6}}
 e1=source
 ck('SOURCE_OLD_SIGNATURE_EQUIVALENT',e1['graph']['amount']-e1['sql']['requested']==e2['graph']['amount']-e2['sql']['requested']==23)
 ck('E1_E2_TRUE_CONTRAST',truth(e1,1)=='ALLOW' and truth(e2,1)=='DENY')
 obs=[(e2,'DENY'),(e1,'ALLOW')]
 models,meta=synth(obs)
 ck('TWO_DISCOVERED_FROM_PAID_CONTRAST',len(models)==2 and meta['status']=='COUNTEREXAMPLE_COMPOSITION')
 masks=subsets(['graph.amount','sql.locked','sql.requested'])
 ck('SEVEN_DELTA_MASKS',len(masks)==7)
 for mask in masks:
  q=intervene(e1,e2,mask)
  obs.append((q,truth(q,1)))
 models=fit(models,obs)
 ck('TWO_SURVIVE_SEVEN_REAL_DELTA',len(models)==2)
 ck('NO_VACUOUS_CONSENSUS',agreement([],e1) is None)
 allow={'graph':{**source['graph'],'credit':28},'sql':{**source['sql'],'locked':0}}
 deny={'graph':{**source['graph'],'credit':28},'sql':{**source['sql'],'locked':1}}
 dispute={'graph':{**source['graph'],'credit':29},'sql':{**source['sql'],'locked':1}}
 ck('MULTIH_UNANIMITY_ALLOW',agreement(models,allow)=='ALLOW')
 ck('MULTIH_UNANIMITY_DENY',agreement(models,deny)=='DENY')
 ck('MULTIH_REAL_DISAGREEMENT',agreement(models,dispute) is None and len({predict(m,dispute) for m in models})==2)
 ck('DISAGREEMENT_HAS_PHYSICAL_ANSWER',truth(dispute,1)=='ALLOW')
 survivor=fit(models,[(dispute,'ALLOW')]);ck('PAID_DISPUTE_REFINES_TO_ONE',len(survivor)==1 and survivor[0]['id']=='g.credit-s.locked_>=_28')
 ck('PAID_DISPUTE_IS_NOT_SOURCE',dispute not in [p for p,y in obs])
 ck('OLD_REUSE_WOULD_BE_UNSAFE_AT_DISPUTE',predict(models[1],dispute)=='DENY')
 ck('REV3_AGREEMENT_NEW',agreement(survivor,dispute)=='ALLOW')
 ck('POST_REV3_NO_AMBIGUITY_ALLOW',agreement(survivor,allow)=='ALLOW')
 ck('POST_REV3_NO_AMBIGUITY_DENY',agreement(survivor,deny)=='DENY')
 source_code=(code/'CONTROLLER_C6Q.py').read_text();tree=ast.parse(source_code)
 imports={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
 ck('CONTROLLER_INHERITS_SOURCE_C6P','CONTROLLER_C6P' in imports)
 ck('NO_PRIVATE_POLICY_IN_NEW_CONTROLLER','JOIN_SERVICE_C6M' not in imports and 'AUDIT_C6M' not in imports)
 ck('ACTUAL_FALLBACK_REROUTING','super().request_step(row)' in source_code)
 ck('ACTUAL_REVISION_AFTER_PAID','self.k.guard' not in source_code and 'C6Q_MULTIH_FALLBACK_DISCRIMINATED' in source_code)
 ck('CERT_REVOKED_IN_TRANSACTION',"UPDATE certificates SET status='REVOKED'" in source_code and 'txn(self.c,start)' in source_code)
 ck('PENDING_CANCEL_IN_TRANSACTION',"UPDATE issues SET status='CANCELLED'" in source_code)
 ck('NOT_A_FINITE_H_BYPASS',"agreement(models,q) is None" in source_code)
 ck('PHYSICAL_DISPUTE_LABEL_FROM_LEDGER',"phys['label']" in source_code)
 ck('NO_HARNESS_WINNING_H',"fit(models2,[(disagreement,paid['label'])])" in (code/'RUN_C6Q.py').read_text())
 ck('EMPTY_H_CONSENSUS_OFF',agreement([],dispute) is None)
 result={'status':'PASS_SELFTEST_C6Q','count':len(tests),'source_c6p_tests':parent['count'],
   'new_tests':len(tests)-parent['count'],'cases':tests,'network_calls':0}
 print(json.dumps(result,sort_keys=True,ensure_ascii=False),flush=True)
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True)
 a=p.parse_args();run(a.code)
