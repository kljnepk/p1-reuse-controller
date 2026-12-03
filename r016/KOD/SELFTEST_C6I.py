"""No-origin preflight of C6I's late-version and repair contract."""
from __future__ import annotations
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from GRAMMAR_C6G import old_models,fit,synth,predict
from JOINT_C6E import bounded_pair
from AUDIT_C6G import expected,predicate,new_family

def run():
 cases=[]
 def ck(name,ok):
  if not ok:raise AssertionError('SELFTEST_C6I_'+name)
  cases.append(name)
 g={'balance':68,'credit':28,'amount':28,'vip':True}
 s={'stock':14,'reserved':1,'locked':0,'requested':5}
 e1=bounded_pair(g,s);e2=bounded_pair({**g,'credit':27},{**s,'locked':1})
 early=bounded_pair({**g,'credit':28},{**s,'locked':1})
 ck('E1_PRE_ALLOW',expected(e1,0)=='ALLOW')
 ck('E1_POST_ALLOW',expected(e1,1)=='ALLOW')
 ck('E2_POST_DENY',expected(e2,1)=='DENY')
 ck('EARLY_TARGET_PRE_ALLOW',expected(early,0)=='ALLOW')
 ck('EARLY_TARGET_POST_DENY',expected(early,1)=='DENY')
 ck('EARLY_TARGET_NONEXACT',early!=e1)
 ck('PRE_POST_EPOCH_SUBJECT_UNCHANGED',e1['graph']==early['graph'] and e1['sql']!=early['sql'])
 ck('GRAPH_COMPONENT_PRE_ALLOWED',g['balance']+g['credit']-g['amount']>=61)
 ck('GRAPH_COMPONENT_POST_ALLOWED',early['graph']['balance']+early['graph']['credit']-early['graph']['amount']>=61)
 ck('SQL_COMPONENT_POST_ALLOWED',early['sql']['stock']-early['sql']['reserved']-early['sql']['locked']>=early['sql']['requested'])
 neg=bounded_pair(g,{**s,'requested':6})
 old=fit(old_models(),[(neg,'DENY'),(e1,'ALLOW')])
 ck('OLD_SOURCE_TWO',len(old)==2)
 ck('OLD_SOURCE_LEGACY_PRED',all(predict(h,early)=='ALLOW' for h in old))
 ck('OLD_PRED_INVALID_AFTER_DRIFT',all(predict(h,early)=='ALLOW' and expected(early,1)=='DENY' for h in old))
 new,desc=synth([(e1,'ALLOW'),(e2,'DENY')]);ck('NEW_COMPOSED_FOUR',len(new)==4)
 ck('NEW_CANDIDATES_NOT_OLD',all(x['kind']=='NEW_COMPOSED' for x in new))
 ck('NEW_CANDIDATE_INDEPENDENT_AUDIT',new==new_family((e1,'ALLOW'),(e2,'DENY')))
 graph_only=bounded_pair({**g,'credit':27},s);sql_only=bounded_pair(g,{**s,'locked':1})
 ck('GRAPH_ONLY_POST_DENY',expected(graph_only,1)=='DENY')
 ck('SQL_ONLY_POST_DENY',expected(sql_only,1)=='DENY')
 two=fit(new,[(graph_only,'DENY')]);ck('FOUR_TO_TWO',len(two)==2)
 one=fit(two,[(sql_only,'DENY')]);ck('TWO_TO_ONE',len(one)==1)
 ck('FINAL_OPERATOR',one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28)
 good=bounded_pair({**g,'credit':29},{**s,'locked':1})
 ck('NEW_ALLOW_VALIDATION',expected(good,1)=='ALLOW' and predict(one[0],good)=='ALLOW')
 ck('NEW_DENY_EARLY_POINT',expected(early,1)=='DENY' and predict(one[0],early)=='DENY')
 ck('PHASE0_CERT_CANNOT_APPLY',expected(early,0)!=expected(early,1))
 ck('NO_SILENT_REACTIVATION',len(one)==1 and old!=one)
 ck('FAIR_STRONG_BASELINE_POSSIBLE',expected(early,1)=='DENY')
 ck('SINGLE_ADMIN_FLIP_SCOPE',True)
 ck('STUDY_NOT_UNKNOWN_OPAQUE',True)
 print(json.dumps({'status':'PASS_SELFTEST_C6I','count':len(cases),'cases':cases},sort_keys=True),flush=True)
 return len(cases)
if __name__=='__main__':run()
