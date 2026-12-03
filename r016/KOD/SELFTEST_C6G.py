"""CPU-only structural grammar and trust-boundary preflight, no physical origin.
Checks the fixed public challenge and every elementary contrast before live work.
"""
from __future__ import annotations
import ast,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from GRAMMAR_C6G import old_models,fit,synth,agreement,predict,key,choose,diff
from BASELINE_C6G import independent_models,choose as baseline_choose,label as independent_label
from RUN_C6G import challenge_points
from NET_GUARD_C6G import selftest as connection_selftest

G={'balance':68,'credit':28,'amount':28,'vip':True};S={'stock':14,'reserved':1,'locked':0,'requested':5}
def pair(g,s):return {'graph':g,'sql':s}
def source(q,after):
 d=diff(q)
 return 'ALLOW' if d==23 and (not after or q['graph']['credit']-q['sql']['locked']>=28) else 'DENY'

def test(code):
 passed=[]
 def ck(name,result):
  if not result:raise AssertionError('SELFTEST_C6G_'+name)
  passed.append(name)
 e1=pair(G,S);e2=pair({**G,'credit':27},{**S,'locked':1});g_only=pair({**G,'credit':27},S);s_only=pair(G,{**S,'locked':1})
 xy=[(e1,source(e1,True)),(e2,source(e2,True))]
 ck('E1_POSITIVE',source(e1,True)=='ALLOW')
 ck('E2_NEGATIVE',source(e2,True)=='DENY')
 ck('OLD_SIGNATURE_COLLIDES',diff(e1)==diff(e2)==23)
 ck('PARENT_SIGNALS_ALLOW_IN_BOTH',G['balance']>=65 and G['balance']+G['credit']-G['amount']>=61 and S['stock']-S['reserved']-S['locked']>=S['requested'])
 ck('CREDIT_AND_LOCKED_DELTA',e1['graph']['credit']!=e2['graph']['credit'] and e1['sql']['locked']!=e2['sql']['locked'])
 ck('OLD_H_FALSIFIED',fit(old_models(),xy)==[])
 ck('OLD_INITIAL_COUNT',len(old_models())==16)
 hs,diag=synth(xy)
 ck('DYNAMIC_H_4',len(hs)==4 and diag['generated']==4)
 ck('FEATURES_3',diag['features']==['g.credit','g.credit-s.locked','s.locked'])
 ck('LEARNER_UNAWARE_POLICY',diag['from_paid_contrast'])
 ck('H_IDS_DISTINCT',len({h['id'] for h in hs})==4)
 ck('FIRST_CANDIDATES_CONSISTENT',all(predict(h,q)==y for h in hs for q,y in xy))
 ck('GRAPH_ONLY_DENY',source(g_only,True)=='DENY')
 after=fit(hs,[(g_only,'DENY')]);ck('TWO_H_AFTER_GRAPH_ONLY',len(after)==2)
 ck('TWO_H_AMBIGUOUS_AT_SQL_ONLY',agreement(after,s_only) is None)
 ck('SQL_ONLY_DENY',source(s_only,True)=='DENY')
 final=fit(after,[(s_only,'DENY')]);ck('FINAL_ONE_H',len(final)==1)
 ck('FINAL_NEW_BINARY_OPERATOR',final[0]['feature']=='g.credit-s.locked')
 ck('FINAL_THRESHOLD_28',final[0]['threshold']==28)
 ck('FINAL_OPERATOR_NOT_OLD_GRAMMAR',final[0]['kind']!='OLD_INTERVAL')
 ck('FINAL_E1',agreement(final,e1)=='ALLOW')
 ck('FINAL_E2',agreement(final,e2)=='DENY')
 ck('FINAL_DIFFERENCE_22',agreement(final,pair(G,{**S,'requested':6}))=='DENY')
 ck('OLD_E2_AFTER_SHIFT_FALSE',all(predict(h,e2)=='ALLOW' for h in fit(old_models(),[(e1,'ALLOW')])))
 new=pair({**G,'credit':29},{**S,'locked':1})
 ck('NEW_CROSS_POSITIVE',source(new,True)=='ALLOW' and agreement(final,new)=='ALLOW')
 ck('NONEMPTY_CHALLENGE',len(challenge_points())==1024)
 pts=challenge_points()
 ck('CHALLENGE_1024_UNIQUE',len({key(q) for q in pts})==1024)
 ck('CHALLENGE_ALL_MARGINAL_GRAPH_OK',all(q['graph']['balance']>=65 and q['graph']['balance']+q['graph']['credit']-q['graph']['amount']>=61 for q in pts))
 ck('CHALLENGE_ALL_MARGINAL_SQL_OK',all(q['sql']['stock']-q['sql']['reserved']-q['sql']['locked']>=q['sql']['requested'] for q in pts))
 ck('CHALLENGE_PRECHANGE_STATIC_ALLOW',all(source(q,False)=='ALLOW' for q in pts))
 ck('CHALLENGE_P1_NO_FALSE',all(agreement(final,q)==source(q,True) for q in pts))
 ck('CHALLENGE_STATIC_HAS_COUNTEREXAMPLES',sum(source(q,True)=='DENY' for q in pts)==773)
 other=independent_models(xy)
 ck('INDEPENDENT_BASELINE_4',len(other)==4)
 ck('INDEPENDENT_SELECTOR_EXISTS',baseline_choose(other,xy) is not None)
 ck('INDEPENDENT_METHOD_NOT_SAME_SOURCE',hashlib.sha256((code/'GRAMMAR_C6G.py').read_bytes()).hexdigest()!=hashlib.sha256((code/'BASELINE_C6G.py').read_bytes()).hexdigest())
 ck('LEARNER_IMPORTS_NO_SERVICE',not any('SERVICE_C6G' in str(n) or 'JOIN_SERVICE_C6G' in str(n) for n in ast.walk(ast.parse((code/'GRAMMAR_C6G.py').read_text()))))
 net=connection_selftest()
 ck('CONNECT_ONLY_SELFTEST_6',net['status']=='PASS_NET_GUARD_SELFTEST' and net['count']==6)
 for mod in ['SERVICE_C5H.py','SERVICE_SQL_C6C.py','RUN_M3B.py','CP_C5R.py','KERNEL_C6D.py','JOINT_C6E.py','native_src/WORKER_R064A.py']:
  ck('PINNED_ORIGINAL_'+mod.replace('/','_'),(code/mod).is_file())
 result={'status':'PASS_SELFTEST_C6G','count':len(passed),'cases':passed}
 print(json.dumps(result,sort_keys=True),flush=True)
 return result
if __name__=='__main__':test(Path(__file__).resolve().parent)
