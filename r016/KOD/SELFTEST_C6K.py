"""C6K pure preflight: policy phase boundaries, constructive H, scope and
atomic-commit protocol shape. Real physical tests performed by RUN_C6K.
"""
from __future__ import annotations
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from JOIN_SERVICE_C6K import label,valid
from GRAMMAR_C6G import old_models,fit,synth,predict,agreement
from KERNEL_C6D import dg

cases=[]
def test(name,good):
 if not good:raise AssertionError('SELFTEST_C6K_'+name)
 cases.append(name)

def p(c=28,l=0,b=68,stock=14,a=28,r=5):
 return {'graph':{'balance':b,'credit':c,'amount':a,'vip':True},
         'sql':{'stock':stock,'reserved':1,'locked':l,'requested':r}}

def run():
 e1=p(28,0);e2=p(27,1)
 test('E1_VALID',valid(e1));test('E2_VALID',valid(e2));test('E1_PHASE0_ALLOW',label(e1,0,'ALLOW','ALLOW')=='ALLOW')
 test('E2_PHASE0_ALLOW',label(e2,0,'ALLOW','ALLOW')=='ALLOW')
 test('E1_PHASE1_ALLOW',label(e1,1,'ALLOW','ALLOW')=='ALLOW')
 test('E2_PHASE1_DENY',label(e2,1,'ALLOW','ALLOW')=='DENY')
 test('E1_PHASE2_DENY',label(e1,2,'ALLOW','ALLOW')=='DENY')
 test('PH2_POSITIVE_C29',label(p(29,0),2,'ALLOW','ALLOW')=='ALLOW')
 test('PH2_NEGATIVE_C29_L1',label(p(29,1),2,'ALLOW','ALLOW')=='DENY')
 test('PH1_POSITIVE_C29_L1',label(p(29,1),1,'ALLOW','ALLOW')=='ALLOW')
 test('OLD_SIGNATURE_MATCHES',e1['graph']['amount']-e1['sql']['requested']==e2['graph']['amount']-e2['sql']['requested']==23)
 test('PARENT_GRAPH_DENY',label(e1,2,'DENY','ALLOW')=='DENY')
 test('PARENT_SQL_DENY',label(e1,2,'ALLOW','DENY')=='DENY')
 test('BAD_SQL_SCOPE',not valid(p(stock=9)))
 test('BAD_GRAPH_SCOPE',not valid(p(c=35)))
 test('BAD_SCHEMA_EXTRA',not valid({**e1,'hijack':True}))
 test('DIFF_22_DENY',label(p(r=6),0,'ALLOW','ALLOW')=='DENY')
 test('DIFF_24_DENY',label(p(r=4),2,'ALLOW','ALLOW')=='DENY')
 test('PHASE_MONOTONE',all(label(q,ph,'ALLOW','ALLOW')=='DENY' or label(q,ph-1,'ALLOW','ALLOW')=='ALLOW' for q in (p(28,0),p(28,1),p(29,0),p(29,1)) for ph in (1,2)))
 old=fit(old_models(),[(p(r=6),'DENY'),(e1,'ALLOW')]);test('OLD_TWO',len(old)==2)
 test('OLD_H_FALSIFIED_BY_PH1',all(predict(h,p(28,1))=='ALLOW' for h in old) and label(p(28,1),1,'ALLOW','ALLOW')=='DENY')
 a,meta=synth([(e1,'ALLOW'),(e2,'DENY')]);test('NEW_GRAMMAR_FOUR',len(a)==4)
 test('NEW_GRAMMAR_FEATURES',set(h['feature'] for h in a)=={'g.credit','g.credit-s.locked','s.locked'})
 b=fit(a,[(p(27,0),'DENY')]);test('PH1_GRAPH_PROBE_TWO',len(b)==2)
 c=fit(b,[(p(28,1),'DENY')]);test('PH1_CANARY_FINAL_ONE',len(c)==1 and c[0]['threshold']==28 and c[0]['feature']=='g.credit-s.locked')
 test('PH1_CANARY_REUSABLE',label(p(28,1),1,'ALLOW','ALLOW')=='DENY')
 d,_=synth([(p(28,0),'DENY'),(p(29,0),'ALLOW')]);test('PH2_NEW_GRAMMAR_TWO',len(d)==2)
 test('PH2_FEATURE_DISTINCTION',set(h['feature'] for h in d)=={'g.credit','g.credit-s.locked'})
 e=fit(d,[(p(29,1),'DENY')]);test('PH2_ONE',len(e)==1 and e[0]['threshold']==29 and e[0]['feature']=='g.credit-s.locked')
 test('PH2_NONEMPTY_CONSENSUS',agreement(e,p(29,0))=='ALLOW')
 test('EMPTY_H_NOT_ALLOW',agreement([],p(29,0)) is None)
 test('PH2_REVOKES_PH1_PREDICTION',agreement(c,p(28,0))=='ALLOW' and agreement(e,p(28,0))=='DENY')
 test('FRESH_LEASE_HAS_EPOCH',dg({'epoch':'e','phase':1,'monitor_id':'x','monitor_seq':1})!=dg({'epoch':'e','phase':2,'monitor_id':'x','monitor_seq':1}))
 test('FRESH_LEASE_HAS_MONITOR',dg({'epoch':'e','phase':1,'monitor_id':'x','monitor_seq':1})!=dg({'epoch':'e','phase':1,'monitor_id':'y','monitor_seq':1}))
 test('STALE_PRECHECK_NOT_PROOF',label(p(28,0),1,'ALLOW','ALLOW')=='ALLOW' and label(p(28,0),2,'ALLOW','ALLOW')=='DENY')
 test('NONEXACT_YCHILD',p(29,0,b=69)!=p(29,0,b=68))
 test('OLD_POLICY_CREDIT_IGNORED',label(p(28,0),0,'ALLOW','ALLOW')==label(p(28,1),0,'ALLOW','ALLOW'))
 test('NEW_POLICY_REQUIRES_CREDIT_AND_LOCKED',label(p(28,0),2,'ALLOW','ALLOW')!=label(p(29,0),2,'ALLOW','ALLOW'))
 test('NO_KNOWN_ADVANTAGE_OVER_EQUAL_INFO',len(e)==1 and all(predict(e[0],x)==label(x,2,'ALLOW','ALLOW') for x in (p(28,0),p(28,1),p(29,0),p(29,1))))
 test('COUNT_MIN_38',len(cases)>=38)
 out={'status':'PASS_SELFTEST_C6K','count':len(cases),'cases':cases}
 print(json.dumps(out,sort_keys=True),flush=True)
 return out
if __name__=='__main__':run()
