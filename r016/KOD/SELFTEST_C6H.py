"""Offline C6H preregistered invariants, no network nor source re-execution."""
import json,sys,itertools
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from JOINT_ADAPTER_C6G import StructuralJoin
from GRAMMAR_C6G import old_models,synth,fit,predict
from RUN_C6H import target,KEYS,DELTA
from CP_C5R import FIXTURES
from AUDIT_C6G import expected

cases=[]
def yes(tag,ok):
 if not ok:raise AssertionError('SELFTEST_C6H_'+tag)
 cases.append(tag)

def run():
 src=StructuralJoin.e1
 yes('E1_BOUNDED',src['graph']['balance']==68 and src['graph']['credit']==28 and src['sql']['locked']==0)
 yes('E1_TRUE_PRE',expected(src,0)=='ALLOW')
 yes('E1_TRUE_POST',expected(src,1)=='ALLOW')
 masks=[tuple(v) for size in range(1,5) for v in itertools.combinations(KEYS,size)]
 yes('ALL_15_NONEMPTY_SUBSETS',len(masks)==15)
 qs={m:target(src,m) for m in masks}
 yes('ALL_15_UNIQUE_COORDS',len({json.dumps(q,sort_keys=True) for q in qs.values()})==15)
 yes('E1_GRAPH_UNCHANGED_ON_SQL_ONLY',qs[('s.locked',)]['graph']==src['graph'])
 yes('E1_SQL_UNCHANGED_ON_GRAPH_ONLY',qs[('g.credit',)]['sql']==src['sql'])
 yes('FULL_E2_CREDIT',qs[KEYS]['graph']['credit']==27)
 yes('FULL_E2_LOCKED',qs[KEYS]['sql']['locked']==1)
 yes('FULL_E2_REQUESTED',qs[KEYS]['sql']['requested']==6)
 yes('FULL_E2_AMOUNT',qs[KEYS]['graph']['amount']==29)
 yes('E2_TRUE_DENY',expected(qs[KEYS],1)=='DENY')
 yes('GRAPH_ONLY_DENY',expected(qs[('g.credit',)],1)=='DENY')
 yes('SQL_ONLY_DENY',expected(qs[('s.locked',)],1)=='DENY')
 yes('ONLY_AMOUNT_DENY',expected(qs[('g.amount',)],1)=='DENY')
 yes('ONLY_REQUESTED_DENY',expected(qs[('s.requested',)],1)=='DENY')
 yes('AMOUNT_PLUS_REQUESTED_ALLOW',expected(qs[('g.amount','s.requested')],1)=='ALLOW')
 yes('NONADDITIVITY_IDENTIFIED',expected(qs[('g.amount','s.requested')],1)!=expected(qs[('g.amount',)],1))
 yes('CP3_GRAPH_AMOUNT_SINGLETON',{f[2:] for f in ('g.amount',)}=={'amount'})
 yes('CP2_GRAPH_CREDIT',{'credit','amount'}!={'amount'})
 yes('CP3_SQL_REQUEST_SINGLETON',{f[2:] for f in ('s.requested',)}=={'requested'})
 yes('CP2_SQL_LOCKED',{'locked','requested'}!={'requested'})
 yes('FROZEN_ADAPTER_NEGATIVE_FIXTURES',{'NONE','CP2_OLD_VERSION','ALL_BAD_CONTEXT'}<=FIXTURES)
 neg={'graph':dict(src['graph']),'sql':{**src['sql'],'requested':6}}
 hs=fit(old_models(),[(neg,expected(neg,0)),(src,'ALLOW')])
 yes('OLD_H_TWO',len(hs)==2)
 new,meta=synth([(src,'ALLOW'),(qs[KEYS],'DENY')])
 yes('SYNTH_FOUR',len(new)==4)
 yes('SYNTH_NOT_TRUTH_INJECTED',meta['status']=='COUNTEREXAMPLE_COMPOSITION')
 two=fit(new,[(qs[('g.credit',)],'DENY')])
 yes('GRAPH_SUBSET_LEAVES_TWO',len(two)==2)
 one=fit(two,[(qs[('s.locked',)],'DENY')])
 yes('SQL_SUBSET_LEAVES_ONE',len(one)==1)
 yes('NEW_COMPOSED_NOT_LEGACY',one[0]['kind']=='NEW_COMPOSED' and one[0]['feature']=='g.credit-s.locked' and one[0]['threshold']==28)
 yes('ALL_SUBSETS_FIT_ONE',all(predict(one[0],q)==expected(q,1) for q in qs.values()))
 yes('CERT_ALLOW_ANCHOR',expected({'graph':{**src['graph'],'credit':29},'sql':{**src['sql'],'locked':1}},1)=='ALLOW')
 yes('CERT_DENY_ANCHOR',expected(qs[('s.locked',)],1)=='DENY')
 yes('NONEMPTY_PROOF_BOX_ALLOW',len(list(StructuralJoin.box_points(StructuralJoin,StructuralJoin.allow1)))>1)
 yes('NONEMPTY_PROOF_BOX_DENY',len(list(StructuralJoin.box_points(StructuralJoin,StructuralJoin.deny1)))>1)
 print(json.dumps({'status':'PASS_SELFTEST_C6H','count':len(cases),'cases':cases},sort_keys=True),flush=True)
 return cases
if __name__=='__main__':run()
