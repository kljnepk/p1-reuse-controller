"""Fail-closed pure protocol and model-grammar tests, no physical HTTP calls."""
from pathlib import Path
import json,sys,ast,itertools
sys.path.insert(0,str(Path(__file__).resolve().parent))
from LEARN_C5Y import old_h,new_h,fit,consensus,choose,pred,scope
from PROVE_C5Y import points,policy,label
from COMMON_C5P import G1,inside

def ck(v,n):
    if not v:raise AssertionError('SELFTEST_C5Y_'+n)

def run():
    cases=[]
    def t(name,val):ck(val,name);cases.append(name)
    e1={'balance':68,'credit':30,'amount':30,'vip':True}
    e2={'balance':68,'credit':27,'amount':27,'vip':True}
    boxa={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
    boxd={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
    os=old_h(); ns=new_h()
    t('OLD_32',len(os)==32)
    t('NEW_128',len(ns)==128)
    t('OLD_LANGUAGE_ONE_SUM',all(set(h)=={'id','kind','b','t'} for h in os))
    t('NEW_LANGUAGE_CREDIT_AXIS',all(set(h)=={'id','kind','b','t','q'} for h in ns))
    t('MODEL_IDS_UNIQUE',len({h['id'] for h in ns})==len(ns))
    t('G1_UNCHANGED',G1=={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True})
    t('E1_G1',inside(e1,G1))
    t('E2_G1',inside(e2,G1))
    t('SAME_BALANCE',e1['balance']==e2['balance'])
    t('SAME_REL_SUM',e1['balance']+e1['credit']-e1['amount']==e2['balance']+e2['credit']-e2['amount'])
    t('DIFFERENT_CREDIT',e1['credit']!=e2['credit'])
    t('DIFFERENT_AMOUNT',e1['amount']!=e2['amount'])
    t('OLD_CAN_NEVER_DISTINGUISH',all(pred(h,e1)==pred(h,e2) for h in os))
    obs=[(e1,'ALLOW'),(e2,'DENY')]
    t('OLD_FALSIFIED',len(fit(os,obs))==0)
    new=fit(ns,obs)
    t('NEW_VIABLE',len(new)>0)
    t('TRUE_MODEL_NOT_MANUALLY_INJECTED',any(h['b']==65 and h['t']==67 and h['q']==29 for h in new))
    t('NEW_CAN_DISTINGUISH',any(pred(h,e1)!=pred(h,e2) for h in ns))
    t('ACTIVE_PROBE_EXISTS',choose(new,obs) is not None)
    t('ACTIVE_PROBE_G1',inside(choose(new,obs),G1))
    t('ALLOW_REGION_G1',all(inside(p,G1) for p in points(boxa)))
    t('DENY_REGION_G1',all(inside(p,G1) for p in points(boxd)))
    t('ALLOW_REGION_SIZE',len(list(points(boxa)))==8)
    t('DENY_REGION_SIZE',len(list(points(boxd)))==8)
    t('EMPTY_NO_CONSENSUS',consensus([],e1) is None)
    t('DISAGREEMENT_NO_CONSENSUS',consensus(ns,e1) is None)
    t('BOOL_FALSE_NOT_ALLOWED',not inside({'balance':68,'credit':30,'amount':30,'vip':False},G1))
    t('OUT_OF_G1',not inside({'balance':70,'credit':31,'amount':27,'vip':True},G1))
    pc=Path(__file__).resolve().parent/'SERVICE_C5Y.py'
    ps=policy(pc, __import__('hashlib').sha256(pc.read_bytes()).hexdigest())
    t('LOCAL_PROOF_POLICY_PIN',ps['fixture_id']=='C5Y_CREDIT_INTERACTION')
    t('E1_TRUE_LOCAL_ORIGIN_POLICY',label(ps,e1)=='ALLOW')
    t('E2_TRUE_LOCAL_ORIGIN_POLICY',label(ps,e2)=='DENY')
    t('PROOF_ALLOW_BOX',all(label(ps,p)=='ALLOW' for p in points(boxa)))
    t('PROOF_DENY_BOX',all(label(ps,p)=='DENY' for p in points(boxd)))
    t('LEARNER_SOURCE_NO_POLICY_IMPORT',all('SERVICE_C5Y' not in s and 'PROVE_C5Y' not in s for s in (Path(__file__).resolve().parent/'LEARN_C5Y.py').read_text().splitlines()))
    t('NO_FARTHER_G1_WIDEN',len(scope())>len(list(points(boxa))))
    print(json.dumps({'status':'PASS_SELFTEST_C5Y','count':len(cases),'cases':cases},sort_keys=True))
if __name__=='__main__':run()
