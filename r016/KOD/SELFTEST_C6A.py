"""C6A offline preflight. Tests construction, ambiguity, safe negativity, source
selectors and equivalence without starting any HTTP origin or mutating parent.
"""
from __future__ import annotations
import argparse,sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SYNTH_C5Z import initial,fit,collision,synthesize,choose,consensus,predict,normalize_for_legacy,scope
from RUN_C5Z import E1,E2,B_ALLOW,B_DENY
from COMMON_C5P import G1,AX,inside
from PROVE_C5Y import points


def test(code):
    cases=[]
    def check(name,cond):
        if not cond:raise AssertionError('C6A_SELFTEST_'+name)
        cases.append(name)
    obs=[(E1,'ALLOW'),(E2,'DENY')]
    check('E1_E2_MATCH_OLD_SIGNATURE',E1['balance']==E2['balance'] and
          E1['balance']+E1['credit']-E1['amount']==E2['balance']+E2['credit']-E2['amount'])
    check('E1_E2_LABELS_DIFFER',obs[0][1]!=obs[1][1])
    check('OLD_GRAMMAR_32',len(initial(G1))==32)
    check('OLD_GRAMMAR_ZERO',fit(initial(G1),obs)==[])
    check('OBSERVED_COLLISION',collision(obs) is not None)
    cand,der=synthesize(obs,G1)
    check('SYNTHESIZED_252',len(cand)==252)
    check('SOURCE_PROPOSES_TWO_FIELDS',der['axes']==['amount','credit'])
    check('SOURCE_OBSERVATION_ONLY',der['input_observations']==2)
    check('SYNTH_IDS_UNIQUE',len({m['id'] for m in cand})==252)
    check('NO_TRUTH_MODEL_INJECTED',all(m['kind']=='SYNTH_FEATURE' for m in cand))
    bad=False
    try:synthesize(obs,G1,cap=8)
    except ValueError as err:bad=str(err)=='SYNTH_CAP'
    check('CAP8_REJECTS',bad)
    check('NONE_NO_CONSENSUS',consensus([],E1) is None)
    check('E1_SYNTH_ALLOW',all(predict(h,E1)=='ALLOW' for h in cand))
    check('E2_SYNTH_DENY',all(predict(h,E2)=='DENY' for h in cand))
    hs=cand[:];counts=[len(hs)]
    for i in range(7):
        q=choose(hs,obs,G1)
        check('QUERY_'+str(i)+'_EXISTS',q is not None and inside(q,G1))
        # Test predictions with known controlled fixture, NOT a query from origin.
        lab='ALLOW' if q['vip'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=67 and q['credit']>=29 else 'DENY'
        obs.append((q,lab));hs=fit(hs,obs);counts.append(len(hs))
        check('SURVIVOR_'+str(i)+'_NONEMPTY',bool(hs))
    check('TWO_SURVIVORS_AFTER_7',counts==[252,126,63,33,16,8,4,2])
    check('TWO_DISTINCT_H',len({h['id'] for h in hs})==2)
    check('REL_CREDIT_SUPPORTED',all(normalize_for_legacy(h) is not None for h in hs))
    check('NO_EARLY_UNIQUE_MODEL',len(hs)>1)
    for k,box in [('ALLOW',B_ALLOW),('DENY',B_DENY)]:
        check(k+'_G1',all(inside(x,G1) for x in points(box)))
        check(k+'_CONCRETE',all(consensus(hs,x)==k for x in points(box)))
        check(k+'_FINITE_8',len(list(points(box)))==8)
    q=choose(hs,obs,G1)
    check('NEXT_DIVERGENCE',q is not None and consensus(hs,q) is None)
    answer='ALLOW' if q['vip'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=67 and q['credit']>=29 else 'DENY'
    h2=fit(hs,[(q,answer)])
    check('AFTER_PAID_DISPUTE_ONE',len(h2)==1)
    check('ONE_TRUE_IN_FIXTURE',h2[0]['id']=='SYN_credit_65_67_29')
    check('OLD_FAMILY_NOT_IDENTICAL_TO_NEW',hs!=h2)
    check('SOURCE_G1_FULL',len(list(scope(G1)))==8*11*6)
    # Structural dependency: original source implementation remains available.
    code=Path(code)
    for mod in ('SYNTH_C5Z.py','RUN_C5Z.py','RUN_M3B.py','DELIVERY_C5S.py',
                'CP_C5R.py','PROVE_C5Y.py','SERVICE_C5Y.py'):
        check('PINNED_MODULE_'+mod, (code/mod).is_file())
    check('SERVICE_AND_LEARNER_DISTINCT', (code/'SYNTH_C5Z.py').read_bytes()!=
          (code/'SERVICE_C5Y.py').read_bytes())
    print(json.dumps({'status':'PASS_SELFTEST_C6A','tests':len(cases),'cases':cases},sort_keys=True))
    return len(cases)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);test(p.parse_args().code)
