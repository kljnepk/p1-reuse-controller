"""Inherited 84 tests plus bounded language tests. No physical origin calls."""
from pathlib import Path
import copy,json,sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import SELFTEST_C5T
from LANGUAGE_C5U import PLAN,COARSE,refine,generate,predict,fit,consensus,validation_points,dg,js

def main():
    SELFTEST_C5T.main();cases=[]
    def test(name,ok):
        if not ok:raise AssertionError('SELFTEST_C5U_'+name)
        cases.append(name)
    def bad(name,fn):
        try:fn()
        except (ValueError,KeyError):cases.append(name)
        else:raise AssertionError('SELFTEST_C5U_ACCEPTED_'+name)
    fine=refine(COARSE);old=generate(COARSE);new=generate(fine)
    test('coarse_unchanged_23',len(old)==23)
    test('bounded_refinement_38',len(new)==38)
    test('exactly_15_new_models',len({h['id'] for h in new}-{h['id'] for h in old})==15)
    test('coarse_models_retained_as_candidates_not_survivors',{h['id'] for h in old}<={h['id'] for h in new})
    test('unique_model_ids',len({h['id'] for h in new})==len(new))
    test('unchanged_balance_axis',fine['balance_thresholds']==COARSE['balance_thresholds'])
    test('unchanged_external_bounds',(fine['combined_thresholds'][0],fine['combined_thresholds'][-1])==(COARSE['combined_thresholds'][0],COARSE['combined_thresholds'][-1]))
    test('midpoints_all_gaps',set(fine['combined_thresholds'])-set(COARSE['combined_thresholds'])=={(a+b)//2 for a,b in zip(COARSE['combined_thresholds'],COARSE['combined_thresholds'][1:])})
    test('parent_spec_bound',fine['parent_spec_sha256']==dg(COARSE))
    test('policy_bound',fine['plan_sha256']==dg(PLAN))
    test('saturated_grid_no_more_values',refine(fine)['combined_thresholds']==fine['combined_thresholds'])
    for name,values in [('bool_threshold',[False,2]),('unsorted',[2,1]),('duplicate',[1,1]),('empty',[])]:
        s=copy.deepcopy(COARSE);s['combined_thresholds']=values;bad(name,lambda s=s:refine(s))
    huge=copy.deepcopy(COARSE);huge['balance_thresholds']=list(range(100));bad('budget_limit',lambda:refine(huge))
    q={'balance':10,'credit':5,'amount':3,'vip':True};h={'id':'UNIT','kind':'REL','b':10,'t':12}
    test('relational_predicate_allow',predict(h,q)=='ALLOW')
    test('relational_predicate_deny',predict(h,{**q,'credit':4})=='DENY')
    test('vip_false_denies',predict(h,{**q,'vip':False})=='DENY')
    test('empty_family_not_truth',consensus([],q) is None)
    test('contradictory_data_no_model',fit([(q,'ALLOW'),(q,'DENY')],[h])==[])
    test('majority_not_consensus',consensus([h,h,{**h,'t':13}],q) is None)
    g={'balance':[9,12],'credit':[4,8],'amount':[2,4],'vip':True}
    pts=validation_points([h],{dg(q)},g,q)
    test('both_validation_labels',set(pts)=={'ALLOW','DENY'} and all(predict(h,p)==label for label,p in pts.items()))
    test('validation_not_seen',all(p!=q for p in pts.values()))
    test('validation_deterministic',pts==validation_points([h],{dg(q)},g,q))
    bad('no_candidate_no_validation',lambda:validation_points([],{dg(q)},g,q))
    n=84+len(cases)
    print('C5U_SELFTEST='+str(n)+'_OF_'+str(n)+'_PASS',flush=True)
    print(js({'status':'PASS_SELFTEST_C5U','inherited_cases':84,'new_cases':cases,'physical_origin_calls':0}),flush=True)
if __name__=='__main__':main()
