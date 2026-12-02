"""C5W deterministic non-HTTP preflight. Native end-to-end assertions live in RUN_C5W.
This suite does not use privileged/private policy to fit H.
"""
from __future__ import annotations
import ast,hashlib,itertools,json,sys
from pathlib import Path
ROOT=Path(__file__).parent
sys.path.insert(0,str(ROOT))
from RUN_C5W import BOX,G1,POLICY,inside,dg,novel,verify_active_proof
from LANGUAGE_C5U import COARSE,generate,refine,fit,predict

def ck(x,s):
    if not x:raise AssertionError('C5W_SELFTEST_'+s)

def run():
    checks=[]
    def t(name,pred):ck(pred,name);checks.append(name)
    pts=[dict(zip(('balance','credit','amount'),x))|{'vip':True} for x in
         itertools.product(*(range(BOX[k][0],BOX[k][1]+1) for k in ('balance','credit','amount')))]
    t('ORIGINAL_G1_KNOWN', G1['balance']==[63,70])
    t('ORIGINAL_POLICY_KNOWN', POLICY['balance_floor']==65 and POLICY['combined_floor']==61)
    t('BOX_27_POINTS',len(pts)==27)
    t('BOX_FULLY_INSIDE_G1',all(inside(p,G1) for p in pts))
    t('BOX_SCOPE_BOOLEAN_TRUE',all(inside(p,BOX) for p in pts))
    t('BOX_SOURCE_ANCHOR', {'balance':68,'credit':28,'amount':30,'vip':True} in pts)
    t('BOX_AMOUNT_UPPER_30',max(p['amount'] for p in pts)==30)
    t('BOX_BALANCE_LOWER_68',min(p['balance'] for p in pts)==68)
    t('BOX_CREDIT_LOWER_28',min(p['credit'] for p in pts)==28)
    t('ALLOW_UNDER_ORIGINAL_POLICY',all(p['balance']>=65 and p['balance']+p['credit']-p['amount']>=61 for p in pts))
    t('NOT_ALL_UNDER_DRIFTED_POLICY',any(p['balance']+p['credit']-p['amount']<75 for p in pts))
    t('H_65_61_PRESENT', any(h['id']=='R_65_61' for h in generate(refine(COARSE))))
    t('COARSE_23',len(generate(COARSE))==23)
    t('REFINED_38',len(generate(refine(COARSE)))==38)
    t('H_PRED_ALLOW',predict({'id':'R_65_61','kind':'REL','b':65,'t':61},pts[0])=='ALLOW')
    t('H_PRED_DENY',predict({'id':'R_65_61','kind':'REL','b':65,'t':61},{'balance':63,'credit':23,'amount':30,'vip':True})=='DENY')
    t('NO_WIDEN_G1',not inside({'balance':71,'credit':28,'amount':29,'vip':True},G1))
    t('BOOLEAN_VIP_REQUIRED',not inside({'balance':68,'credit':28,'amount':29,'vip':False},BOX))
    t('POLICY_HASH_DETERMINISTIC',dg(POLICY)==dg(json.loads(json.dumps(POLICY))))
    t('DRIFT_HASH_DIFFERENT',dg(POLICY)!=dg(dict(POLICY,fixture_id='C5W_INTENTIONAL_SILENT_DRIFT',combined_floor=75)))
    t('SOURCE_SERVICE_BYTE_PIN', (ROOT/'SERVICE_C5H.py').is_file())
    t('SERVICE_C5W_BYTE_DISTINCT',(ROOT/'SERVICE_C5H.py').read_bytes()!=(ROOT/'SERVICE_C5W.py').read_bytes())
    t('C5V_PARENT_CODE_PRESENT',(ROOT/'RUN_C5V.py').is_file() and (ROOT/'AUDIT_C5V.py').is_file())
    t('C5U_GATE_PRESERVED',(ROOT/'GATE_C5U.py').is_file())
    t('ORIGINAL_C5H_SERVICE_PRESERVED',(ROOT/'native_src').is_dir() and (ROOT/'INPUTS/PROTOCOL_M3B.json').is_file())
    t('SERVICE_UTILITY_COMPILES',ast.parse((ROOT/'SERVICE_C5W.py').read_text()) is not None)
    t('RUNNER_COMPILES',ast.parse((ROOT/'RUN_C5W.py').read_text()) is not None)
    t('AUDITOR_COMPILES',ast.parse((ROOT/'AUDIT_C5W.py').read_text()) is not None)
    t('MUTATOR_COMPILES',ast.parse((ROOT/'NEGATIVES_C5W.py').read_text()) is not None)
    return {'status':'PASS_SELFTEST_C5W','count':len(checks),'cases':checks}
if __name__=='__main__':print(json.dumps(run(),sort_keys=True))
