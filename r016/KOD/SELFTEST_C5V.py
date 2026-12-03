"""C5V preflight: unit assertions only; no external service/HTTP."""
from __future__ import annotations
import hashlib,json,ast,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from LANGUAGE_C5U import COARSE,PLAN,generate,refine,fit,predict,validation_points
from FAMILY_C5U import BOX,DENY_BOX,inside,G1,consensus
R=Path(__file__).resolve().parent
passed=[]
def ck(name,condition):
    if not condition:raise AssertionError('SELFTEST_C5V_'+name)
    passed.append(name)

ck('COARSE_23',len(generate(COARSE))==23)
new=refine(COARSE)
ck('REFINED_38',len(generate(new))==38)
ck('PARENT_BINDING',new['parent_spec_sha256']==hashlib.sha256(json.dumps(COARSE,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())
ck('SAME_BALANCE_AXIS',new['balance_thresholds']==COARSE['balance_thresholds'])
ck('MIDPOINT_ONLY',new['combined_thresholds']==[58,59,60,61,62,63,64])
ck('DETERMINISTIC_PLAN',refine(COARSE)==refine(COARSE))
ck('NO_EAGER_TRUE_MODEL',{'id':'R_65_61','kind':'REL','b':65,'t':61} not in generate(COARSE))
ck('TRUE_MODEL_AVAILABLE_IN_REFINEMENT',{'id':'R_65_61','kind':'REL','b':65,'t':61} in generate(new))
ck('CONTEXT_DENIES',predict({'id':'R_65_61','kind':'REL','b':65,'t':61},{'balance':68,'credit':28,'amount':28,'vip':False})=='DENY')
ck('TWO_COORDINATE_DEPENDENCE',predict({'id':'R_65_61','kind':'REL','b':65,'t':61},{'balance':65,'credit':25,'amount':29,'vip':True})=='ALLOW' and predict({'id':'R_65_61','kind':'REL','b':65,'t':61},{'balance':65,'credit':24,'amount':29,'vip':True})=='DENY')
ck('ALLOW_BOX_IN_OLD_G1',all(BOX[k][0]>=G1[k][0] and BOX[k][1]<=G1[k][1] for k in ('balance','credit','amount')))
ck('DENY_BOX_IN_OLD_G1',all(DENY_BOX[k][0]>=G1[k][0] and DENY_BOX[k][1]<=G1[k][1] for k in ('balance','credit','amount')))
ck('EMPTY_CONSENSUS_NOT_AUTHORITY',consensus([],{'balance':68,'credit':28,'amount':29,'vip':True}) is None)
ck('VALIDATION_DECLARED_POLICY',PLAN['max_hypotheses']>=len(generate(new)))
ck('STRICT_BOOLEAN_SCOPE',not inside({'balance':68,'credit':28,'amount':29,'vip':1},BOX))
ck('SOURCE_G1_UNCHANGED',G1['balance']==[63,70])
code=(R/'LANGUAGE_C5U.py').read_text()
tree=ast.parse(code)
imports=[node.module for node in ast.walk(tree) if isinstance(node,ast.ImportFrom)]
ck('LEARNER_NO_PRIVATE_POLICY_IMPORT',not any(n and ('COMMON_C5R' in n or 'SERVICE_C5H' in n or 'FAMILY_C5U' in n) for n in imports))
for m in ('RUN_C5T','AUDIT_C5T','FAMILY_C5U','GATE_C5U','CLIENT_C5R','WORKER_C5R'):
    ck('NATIVE_MODULE_'+m,(R/(m+'.py')).is_file())
print('C5V_SELFTEST='+str(len(passed))+'_OF_'+str(len(passed))+'_PASS')
print(json.dumps({'status':'PASS_C5V_PREFLIGHT','tests':passed},ensure_ascii=False,sort_keys=True))
