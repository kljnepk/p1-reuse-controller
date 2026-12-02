"""Pure preflight: synthetic challenge families, no HTTP calls or private origin imports."""
import ast,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SYNTH_C5Z import key,relsum,predict,fit,initial,signature,collision,propose_axes,synthesize,choose,consensus,normalize_for_legacy,scope

B={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True}
A={'balance':68,'credit':30,'amount':30,'vip':True}
D={'balance':68,'credit':27,'amount':27,'vip':True}
cases=[]
def test(name,p):
    if not p:raise AssertionError('SELFTEST_C5Z_'+name)
    cases.append(name)
def oracle(p):
    return 'ALLOW' if p['vip'] and p['balance']>=65 and relsum(p)>=67 and p['credit']>=29 else 'DENY'
obs=[(A,oracle(A)),(D,oracle(D))]
test('E1_E2_DIFFERENT_LABELS',obs[0][1]=='ALLOW' and obs[1][1]=='DENY')
test('SAME_BALANCE',A['balance']==D['balance'])
test('SAME_RELATIONAL_SUM',relsum(A)==relsum(D))
test('OLD_32',len(initial(B))==32)
test('OLD_FALSIFIED',fit(initial(B),obs)==[])
test('CONTRAST_EXISTS',collision(obs) is not None)
test('DERIVE_CHANGED_AXES',propose_axes(obs)==['amount','credit'])
hs,deriv=synthesize(obs,B)
test('DYNAMIC_CANDIDATES_252',len(hs)==252)
test('OPERATOR_COMPOSITION_FROM_COUNTEREXAMPLE',deriv['source']=='COUNTEREXAMPLE_DIFF_AND_OPERATOR_COMPOSITION')
test('AXIS_NOT_FIXED_TO_CREDIT',set(h['axis'] for h in hs)=={'amount','credit'})
test('MODELS_HAVE_UNIQUE_IDS',len({h['id'] for h in hs})==len(hs))
counts=[len(hs)]
for i in range(8):
    p=choose(hs,obs,B)
    test('ADAPTIVE_QUERY_'+str(i),p is not None)
    obs.append((p,oracle(p)))
    hs=fit(hs,obs);counts.append(len(hs))
test('MODEL_ELIMINATION_COUNTS',counts==[252,126,63,33,16,8,4,2,1])
test('ONE_UNAMBIGUOUS_H',len(hs)==1)
test('NO_FURTHER_DIFFERENTIATOR',choose(hs,obs,B) is None)
test('RECOVERED_FEATURE_CREDIT',hs[0]['axis']=='credit')
test('RECOVERED_STRUCTURE',tuple(hs[0][k] for k in ('b','t','q'))==(65,67,29))
test('LEGACY_SOURCE_ADAPTER',normalize_for_legacy(hs[0])=={'id':'C_65_67_29','kind':'REL_CREDIT','b':65,'t':67,'q':29})
test('NON_CREDIT_MODEL_REFUSED',normalize_for_legacy({'kind':'SYNTH_FEATURE','axis':'amount','b':65,'t':67,'q':29}) is None)
test('H_EMPTY_HAS_NO_CONSENSUS',consensus([],A) is None)
test('CONSENSUS_ALLOW',consensus(hs,A)=='ALLOW')
test('CONSENSUS_DENY',consensus(hs,D)=='DENY')
test('OBSERVED_FITS_ALL',all(predict(hs[0],p)==y for p,y in obs))
test('FINITE_PUBLIC_SCOPE',len(list(scope(B)))==8*11*6)
test('NO_FEATURE_CREATION_WITHOUT_CONTRAST',synthesize([(A,'ALLOW')],B)[0]==[])
test('NO_OPERATOR_TRIGGER_ON_SAME_RESULT',collision([(A,'ALLOW'),(D,'ALLOW')]) is None)
# Different fixture, same public operator vocabulary: amount explains observation rather than credit.
def alt(p):return 'ALLOW' if p['vip'] and p['balance']>=65 and relsum(p)>=67 and p['amount']>=29 else 'DENY'
other=[(A,alt(A)),(D,alt(D))];test('ALTERNATE_TARGET_SEEDS_OPPOSE',other[0][1]!=other[1][1]);hm,_=synthesize(other,B)
for i in range(24):
    p=choose(hm,other,B)
    if p is None:break
    other.append((p,alt(p)));hm=fit(hm,other)
test('ALTERNATE_TARGET_LEARNS_AMOUNT',bool(hm) and all(h['axis']=='amount' for h in hm))
test('ALTERNATE_TARGET_NOT_IMPLICIT_CREDIT',all(h['axis']!='credit' for h in hm))
# Contradictory same coordinate yields empty family even if candidate grammar extended.
conflict=obs+[(obs[0][0],'DENY')]
test('CONTRADICTORY_DATA_REMOVES_H',fit(hs,conflict)==[])
test('CONTRADICTORY_DATA_NO_CONSENSUS',consensus(fit(hs,conflict),A) is None)
source=(Path(__file__).parent/'SYNTH_C5Z.py').read_text()
tree=ast.parse(source)
imports=[n for n in ast.walk(tree) if isinstance(n,(ast.Import,ast.ImportFrom))]
imported=' '.join(str(x.__dict__) for x in imports)
test('NO_POLICY_OR_SERVICE_IMPORT',all(x not in imported for x in ('PROVE_C5Y','SERVICE_C5Y','RUN_C5Y','policy')))
try:
    synthesize([(A,'ALLOW'),(D,'DENY')],B,cap=5)
    cap_rejected=False
except ValueError:
    cap_rejected=True
test('BUDGET_CAP_REJECTS',cap_rejected)
print(json.dumps({'status':'PASS_SELFTEST_C5Z','count':len(cases),'cases':cases},sort_keys=True))
