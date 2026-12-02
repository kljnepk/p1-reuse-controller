"""C5X bounded semantics and adversarial preflight; no paid HTTP in selftest."""
from __future__ import annotations
import json,hashlib,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from LEARN_C5X import candidates,fit,choose,predict,classification,signatures,pool
from PROVE_C5X import local_policy,policy_label,region_points,proof,verify
from COMMON_C5P import G1,inside,graph
ROOT=Path(__file__).resolve().parent
cases=[]
def check(name,v):
    if not v:raise AssertionError('C5X_SELFTEST_'+name)
    cases.append(name)
check('FIXED_FINITE_56_H',len(candidates())==56)
check('MODEL_ID_UNIQUE',len({h['id'] for h in candidates()})==56)
check('NO_PRIVATE_POLICY_IMPORT', 'SERVICE_C5X' not in (ROOT/'LEARN_C5X.py').read_text() and
      'PROVE_C5X' not in (ROOT/'LEARN_C5X.py').read_text())
check('G1_FROZEN',G1=={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True})
check('GRAPH_INPUT_PRESENT',(ROOT/'INPUTS/PROTOCOL_M3B.json').is_file())
check('PARENT_ADAPTER_PRESENT',(ROOT/'RUN_C5W.py').is_file())
check('ZERO_VACUOUS_TRUTH', not candidates()==[] and all(predict(h,dict(balance=69,credit=28,amount=28,vip=False))=='DENY' for h in candidates()))
check('MAX_COMBINATION_73',max(q['balance']+q['credit']-q['amount'] for q in region_points(G1))==73)
check('NO_ALLOW_FOR_75',all(q['balance']+q['credit']-q['amount']<75 for q in region_points(G1)))
check('POOL_WELL_INSIDE_G1',all(inside(q,G1) for q in pool()))
check('NO_G1_REDEFINITION',all(inside(q,G1) for q in region_points(G1)))
policies={x:local_policy(ROOT/'SERVICE_C5X.py',x,hashlib.sha256((ROOT/'SERVICE_C5X.py').read_bytes()).hexdigest())
  for x in ('PERSISTENT_UNIDENTIFIABLE','PERSISTENT_IDENTIFIABLE')}
check('TWO_DISTINCT_PRIVATE_POLICIES',policies['PERSISTENT_UNIDENTIFIABLE']['combined_floor']!=policies['PERSISTENT_IDENTIFIABLE']['combined_floor'])
check('75_PHYSICAL_POLICY',policies['PERSISTENT_UNIDENTIFIABLE']['combined_floor']==75)
check('69_PHYSICAL_POLICY',policies['PERSISTENT_IDENTIFIABLE']['combined_floor']==69)
check('BALANCE_FLOOR_CONSTANT',all(v['balance_floor']==65 for v in policies.values()))
check('BOTH_VIP_TRUE',all(v['requires_vip'] is True for v in policies.values()))
check('TRUSTED_TEMPLATE_IS_LOCAL', 'NOT_REMOTE_ATTESTATION' in (ROOT/'SERVICE_C5X.py').read_text())
check('SERVICE_NO_MUTABLE_DRIFT_SWITCH', 'SWITCH.txt' not in (ROOT/'SERVICE_C5X.py').read_text() and '--drift' not in (ROOT/'SERVICE_C5X.py').read_text())
for threshold in (69,75):
    hs=candidates();rows=[]
    for i in range(9):
        q=choose(hs,rows)
        if q is None:break
        actual='ALLOW' if q['balance']>=65 and q['balance']+q['credit']-q['amount']>=threshold else 'DENY'
        rows.append((q,actual));hs=fit(rows)
    check(f'ADAPTIVE_TERMINATES_{threshold}',choose(hs,rows) is None)
    check(f'ADAPTIVE_WITHIN_BUDGET_{threshold}',len(rows)<=9)
    check(f'ADAPTIVE_NOT_EMPTY_{threshold}',len(hs)>0)
    check(f'ADAPTIVE_EQUIV_NOT_UNIQUE_{threshold}',classification(hs)=='OBSERVATIONALLY_EQUIVALENT_NOT_UNIQUE')
    check(f'OBSERVATIONAL_INDETERMINACY_{threshold}',len(hs)>1 and len(signatures(hs))==1)
    if threshold==75:
        check('HIGH_THRESHOLD_UNIDENTIFIED',{h['t'] for h in hs}==set(range(74,79)))
        check('HIGH_FAMILY_20',len(hs)==20)
        check('HIGH_CONSENSUS_DENY_ALL_G1',all(predict(h,q)=='DENY' for h in hs for q in region_points(G1)))
    else:
        check('LOWER_RELATIONAL_THRESHOLD_INFERRED',{h['t'] for h in hs}=={69})
        check('LOWER_BALANCE_AXIS_REMAINS_UNIDENTIFIED',{h['b'] for h in hs}==set(range(63,67)))
        check('LOWER_FAMILY_FOUR',len(hs)==4)
        ALLOW={'balance':[69,70],'credit':[28,30],'amount':[27,28],'vip':True}
        DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
        check('ALLOW_BOX_INSIDE_G1',all(inside(p,G1) for p in region_points(ALLOW)))
        check('DENY_BOX_INSIDE_G1',all(inside(p,G1) for p in region_points(DENY)))
        check('ALLOW_BOX_12',sum(1 for _ in region_points(ALLOW))==12)
        check('DENY_BOX_8',sum(1 for _ in region_points(DENY))==8)
        check('ALLOW_CONSENSUS',all(predict(h,p)=='ALLOW' for h in hs for p in region_points(ALLOW)))
        check('DENY_CONSENSUS',all(predict(h,p)=='DENY' for h in hs for p in region_points(DENY)))
        check('POLICY_ALLOW_BOX',all(policy_label(policies['PERSISTENT_IDENTIFIABLE'],p)=='ALLOW' for p in region_points(ALLOW)))
        check('POLICY_DENY_BOX',all(policy_label(policies['PERSISTENT_IDENTIFIABLE'],p)=='DENY' for p in region_points(DENY)))
print(json.dumps({'status':'PASS_SELFTEST_C5X','cases':cases,'count':len(cases)},ensure_ascii=False,sort_keys=True,separators=(',',':')))
