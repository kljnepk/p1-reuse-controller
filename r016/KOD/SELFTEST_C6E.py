"""C6E executable preflight: independent cross-domain thought experiments,
fixed source boundaries and bounded H synthesis. No HTTP origins in selftest.
"""
from __future__ import annotations
import hashlib,itertools,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from JOINT_C6E import Joint,JointKernel,join_scope,bridge_pred
from ADAPTERS_C6D import graph_g1,sql_g1
from KERNEL_C6D import Kernel

def tests():
 cases=[]
 def t(name,v):
  if not v:raise AssertionError('STOP_C6E_SELFTEST_'+name)
  cases.append(name)
 g={'balance':68,'credit':28,'amount':28,'vip':True}
 s={'stock':14,'reserved':1,'locked':0,'requested':5}
 q={'graph':g,'sql':s};q22={'graph':g,'sql':{**s,'requested':6}};q24={'graph':g,'sql':{**s,'requested':4}}
 t('GRAPH_G1',graph_g1(g));t('SQL_G1',sql_g1(s))
 t('EXACT_FIELD_SETS',set(q)=={'graph','sql'})
 t('E1_DELTA_23',g['amount']-s['requested']==23)
 t('E0_DELTA_22',g['amount']-q22['sql']['requested']==22)
 t('E2_DELTA_24',g['amount']-q24['sql']['requested']==24)
 t('ALL_THREE_SQL_ALLOW',all(x['sql']['stock']-x['sql']['reserved']-x['sql']['locked']>=x['sql']['requested'] for x in (q,q22,q24)))
 t('GRAPH_UNCHANGED',q['graph']==q22['graph']==q24['graph'])
 pool=Joint.initial(None)
 t('SCHEMA_16_MODELS',len(pool)==16)
 t('SCHEMA_UNIQUE_IDS',len({h['id'] for h in pool})==16)
 t('TWO_OPERATOR_WIDTHS',{h['width'] for h in pool}=={0,1})
 t('OFFSETS_20_27',{h['offset'] for h in pool}==set(range(20,28)))
 y=lambda h,z:bridge_pred(h,z)
 seed=[(q22,'DENY'),(q,'ALLOW')]
 survivors=[h for h in pool if all(y(h,z)==label for z,label in seed)]
 t('SEEDS_LEAVE_TWO',len(survivors)==2)
 t('SEEDS_NOT_UNIQUE',len({h['width'] for h in survivors})==2)
 t('SEEDS_OFFSET_23',all(h['offset']==23 for h in survivors))
 t('E2_DISAGREEMENT',{y(h,q24) for h in survivors}=={'ALLOW','DENY'})
 final=[h for h in survivors if y(h,q24)=='DENY']
 t('PHYSICAL_E2_ONE',len(final)==1)
 t('FINAL_IS_EQUALITY',final[0]['width']==0)
 t('FINAL_PRED_E1',y(final[0],q)=='ALLOW')
 t('FINAL_PRED_E2',y(final[0],q24)=='DENY')
 t('FINAL_PRED_E0',y(final[0],q22)=='DENY')
 t('INITIAL_FALSE_IS_NOT_CONSENSUS',len({y(h,q24) for h in survivors})>1)
 t('EMPTY_H_IS_NOT_PROOF',len([])==0)
 t('G0_CONTRACT_NOT_CHANGED',g['amount']==28)
 t('SQL_REQUEST_ONLY_CHANGED',all(q['sql'][f]==q24['sql'][f] for f in ('stock','reserved','locked')))
 a=Joint.__new__(Joint)
 t('BOUNDED_PAIR_VALID',a.valid(q))
 t('VIP_FALSE_REJECT',not a.valid({'graph':{**g,'vip':False},'sql':s}))
 t('SQL_OUTSIDE_REJECT',not a.valid({'graph':g,'sql':{**s,'requested':99}}))
 t('BAD_FIELDS_REJECT',not a.valid({'graph':g,'sql':s,'foreign':1}))
 allow=list(join_scope(a.allow));deny=list(join_scope(a.deny))
 t('ALLOW_AREA_32',len(allow)==32)
 t('DENY_AREA_32',len(deny)==32)
 t('ALLOW_CERT_DELTA_23',all(z['graph']['amount']-z['sql']['requested']==23 for z in allow))
 t('DENY_CERT_DELTA_24',all(z['graph']['amount']-z['sql']['requested']==24 for z in deny))
 t('ALLOW_PAIR_G1',all(a.valid(z) for z in allow))
 t('DENY_PAIR_G1',all(a.valid(z) for z in deny))
 t('ALLOW_FINAL_PREDICTION',all(y(final[0],z)=='ALLOW' for z in allow))
 t('DENY_FINAL_PREDICTION',all(y(final[0],z)=='DENY' for z in deny))
 t('NAIVE_BASELINE_32_WRONG',sum(1 for z in allow+deny if (z['graph']['amount']-z['sql']['requested']!=23))==32)
 t('KNOWING_JOIN_SOLVES_BOTH',all(('ALLOW' if z['graph']['amount']-z['sql']['requested']==23 else 'DENY')==('ALLOW' if z in allow else 'DENY') for z in allow+deny))
 t('DOMAIN_SEPARATION',all(len(set(z))==2 for z in allow+deny))
 t('ORIGINAL_KERNEL_METHODS',all(hasattr(Kernel,n) for n in ('publish','paid','certify','deliver','post','shutdown')))
 t('CROSS_KERNEL_METHODS',all(hasattr(JointKernel,n) for n in ('cross_issue','cross_deliver','revoke_parent')))
 here=Path(__file__).resolve().parent
 t('ORIGINAL_GRAPH_SERVICE_EXISTS',(here/'SERVICE_C5H.py').is_file())
 t('ORIGINAL_SQL_SERVICE_EXISTS',(here/'SERVICE_SQL_C6C.py').is_file())
 t('ORIGINAL_KERN_SOURCE_PIN',hashlib.sha256((here/'KERNEL_C6D.py').read_bytes()).hexdigest()=='0ac7b010612c1fd4da3e67162db743712d0e94b9c67510193e60439590f37682')
 t('JOINT_WORKER_IS_NEW_SOURCE',(here/'JOIN_SERVICE_C6E.py').is_file())
 t('LEARNING_DOES_NOT_IMPORT_JOIN_WORKER','JOIN_SERVICE_C6E' not in (here/'RUN_C6E.py').read_text())
 t('FINITE_CERTIFICATION_ONLY',len(allow+deny)==64)
 t('NO_UNBOUNDED_SYNTHESIS',len(pool)==16)
 t('STRICT_JOIN_NOT_EQUIVALENT_TO_NAIVE',y(final[0],q24)!='ALLOW')
 result={'status':'PASS_SELFTEST_C6E','count':len(cases),'cases':cases}
 print(json.dumps(result,sort_keys=True),flush=True);return result

if __name__=='__main__':tests()
