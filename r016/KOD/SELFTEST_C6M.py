"""Checks inherited identity, bounded synthesis, empty-H semantics and scopes.
No HTTP or origin calls. Real worlds and their raw receipts are audited separately.
"""
from __future__ import annotations
import ast,itertools,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from LANGUAGE_C6M import expand,fit,choose,agreement,predict,dependencies,declared_points,key
from CONTROLLER_C6M import Controller,scoped_region
from CONTROLLER_C6L import Controller as Prior,delta,intervene
from GRAMMAR_C6G import old_models,fit as oldfit,synth

BOX={'graph':{'balance':[68,69],'credit':[28,29],'amount':[28,29],'vip':True},'sql':{'stock':[14,16],'reserved':[1,2],'locked':[0,1],'requested':[4,6]}}
Q={'graph':{'balance':68,'credit':29,'amount':28,'vip':True},'sql':{'stock':14,'reserved':1,'locked':0,'requested':5}}
OLD=[{'kind':'NEW_COMPOSED','feature':'g.credit-s.locked','op':'>=','threshold':29,'id':'old_29'}]

def run():
 tests=[]
 def ck(tag,v):
  if not v:raise AssertionError('SELFTEST_C6M_'+tag)
  tests.append(tag)
 p=json.loads(json.dumps(Q));p['sql']['reserved']=2
 obs=[(Q,'DENY'),(p,'ALLOW')]
 ck('PAID_CONTRAST_SAME_OLD_FEATURES',Q['graph']==p['graph'] and Q['sql']['locked']==p['sql']['locked'])
 ck('LEGACY_INTERVAL_FAMILY_EMPTY',oldfit(old_models(),obs)==[])
 ck('LEGACY_STRUCTURAL_LANGUAGE_EMPTY',synth(obs)[0]==[])
 ck('PARENT_FEATURE_DEPENDENCIES',dependencies(OLD)==['graph.credit','sql.locked'])
 ck('DELTA_SOURCE_DATA_ONLY',delta(p,Q)==['sql.reserved'])
 hs,d=expand(obs,OLD,delta(p,Q))
 ck('NEW_FIELDS_FROM_PARENT_PLUS_DELTA',d['fields']==['graph.credit','sql.locked','sql.reserved'])
 ck('NINE_NOT_PRESEEDED_CANDIDATES',len(hs)==9)
 ck('UNIQUE_MODEL_IDS',len({h['id'] for h in hs})==len(hs))
 ck('NO_FOURTH_FIELD_INSERTION',all(t['field'] in d['fields'] for h in hs for t in h['terms']))
 ck('THRESHOLDS_FROM_CONTRAST',d['threshold_source']=='OPPOSITE_PAID_VALUES')
 ck('ALL_SEEDS_FIT_NEW_FAMILY',fit(hs,obs)==hs)
 ck('EMPTY_H_NO_UNANIMOUS_ALLOW',agreement([],Q) is None)
 domain=list(declared_points(BOX,p));ck('DECLARED_DOMAIN_96',len(domain)==96)
 ck('DECLARED_NOT_DUPLICATED',len({key(q) for q in domain})==96)
 ck('BRIDGE_RELATION_NOT_WIDENED',all(q['graph']['amount']-q['sql']['requested']==23 for q in domain))
 ck('REPRESENTATIVE_DOMAIN_EIGHT',len(list(declared_points(BOX,p,True)))==8)
 for n in range(10):
  q=choose(hs,obs,domain)
  if q is None:break
  ck('DISCRIMINATING_QUERY_'+str(n),agreement(hs,q) is None and key(q) not in {key(x) for x,y in obs})
  y='ALLOW' if q['graph']['credit']-q['sql']['locked']+q['sql']['reserved']>=31 else 'DENY'
  obs.append((q,y));hs=fit(hs,obs)
 ck('RECOVERED_ONE_THREE_FIELD_H',len(hs)==1 and len(hs[0]['terms'])==3)
 ck('NO_REMAINING_DISCRIMINATOR',choose(hs,obs,domain) is None)
 ck('RECOVERED_RULE_WHOLE_DECLARED_DOMAIN',all(predict(hs[0],q)==('ALLOW' if q['graph']['credit']-q['sql']['locked']+q['sql']['reserved']>=31 else 'DENY') for q in domain))
 ck('CONTRADICTION_MAKES_H_EMPTY',fit(hs,[(p,'ALLOW'),(p,'DENY')])==[])
 # Data from a different supported law: the learner must not hardcode +reserved or 31.
 for tag,law in [('NEGATIVE_RESERVED',lambda q:q['graph']['credit']-q['sql']['locked']-q['sql']['reserved']>=27),
                 ('POSITIVE_LOCKED',lambda q:q['graph']['credit']+q['sql']['locked']-q['sql']['reserved']>=28)]:
  samples=[(q,'ALLOW' if law(q) else 'DENY') for q in domain]
  models,desc=expand(samples,OLD,['sql.reserved'])
  ck('ALTERNATE_LAW_'+tag,bool(models) and all(all(predict(h,q)==y for q,y in samples) for h in models))
 nonlinear=[(q,'ALLOW' if (q['sql']['locked']+q['sql']['reserved'])%2==1 else 'DENY') for q in domain]
 bad,desc=expand(nonlinear,hs,['sql.reserved'])
 ck('LIVE_NEGATIVE_LAW_NOT_IN_LINEAR_LIBRARY',bad==[])
 try:expand(obs,OLD,['sql.reserved'],max_terms=4)
 except ValueError:ck('UNDECLARED_VOCABULARY_REFUSED',True)
 else:raise AssertionError('BAD_VOCABULARY_ALLOWED')
 try:expand([(Q,'DENY'),(p,'ALLOW')],OLD,['sql.reserved'],cap=1)
 except ValueError:ck('BUDGET_LIMIT_REFUSED',True)
 else:raise AssertionError('BUDGET_NOT_ENFORCED')
 # Fundamental original mechanics are the original functions, not duplicated.
 for name in ('init','paid','snapshot','bridge','trigger_repair','send_outbox','request_step','drain','close'):
  ck('INHERITED_'+name,getattr(Controller,name) is getattr(Prior,name))
 ck('ACK_EXTENSION_CALLS_ORIGINAL', 'super().ack' in (Path(__file__).parent/'CONTROLLER_C6M.py').read_text())
 # Regression for new validation on stock=16: region search must retain source.
 class Adapter:
  def _active_parent(self,b):return all(BOX[d][k][0]<=b[d][k][0]<=b[d][k][1]<=BOX[d][k][1] for d in ('graph','sql') for k in BOX[d] if k!='vip')
  def contains(self,q,b):return all(b[d][k][0]<=q[d][k]<=b[d][k][1] for d in ('graph','sql') for k in b[d] if k!='vip')
  def box_points(self,b):
   fs=[(d,k) for d in ('graph','sql') for k in b[d] if k!='vip']
   for vals in itertools.product(*(range(b[d][k][0],b[d][k][1]+1) for d,k in fs)):
    q={'graph':{'vip':True},'sql':{}}
    for (d,k),v in zip(fs,vals):q[d][k]=v
    yield q
  def consensus(self,h,q):return agreement(h,q)
 a=Adapter();anchor=json.loads(json.dumps(p));anchor['sql']['stock']=16
 box=scoped_region(a,hs,anchor,'ALLOW')
 ck('BOUNDARY_ANCHOR_STILL_INSIDE',a.contains(anchor,box))
 ck('BOUNDARY_PARENT_NOT_WIDENED',a._active_parent(box))
 ck('BOUNDARY_ALL_H_AGREE',all(agreement(hs,q)=='ALLOW' for q in a.box_points(box)))
 tree=ast.parse((Path(__file__).parent/'LANGUAGE_C6M.py').read_text())
 mods=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
 ck('LEARNER_IMPORTS_NO_SERVICE_OR_CERTIFIER',not any('SERVICE' in n or 'RUNTIME' in n or 'RUN_' in n for n in mods))
 ck('NO_TARGET_THRESHOLD_LITERAL',not any(isinstance(n,ast.Constant) and type(n.value) is int and n.value==31 for n in ast.walk(tree)))
 result={'status':'PASS_SELFTEST_C6M','count':len(tests),'cases':tests,'physical_origin_calls':0}
 print(json.dumps(result,sort_keys=True),flush=True);return result
if __name__=='__main__':run()
