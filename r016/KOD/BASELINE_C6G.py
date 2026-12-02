"""Independently implemented active learner with its own probe selector.
No imports from GRAMMAR_C6G, JOIN_SERVICE_C6G or certifier.
This is a strong matched-budget *version-space* reference, NOT a full SOTA result.
"""
from __future__ import annotations
import itertools,hashlib,json

def signature(q):return q['graph']['amount']-q['sql']['requested']
def columns(q):
 g=q['graph'];s=q['sql']
 return {'credit':g['credit'],'locked':s['locked'],'credit_minus_locked':g['credit']-s['locked']}
def label(h,q):
 if signature(q)!=23:return 'DENY'
 v=columns(q)[h['col']];return 'ALLOW' if (v>=h['cut'] if h['sign']=='>=' else v<=h['cut']) else 'DENY'
def independent_models(seed):
 a,b=seed[:2];yes,no=(a,b) if a[1]=='ALLOW' else (b,a)
 out=[]
 for col in sorted(columns(yes[0])):
  good=columns(yes[0])[col];bad=columns(no[0])[col]
  if good==bad:continue
  sign='>=' if good>bad else '<='
  cut_range=range(bad+1,good+1) if sign=='>=' else range(good,bad)
  for cut in cut_range:
   h={'col':col,'sign':sign,'cut':cut}
   if all(label(h,q)==v for q,v in seed):out.append(h)
 return out
def choose(models,previous):
 seen={json.dumps(q,sort_keys=True) for q,_ in previous}
 g={'balance':68,'credit':28,'amount':28,'vip':True};s={'stock':14,'reserved':1,'locked':0,'requested':5}
 options=[]
 for credit,locked in itertools.product(range(26,31),range(4)):
  point={'graph':{**g,'credit':credit},'sql':{**s,'locked':locked}}
  if json.dumps(point,sort_keys=True) in seen:continue
  votes=[label(h,point) for h in models];a=votes.count('ALLOW');b=votes.count('DENY')
  if a and b:options.append((-min(a,b),-a*b,credit,locked,point))
 return min(options)[-1] if options else None
def run(k,j,seed):
 observed=seed[:];models=independent_models(observed);counts=[len(models)]
 assert len(models)>=2
 for i in range(5):
  if len(models)<=1:break
  point=choose(models,observed)
  if point is None:break
  physical=k.paid(j,f'JOINT:INDEPENDENT_BASELINE:{i}',point,'BASELINE_OWN_QUERY')
  observed.append((point,physical))
  models=[h for h in models if all(label(h,p)==v for p,v in observed)]
  counts.append(len(models))
  assert models
 return {'status':'COMPLETED','initial':counts[0],'counts':counts,'paid_queries':len(observed)-len(seed),
   'survivors':models,'independent_selector':True,'source_paid_ids':[f'JOINT:INDEPENDENT_BASELINE:{i}' for i in range(len(observed)-len(seed))]}
