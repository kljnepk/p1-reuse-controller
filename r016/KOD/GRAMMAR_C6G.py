"""Finite, counterexample-triggered structural grammar; NO origin or policy import.

The input is only a set of paid (point,label) observations. The public operator
vocabulary is projections, cross-domain subtraction, threshold >= and <=,
and conjunction with the established bridge signature. No target threshold or
policy is manually seeded as a candidate.
"""
from __future__ import annotations

def diff(q):return q['graph']['amount']-q['sql']['requested']
def feats(q):
 g,s=q['graph'],q['sql']
 return {'g.credit':g['credit'],'s.locked':s['locked'],
  'g.credit-s.locked':g['credit']-s['locked']}
def old_models():return [{'kind':'OLD_INTERVAL','offset':o,'width':w,'id':f'OLD_{o}_{w}'} for o in range(20,28) for w in (0,1)]
def predict(h,q):
 if h['kind']=='OLD_INTERVAL':return 'ALLOW' if h['offset']<=diff(q)<=h['offset']+h['width'] else 'DENY'
 if diff(q)!=23:return 'DENY'
 v=feats(q)[h['feature']]
 return 'ALLOW' if (v>=h['threshold'] if h['op']=='>=' else v<=h['threshold']) else 'DENY'
def fit(hs,obs):return [h for h in hs if all(predict(h,q)==y for q,y in obs)]
def collision(obs):
 for i,(p,a) in enumerate(obs):
  for q,b in obs[i+1:]:
   if diff(p)==diff(q) and a!=b:return p,a,q,b
 return None
def synth(obs):
 pair=collision(obs)
 if pair is None:return [],{'status':'NO_COLLISION'}
 p,la,q,lb=pair
 positive,negative=(p,q) if la=='ALLOW' else (q,p)
 fa=feats(positive);fb=feats(negative)
 models=[];features=[]
 for feature in sorted(fa):
  if fa[feature]==fb[feature]:continue
  features.append(feature)
  if fa[feature]>fb[feature]:
   op='>=';cuts=range(fb[feature]+1,fa[feature]+1)
  else:
   op='<=';cuts=range(fa[feature],fb[feature])
  for threshold in cuts:
   h={'kind':'NEW_COMPOSED','feature':feature,'op':op,'threshold':threshold,
      'id':f'{feature}_{op}_{threshold}'}
   if all(predict(h,pt)==y for pt,y in obs):models.append(h)
 return sorted(models,key=lambda h:h['id']),{'status':'COUNTEREXAMPLE_COMPOSITION',
     'features':features,'generated':len(models),'from_paid_contrast':True}
def agreement(hs,q):
 if not hs:return None
 out={predict(h,q) for h in hs}
 return next(iter(out)) if len(out)==1 else None
def domain():
 baseg={'balance':68,'credit':28,'amount':28,'vip':True}
 bases={'stock':14,'reserved':1,'locked':0,'requested':5}
 for credit in range(26,31):
  for locked in range(0,4):
   yield {'graph':{**baseg,'credit':credit},'sql':{**bases,'locked':locked}}
def choose(models,observations):
 seen={key(q) for q,_ in observations};choices=[]
 for q in domain():
  if key(q) in seen:continue
  yes=sum(predict(h,q)=='ALLOW' for h in models);no=len(models)-yes
  if yes and no:choices.append((-min(yes,no),-yes*no,key(q),q))
 return min(choices)[3] if choices else None
def key(q):return tuple(q['graph'][x] for x in ('balance','credit','amount'))+tuple(q['sql'][x] for x in ('stock','reserved','locked','requested'))
