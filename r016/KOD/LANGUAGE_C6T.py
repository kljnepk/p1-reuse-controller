"""C6Z parametric finite language in the retained reference transport adapter.
Public term/coefficient budgets; thresholds and G1 from paid contrasts.
Legacy feature parsing and transport names remain reference-profile bindings."""
from __future__ import annotations
import itertools,json,math
from GRAMMAR_C6G import predict as legacy_predict,fit as legacy_fit,synth as legacy_synth,old_models

FIELD_MAP={'g.credit':'graph.credit','s.locked':'sql.locked','s.reserved':'sql.reserved',
           'g.amount':'graph.amount','s.requested':'sql.requested','g.balance':'graph.balance',
           's.stock':'sql.stock'}
ALL_FIELDS=('graph.credit','graph.amount','sql.locked','sql.requested','graph.balance','sql.stock','sql.reserved')

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
def value(q,f):
 d,k=f.split('.');v=q[d][k]
 if type(v) is not int:raise ValueError('C6M_NUMERIC_FIELD_ONLY')
 return v

def dependencies(models):
 fields=set()
 for h in models:
  if h.get('kind')=='LINEAR_RELATION':fields.update(t['field'] for t in h['terms'])
  elif h.get('kind')=='NEW_COMPOSED':
   text=h['feature']
   for key,f in FIELD_MAP.items():
    if key in text:fields.add(f)
 return sorted(fields)

def predict(h,q):
 if h.get('kind')!='LINEAR_RELATION':return legacy_predict(h,q)
 from RELATIONS_C6Z import predict as relational_predict
 if 'bridge_offset' not in h:raise ValueError('C6Z_MISSING_SAVED_G1')
 model={**h,'g1':{'terms':[{'field':'graph.amount','coefficient':1},{'field':'sql.requested','coefficient':-1}],'value':h['bridge_offset']}}
 return relational_predict(model,q)

def agreement(models,q):
 if not models:return None
 vals={predict(h,q) for h in models}
 return next(iter(vals)) if len(vals)==1 else None
def fit(models,observations):return [h for h in models if all(predict(h,q)==y for q,y in observations)]

def expand(observations,prior_models,delta_fields,max_terms=3,cap=2048,coefficients=(-2,-1,1,2),max_work=20000000):
 from RELATIONS_C6Z import synthesize,fields as observed_fields
 if not observations:raise ValueError('C6Z_OBSERVATIONS_REQUIRED')
 known=set(observed_fields(observations[0][0]))
 selected=sorted(set(dependencies(prior_models))|{f for f in delta_fields if f in known})
 contrasts=[]
 for i,(p,py) in enumerate(observations):
  for q,qy in observations[i+1:]:
   d=p['graph']['amount']-p['sql']['requested']
   if py!=qy and d==q['graph']['amount']-q['sql']['requested']:contrasts.append(d)
 offsets=set(contrasts)
 if len(offsets)!=1:raise ValueError('C6Z_UNBOUND_OR_AMBIGUOUS_G1')
 offset=next(iter(offsets));g1={'terms':[{'field':'graph.amount','coefficient':1},{'field':'sql.requested','coefficient':-1}],'value':offset}
 pairs,meta=synthesize(observations,selected,g1,max_terms,coefficients,cap,max_work)
 models=[{'kind':'LINEAR_RELATION','id':ident,'terms':h['terms'],'op':h['op'],'threshold':h['threshold'],'bridge_offset':offset} for ident,h in pairs]
 derivation={'method':'PAID_CONTRAST_SIGNED_COMPOSITION','fields':selected,'max_terms':max_terms,'threshold_source':'OPPOSITE_PAID_VALUES','contrast_count':meta['contrast_count'],'candidate_count':len(models),'cap':cap}
 derivation['coefficient_vocabulary']=list(coefficients)
 return models,derivation

def key(q):return tuple(q[d][f] for d,f in (('graph','balance'),('graph','credit'),('graph','amount'),('sql','stock'),('sql','reserved'),('sql','locked'),('sql','requested')))

def choose(models,observations,domain):
 seen={key(q) for q,_ in observations};best=None
 for q in domain:
  if key(q) in seen:continue
  yes=sum(predict(h,q)=='ALLOW' for h in models);no=len(models)-yes
  if not yes or not no:continue
  rank=(-min(yes,no),-yes*no,key(q))
  if best is None or rank<best[0]:best=(rank,q)
 return best[1] if best else None

def declared_points(parent_boxes,reference,representatives=False):
 """Public known input contract, not labels or private service logic."""
 g=parent_boxes['graph'];s=parent_boxes['sql']
 fields=[('graph','balance'),('graph','credit'),('graph','amount'),('sql','stock'),('sql','reserved'),('sql','locked'),('sql','requested')]
 ranges=[]
 for d,k in fields:
  b=g if d=='graph' else s;lo,hi=b[k]
  if representatives and (d,k) in [('graph','balance'),('graph','amount'),('sql','stock'),('sql','requested')]:
   v=reference[d][k];ranges.append([v] if lo<=v<=hi else [lo])
  else:ranges.append(range(lo,hi+1))
 for vals in itertools.product(*ranges):
  q={'graph':{'vip':True},'sql':{}}
  for (d,k),v in zip(fields,vals):q[d][k]=v
  # The already-established cross-node signature remains part of G1.
  if q['graph']['amount']-q['sql']['requested']==reference['graph']['amount']-reference['sql']['requested'] and q['sql']['reserved']+q['sql']['locked']<=q['sql']['stock']:yield q
