"""Finite relational synthesis from paid contrasts and public budgets.
No policy import, field whitelist or fixed bridge value. Historical transport
coordinates are adapted explicitly at the edge; generic synthesis uses paths.
"""
import itertools,math,json

def value(q,path):
 for part in path.split('.'):q=q[part]
 if type(q) is not int:raise ValueError('C6Z_INTEGER_FIELD_REQUIRED')
 return q

def fields(q,prefix=''):
 out=[]
 for k,v in q.items():
  p=prefix+'.'+k if prefix else k
  if isinstance(v,dict):out.extend(fields(v,p))
  elif type(v) is int:out.append(p)
 return sorted(out)

def expression(q,terms):return sum(t['coefficient']*value(q,t['field']) for t in terms)
def g1_ok(q,g1):return expression(q,g1['terms'])==g1['value']
def predict(h,q):
 if not g1_ok(q,h['g1']):return 'DENY'
 v=expression(q,h['terms'])
 if h['op']=='>=':return 'ALLOW' if v>=h['threshold'] else 'DENY'
 if h['op']=='<=':return 'ALLOW' if v<=h['threshold'] else 'DENY'
 raise ValueError('C6Z_OPERATOR')

def synthesize(observations,selected_fields,g1,max_terms,coefficients,cap=2048,max_work=2000000):
 if not observations:raise ValueError('C6Z_OBSERVATIONS_REQUIRED')
 vocabulary=sorted(set(coefficients))
 if type(max_terms) is not int or max_terms<1 or type(cap) is not int or cap<1 or type(max_work) is not int or max_work<1:raise ValueError('C6Z_BUDGET')
 if not vocabulary or any(type(v) is not int or v==0 for v in vocabulary) or any(-v not in vocabulary for v in vocabulary):raise ValueError('C6Z_COEFFICIENT_VOCABULARY')
 fs=sorted(set(selected_fields));available=set(fields(observations[0][0]))
 if not fs or not set(fs)<=available:raise ValueError('C6Z_FIELDS')
 for q,y in observations:
  if y not in ('ALLOW','DENY') or set(fields(q))!=available:raise ValueError('C6Z_OBSERVATION_SCHEMA')
  for f in fs:value(q,f)
 contrasts=[]
 for i,(p,py) in enumerate(observations):
  for q,qy in observations[i+1:]:
   if py!=qy and g1_ok(p,g1) and g1_ok(q,g1):contrasts.append((p,q) if py=='ALLOW' else (q,p))
 if not contrasts:raise ValueError('C6Z_NO_G1_CONTRAST')
 models={};work=0
 for n in range(1,min(max_terms,len(fs))+1):
  for subset in itertools.combinations(fs,n):
   for signs in itertools.product(vocabulary,repeat=n):
    work+=1
    if work>max_work:raise ValueError('C6Z_SEARCH_BUDGET_EXHAUSTED')
    if signs[0]<0 or math.gcd(*signs)>1:continue
    terms=[{'field':f,'coefficient':s} for f,s in zip(subset,signs)];cuts=set()
    for p,q in contrasts:
     a=expression(p,terms);b=expression(q,terms)
     if a==b:continue
     # Numeric magnitude cannot silently turn a declared budget into a huge loop.
     work+=abs(a-b)
     if work>max_work:raise ValueError('C6Z_SEARCH_BUDGET_EXHAUSTED')
     cuts.update(('>=',t) for t in range(b+1,a+1)) if a>b else cuts.update(('<=',t) for t in range(a,b))
    for op,cut in sorted(cuts):
     work+=len(observations)
     if work>max_work:raise ValueError('C6Z_SEARCH_BUDGET_EXHAUSTED')
     h={'kind':'RELATIONAL_LINEAR','terms':terms,'op':op,'threshold':cut,'g1':g1}
     if all(predict(h,p)==y for p,y in observations):
      ident='L:'+','.join(str(t['coefficient'])+'*'+t['field'] for t in terms)+':'+op+':'+str(cut);models[ident]=h
     if len(models)>cap:raise ValueError('C6Z_CANDIDATE_BUDGET_EXHAUSTED')
 return [(ident,models[ident]) for ident in sorted(models)],{'fields':fs,'max_terms':max_terms,'coefficient_vocabulary':vocabulary,'contrast_count':len(contrasts),'candidate_count':len(models),'work_units':work,'cap':cap,'max_work':max_work,'g1':g1}

def grow_region(anchor,domains,accept,max_points=100000):
 """Grow a finite box using declared legal domains, never example constants.
 accept is supplied by the current surviving hypotheses AND original G1.
 """
 fs=sorted(domains);box={f:[value(anchor,f),value(anchor,f)] for f in fs}
 if any(type(lo) is not int or type(hi) is not int or lo>hi or not lo<=value(anchor,f)<=hi for f,(lo,hi) in domains.items()):raise ValueError('C6Z_REGION_DOMAIN')
 def points(candidate):
  count=math.prod(b-a+1 for a,b in candidate.values())
  if count>max_points:raise ValueError('C6Z_REGION_BUDGET_EXHAUSTED')
  for vals in itertools.product(*(range(candidate[f][0],candidate[f][1]+1) for f in fs)):
   q=json.loads(json.dumps(anchor))
   for f,v in zip(fs,vals):
    p=q;parts=f.split('.')
    for part in parts[:-1]:p=p[part]
    p[parts[-1]]=v
   yield q
 if not accept(anchor):raise ValueError('C6Z_REGION_ANCHOR_REJECTED')
 for f in fs:
  proposed={k:list(v) for k,v in box.items()};proposed[f]=list(domains[f])
  if all(accept(q) for q in points(proposed)):box=proposed
 return box
