"""Domain-independent P1 decision scaffold; evidence and proof stay separate.
The SQL adapter supplies its declared fields, operator templates and certified contracts.
"""
import hashlib,json,itertools
AX=('stock','reserved','locked','requested')
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def truth(q):return 'ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
def pred(h,q):return 'ALLOW' if q['stock']-q['reserved']-q['requested']-h['a']*q['locked']>=h['t'] else 'DENY'
def old(q):return 'ALLOW' if q['stock']-q['reserved']-q['requested']>=0 else 'DENY'
def g1(q):return type(q)==dict and set(q)==set(AX) and all(type(v) is int for v in q.values()) and 10<=q['stock']<=16 and 1<=q['reserved']<=4 and 0<=q['locked']<=8 and 4<=q['requested']<=9 and q['reserved']+q['locked']<=q['stock']
def domain():
 for s,r,l,q in itertools.product(range(10,17),range(1,5),range(0,9),range(4,10)):
  x={'stock':s,'reserved':r,'locked':l,'requested':q}
  if g1(x):yield x
def candidates(observations):
 # Domain-agnostic *operator schema* supplied by adapter: a linear contrast
 # of one newly named field. The learner sees only data and operator bounds.
 pool=[{'a':a,'t':t,'id':f'linear_{a}_{t}'} for a in (0,1,2) for t in range(-4,5)]
 return [h for h in pool if all(pred(h,q)==label for q,label in observations)]
def choose(models,observations):
 seen={tuple(q[k] for k in AX) for q,_ in observations};best=None
 for q in domain():
  key=tuple(q[k] for k in AX)
  if key in seen:continue
  allow=sum(pred(h,q)=='ALLOW' for h in models);deny=len(models)-allow
  if not allow or not deny:continue
  rank=(-min(allow,deny),-allow*deny,tuple(q[k] for k in AX))
  if best is None or rank<best[0]:best=(rank,q)
 return best[1] if best else None
def consensus(models,q):
 if not models:return None
 out={pred(h,q) for h in models}
 return next(iter(out)) if len(out)==1 else None
def contained(q,box):return g1(q) and all(box[k][0]<=q[k]<=box[k][1] for k in AX)
def proof(box,label,code_sha,epoch,rev):
 assert set(box)==set(AX)
 # The verifier knows a pinned SQL contract; this is not learned by H.
 worst_allow=box['stock'][0]-box['reserved'][1]-box['locked'][1]-box['requested'][1]
 best_deny=box['stock'][1]-box['reserved'][0]-box['locked'][0]-box['requested'][0]
 ok=(label=='ALLOW' and worst_allow>=0) or (label=='DENY' and best_deny<0)
 assert ok,('C6C_NO_PROOF',box,label)
 return {'kind':'SQL_MONOTONE_BOUND','box':box,'label':label,'code_sha':code_sha,'epoch':epoch,'revision':rev,'bound':worst_allow if label=='ALLOW' else best_deny}
def verify_proof(p,code_sha,epoch,rev):
 if p['code_sha']!=code_sha or p['epoch']!=epoch or p['revision']!=rev:return False
 try:return proof(p['box'],p['label'],code_sha,epoch,rev)==p
 except Exception:return False
