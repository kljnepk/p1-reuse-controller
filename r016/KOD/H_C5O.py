"""Finite causal hypothesis learner. No imports from trusted program/proof code."""
import itertools, hashlib, json

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
E1={'balance':65,'credit':28,'amount':29,'vip':True}
E2={'balance':63,'credit':22,'amount':30,'vip':True}
POOL=[dict(balance=b,credit=c,amount=a,vip=True) for b,c,a in itertools.product(range(62,68),range(21,31),range(27,33))]
def family():
    return ([{'id':f'R_{b:02d}_{t:02d}','kind':'REL','b':b,'t':t} for b,t in itertools.product(range(63,68),range(57,66))]
       + [{'id':f'B_{b:02d}','kind':'BAL','b':b} for b in (64,65)]
       + [{'id':f'S_{t:02d}','kind':'SUM','t':t} for t in (60,61)])
def predict(h,x):
    if not x['vip']:return 'DENY'
    if h['kind']=='REL':ok=x['balance']>=h['b'] and x['balance']+x['credit']-x['amount']>=h['t']
    elif h['kind']=='BAL':ok=x['balance']>=h['b']
    elif h['kind']=='SUM':ok=x['balance']+x['credit']-x['amount']>=h['t']
    else:raise ValueError('BAD_H')
    return 'ALLOW' if ok else 'DENY'
def choose(hs,seen):
    cand=[]
    for q in POOL:
        if dg(q) in seen:continue
        yes=sum(predict(h,q)=='ALLOW' for h in hs);no=len(hs)-yes
        if min(yes,no)==0:continue
        dist=sum(abs(q[k]-E1[k]) for k in ('balance','credit','amount'))
        cand.append(((-min(yes,no),abs(yes-no),dist,q['balance'],q['credit'],q['amount']),q))
    return min(cand)[1] if cand else None
