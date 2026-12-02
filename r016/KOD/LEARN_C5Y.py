"""Bounded counterexample-driven grammar expansion; learner never imports service/policy."""
import itertools
AX=('balance','credit','amount')

def old_h():
    return [{'id':f'R_{b}_{t}', 'kind':'REL', 'b':b,'t':t}
            for b,t in itertools.product(range(63,67),range(65,73))]

def new_h():
    return [{'id':f'C_{b}_{t}_{q}', 'kind':'REL_CREDIT', 'b':b,'t':t,'q':q}
            for b,t,q in itertools.product(range(63,67),range(65,73),range(27,31))]

def pred(h,p):
    valid=p['vip'] and p['balance']>=h['b'] and p['balance']+p['credit']-p['amount']>=h['t']
    if h['kind']=='REL_CREDIT':valid &= p['credit']>=h['q']
    return 'ALLOW' if valid else 'DENY'

def fit(hs,obs):
    return [h for h in hs if all(pred(h,p)==y for p,y in obs)]

def scope():
    return [dict(balance=b,credit=c,amount=a,vip=True)
            for b,c,a in itertools.product(range(63,71),range(26,31),range(27,33))]

def choose(hs,obs):
    seen={tuple(p[k] for k in AX) for p,_ in obs}
    ranked=[]
    for p in scope():
        key=tuple(p[k] for k in AX)
        if key in seen:continue
        yes=sum(pred(h,p)=='ALLOW' for h in hs); no=len(hs)-yes
        if yes and no:
            # deterministic information gain; no private model or threshold.
            ranked.append((-yes*no, abs(yes-no),p['amount'], -p['credit'],p['balance'],key,p))
    return min(ranked)[-1] if ranked else None

def consensus(hs,p):
    if not hs:return None
    outs={pred(h,p) for h in hs}
    return next(iter(outs)) if len(outs)==1 else None
