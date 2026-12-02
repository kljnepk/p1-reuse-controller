"""Pure black-box model-family selector. No graph, policy, trusted process imports.
Only admissible G1 coordinates and paid (point,label) observations.
"""
from __future__ import annotations
import itertools,hashlib,json
BAL=tuple(range(63,67)); THRESH=tuple(range(65,79))
AX=('balance','credit','amount')
def candidates():
    return [{'id':f'R_{b}_{t}','kind':'REL','b':b,'t':t} for b,t in itertools.product(BAL,THRESH)]
def predict(h,q):
    return 'ALLOW' if q['vip'] and q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t'] else 'DENY'
def fit(rows,hs=None):
    alive=candidates() if hs is None else hs
    for q,label in rows:alive=[h for h in alive if predict(h,q)==label]
    return alive
def pool():
    # Public finite legal scope. No knowledge of origin's private policy.
    return [dict(balance=b,credit=c,amount=a,vip=True)
      for b in range(66,71) for c in range(26,31) for a in range(27,30)]
def choose(hs,rows):
    used={(tuple(q[k] for k in AX)) for q,_ in rows}
    ranked=[]
    for q in pool():
        k=tuple(q[t] for t in AX)
        if k in used:continue
        allow=sum(predict(h,q)=='ALLOW' for h in hs)
        deny=len(hs)-allow
        if allow and deny:
            # Maximum split; deterministic priority to high capacity and narrower amount.
            ranked.append((-allow*deny,abs(allow-deny),q['amount'],-q['credit'],-q['balance'],k,q))
    ranked.sort()
    return ranked[0][-1] if ranked else None

def signatures(hs,scope=None):
    scope=scope or pool()
    return {tuple(predict(h,q) for q in scope) for h in hs}
def classification(hs):
    if not hs:return 'EMPTY_FAIL_CLOSED'
    if len(signatures(hs))==1 and len(hs)>1:return 'OBSERVATIONALLY_EQUIVALENT_NOT_UNIQUE'
    return 'AMBIGUOUS' if len(hs)>1 else 'UNIQUE'
