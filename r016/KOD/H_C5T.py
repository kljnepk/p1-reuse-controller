"""Fixed coarse grammar. No origin/proof/policy imports; never changes after observing labels."""
import json,itertools
from pathlib import Path
from H_C5O import E1,E2,POOL,predict,choose,dg,js
SPEC=json.loads((Path(__file__).resolve().parent/'HYPOTHESIS_SPEC_C5T.json').read_text())
def family():
    return ([{'id':f'R_{b:02d}_{t:02d}','kind':'REL','b':b,'t':t} for b,t in itertools.product(SPEC['balance_thresholds'],SPEC['combined_thresholds'])]
        + [{'id':f'B_{b:02d}','kind':'BAL','b':b} for b in SPEC['balance_only_thresholds']]
        + [{'id':f'S_{t:02d}','kind':'SUM','t':t} for t in SPEC['sum_only_thresholds']])
def challenge(hs,seen,g1):
    """Prospective boundary stress point from H alone, NOT from true origin labels."""
    if not hs:return None
    candidates=[]
    for q in POOL:
        if dg(q) in seen or any(not g1[k][0]<=q[k]<=g1[k][1] for k in ('balance','credit','amount')):continue
        if not all(predict(h,q)=='ALLOW' for h in hs):continue
        total=q['balance']+q['credit']-q['amount']
        slack=sum((q['balance']-h['b'] if h['kind'] in ('REL','BAL') else 0)
                 +(total-h['t'] if h['kind'] in ('REL','SUM') else 0) for h in hs)
        distance=sum(abs(q[k]-E1[k]) for k in ('balance','credit','amount'))
        candidates.append(((slack,distance,q['balance'],q['credit'],q['amount']),q))
    return min(candidates)[1] if candidates else None
