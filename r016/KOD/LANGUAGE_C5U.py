"""Bounded language refinement from the declared grammar, never from oracle internals.
There is no import of the private policy, graph, certificate engine or old learned H.
"""
from __future__ import annotations
import hashlib,itertools,json
from pathlib import Path
ROOT=Path(__file__).resolve().parent
AX=('balance','credit','amount')
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()
def ck(x,why):
    if not x:raise ValueError('LANGUAGE_C5U_'+why)
PLAN=json.loads((ROOT/'REFINEMENT_POLICY_C5U.json').read_text())
COARSE=json.loads((ROOT/'HYPOTHESIS_SPEC_C5T.json').read_text())
def refine(spec):
    fields=('balance_thresholds','combined_thresholds','balance_only_thresholds','sum_only_thresholds')
    for k in fields:
        a=spec[k];ck(type(a) is list and a and all(type(v) is int for v in a) and a==sorted(set(a)),'GRAMMAR_TYPES')
    old=spec['combined_thresholds']
    new=sorted(set(old)|{(a+b)//2 for a,b in zip(old,old[1:]) if b-a>1})
    out={k:list(spec[k]) for k in fields};out['combined_thresholds']=new
    out.update(id=PLAN['id'],parent_spec_sha256=dg(spec),plan_sha256=dg(PLAN))
    ck(len(generate(out))<=PLAN['max_hypotheses'],'MODEL_BUDGET')
    return out

def generate(spec):
    return ([{'id':f'R_{b:02d}_{t:02d}','kind':'REL','b':b,'t':t}
             for b,t in itertools.product(spec['balance_thresholds'],spec['combined_thresholds'])]
          +[{'id':f'B_{b:02d}','kind':'BAL','b':b} for b in spec['balance_only_thresholds']]
          +[{'id':f'S_{t:02d}','kind':'SUM','t':t} for t in spec['sum_only_thresholds']])
def predict(h,q):
    if not q['vip']:return 'DENY'
    if h['kind']=='REL':v=q['balance']>=h['b'] and q['balance']+q['credit']-q['amount']>=h['t']
    elif h['kind']=='BAL':v=q['balance']>=h['b']
    elif h['kind']=='SUM':v=q['balance']+q['credit']-q['amount']>=h['t']
    else:raise ValueError('LANGUAGE_C5U_BAD_KIND')
    return 'ALLOW' if v else 'DENY'
def family():return generate(refine(COARSE))
def fit(observations,models=None):
    hs=family() if models is None else list(models)
    for point,label in observations:
        ck(label in ('ALLOW','DENY'),'LABEL')
        hs=[h for h in hs if predict(h,point)==label]
    return sorted(hs,key=lambda h:h['id'])
def consensus(hs,q):
    if not hs:return None
    labels={predict(h,q) for h in hs}
    return next(iter(labels)) if len(labels)==1 else None

def validation_points(hs,seen,g1,anchor):
    """Pick two unseen consensus-boundary points solely from H and the input scope."""
    ck(hs,'NO_CANDIDATE')
    result={}
    for vals in itertools.product(*(range(g1[k][0],g1[k][1]+1) for k in AX)):
        q=dict(zip(AX,vals));q['vip']=True
        if dg(q) in seen:continue
        label=consensus(hs,q)
        if label is None:continue
        margins=[]
        for h in hs:
            terms=[]
            if h['kind'] in ('REL','BAL'):terms.append(q['balance']-h['b'])
            if h['kind'] in ('REL','SUM'):terms.append(q['balance']+q['credit']-q['amount']-h['t'])
            margins.append(abs(min(terms)))
        rank=(sum(margins),sum(abs(q[k]-anchor[k]) for k in AX),*vals)
        if label not in result or rank<result[label][0]:result[label]=(rank,q)
    ck(set(result)=={'ALLOW','DENY'},'NO_TWO_VALIDATION_POINTS')
    return {label:result[label][1] for label in ('ALLOW','DENY')}
