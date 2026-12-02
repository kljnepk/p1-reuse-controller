"""Separate verifier/reference. No learner, Dinitz, adapter or language import.
Sparse Edmonds-Karp uses dictionaries, independently of the measured solver.
"""
from collections import deque

def graph(spec,coords):
    values=dict(zip(('balance','credit','amount','vip'),coords));edges=[]
    for u,v,e in spec['edges']:
        cap=e if type(e)is int else (values[e['field']] if not e.get('gate') or values[e['gate']] else 0)
        edges.append([u,v,cap])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}

def maxflow(g):
    n,s,t=g['n'],g['source'],g['sink'];r=[{} for _ in range(n)]
    for u,v,c in g['edges']:r[u][v]=c;r[v][u]=0
    total=0
    while True:
        parent={s:None};q=deque([s])
        while q and t not in parent:
            u=q.popleft()
            for v,c in r[u].items():
                if c>0 and v not in parent:parent[v]=u;q.append(v)
        if t not in parent:return total
        v=t;amount=10**12
        while parent[v] is not None:
            u=parent[v];amount=min(amount,r[u][v]);v=u
        v=t
        while parent[v] is not None:
            u=parent[v];r[u][v]-=amount;r[v][u]+=amount;v=u
        total+=amount

def verify(g,cert):
    n,s,t=g['n'],g['source'],g['sink'];caps={(u,v):c for u,v,c in g['edges']}
    assert len(caps)==len(g['edges']),'DUPLICATE_EDGE'
    balance=[0]*n;seen=set()
    for u,v,f in cert['edge_flows']:
        assert (u,v) in caps and (u,v) not in seen and type(f)is int and 0<=f<=caps[u,v],'BAD_FLOW'
        seen.add((u,v));balance[u]-=f;balance[v]+=f
    value=cert['max_flow'];assert type(value)is int and value>=0,'BAD_FLOW_VALUE'
    assert balance[s]==-value and balance[t]==value,'FLOW_TERMINALS'
    assert all(b==0 for i,b in enumerate(balance) if i not in (s,t)),'FLOW_CONSERVATION'
    side=set(cert['cut_source_side']);assert len(side)==len(cert['cut_source_side']) and s in side and t not in side and all(type(v)is int and 0<=v<n for v in side),'BAD_CUT'
    cut=sum(c for (u,v),c in caps.items() if u in side and v not in side)
    assert value==cut,'FLOW_CUT_GAP'
    return value

def predict(h,r):
    # Exact reimplementation of the DECLARED encoding, not an import of learner.
    i=h['id'];base,k=divmod(i,201);gate_index,rem=divmod(base,56);pair,offset_index=divmod(rem,7)
    aa,bb=[(a,b) for a in range(3) for b in range(3) if a or b][pair]
    gate=(True,bool(r['vip']),not bool(r['vip']))[gate_index]
    return 'ALLOW' if gate and aa*r['balance']+bb*r['credit']+offset_index-3>=r['amount'] and k>=r['amount'] else 'DENY'

def predicate(p,r):
    kind=p['kind']
    if kind=='and':return all(predicate(x,r) for x in p['args'])
    if kind=='or':return any(predicate(x,r) for x in p['args'])
    if kind=='not':return not predicate(p['arg'],r)
    if kind=='field_eq':return r[p['field']]==p['value']
    if kind=='linear_ge_amount':return p['balance_coef']*r['balance']+p['credit_coef']*r['credit']+p['offset']>=r['amount']
    raise AssertionError('UNSUPPORTED_PREDICATE:'+str(kind))
