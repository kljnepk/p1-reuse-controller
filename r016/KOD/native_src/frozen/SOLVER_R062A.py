"""Adjacency-list Dinitz, integral flows, no P1 import and no artificial delay."""
from collections import deque

def solve(g):
    n,s,t=g['n'],g['source'],g['sink']
    if not 2<=n<=1000 or not (0<=s<n and 0<=t<n and s!=t):raise ValueError('GRAPH_SIZE')
    adj=[[] for _ in range(n)];refs=[];seen=set()
    for u,v,cap in g['edges']:
        if not(type(cap)is int and 0<=cap<=10000 and 0<=u<n and 0<=v<n and u!=v):raise ValueError('EDGE')
        if (u,v) in seen or (v,u) in seen:raise ValueError('REPEATED_EDGE')
        seen.add((u,v));i=len(adj[u]);j=len(adj[v]);adj[u].append([v,j,cap]);adj[v].append([u,i,0]);refs.append((u,i))
    total=0;phases=0
    while True:
        level=[-1]*n;level[s]=0;q=deque([s])
        while q:
            u=q.popleft()
            for v,rev,cap in adj[u]:
                if cap and level[v]<0:level[v]=level[u]+1;q.append(v)
        if level[t]<0:break
        phases+=1;pos=[0]*n
        def send(u,amount):
            if u==t:return amount
            while pos[u]<len(adj[u]):
                e=adj[u][pos[u]];v,rev,cap=e
                if cap and level[v]==level[u]+1:
                    got=send(v,min(amount,cap))
                    if got:e[2]-=got;adj[v][rev][2]+=got;return got
                pos[u]+=1
            return 0
        while True:
            pushed=send(s,10**9)
            if not pushed:break
            total+=pushed
        if phases>1000:raise RuntimeError('SOLVER_BUDGET')
    sparse=[]
    for (u,v,cap),(uu,i) in zip(g['edges'],refs):
        f=cap-adj[u][i][2]
        if f:sparse.append([u,v,f])
    return {'max_flow':total,'edge_flows':sparse,'cut_source_side':[i for i,v in enumerate(level) if v>=0],
            'phases':phases}
