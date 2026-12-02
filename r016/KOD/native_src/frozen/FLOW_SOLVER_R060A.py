"""Actual integral max-flow solver. No cached formula, artificial delay or P1 import."""
from __future__ import annotations
from collections import deque
import hashlib, json

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)

def digest(x):
    return hashlib.sha256(canonical(x).encode()).hexdigest()

def materialize(spec: dict, request: dict) -> dict:
    edges=[]
    for u,v,expr in spec['edges']:
        if type(expr) is int:
            cap=expr
        else:
            cap=request[expr['field']]
            if expr.get('gate') and not request[expr['gate']]:cap=0
        if type(cap) is not int or cap<0:raise ValueError('INVALID_CAPACITY')
        edges.append([u,v,cap])
    return {'n':spec['n'],'source':spec['source'],'sink':spec['sink'],'edges':edges}

def solve(graph: dict) -> dict:
    """Edmonds-Karp over a residual matrix, bounded graphs with no antiparallel arcs."""
    n=graph['n'];s=graph['source'];t=graph['sink']
    if not (2<=n<=16 and s!=t and 0<=s<n and 0<=t<n):raise ValueError('INVALID_GRAPH')
    caps=[[0]*n for _ in range(n)];seen=set()
    for u,v,c in graph['edges']:
        if not (0<=u<n and 0<=v<n and u!=v and type(c) is int and 0<=c<=10000):raise ValueError('INVALID_EDGE')
        if (u,v) in seen or (v,u) in seen:raise ValueError('DUPLICATE_OR_ANTIPARALLEL_UNSUPPORTED')
        seen.add((u,v));caps[u][v]=c
    residual=[row[:] for row in caps];total=0;augmentations=0
    while True:
        parent=[-1]*n;parent[s]=s;todo=deque([s])
        while todo and parent[t]<0:
            u=todo.popleft()
            for v,c in enumerate(residual[u]):
                if c>0 and parent[v]<0:parent[v]=u;todo.append(v)
        if parent[t]<0:break
        d=10**12;v=t
        while v!=s:u=parent[v];d=min(d,residual[u][v]);v=u
        v=t
        while v!=s:
            u=parent[v];residual[u][v]-=d;residual[v][u]+=d;v=u
        total+=d;augmentations+=1
        if augmentations>1000:raise RuntimeError('AUGMENTATION_LIMIT')
    flows=[[u,v,c-residual[u][v]] for u,v,c in graph['edges']]
    return {'max_flow':total,'edge_flows':flows,'augmentations':augmentations}
