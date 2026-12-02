"""Finite development language: inherited linear gates AND a learned demand ceiling.
No solver, graph, cut, historical result or truth-label import is permitted here.
All 201 ceiling candidates come from the declared demand support [0, 200].
A ceiling of 200 is a tautology on that support and embeds the old language.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections import defaultdict
from bisect import bisect_left
import itertools, math

RAW = ('balance', 'credit', 'amount', 'vip')
CAP_COUNT = 201
BASES = tuple((g,a,b,d) for g in ('always','vip','not_vip')
              for a in range(3) for b in range(3) if a or b for d in range(-3,4))
SIZE = len(BASES)*CAP_COUNT

def gate_ok(g,r):
    return g=='always' or (bool(r['vip']) if g=='vip' else not bool(r['vip']))

def base_relation(index):
    g,a,b,d=BASES[index]
    rel=dict(kind='linear_ge_amount',balance_coef=a,credit_coef=b,offset=d,
             raw_coordinates=[f for f,k in (('balance',a),('credit',b)) if k]+['amount'])
    return rel if g=='always' else dict(kind='and',args=[dict(kind='field_eq',field='vip',value=g=='vip'),rel])

def ceiling_relation(k):
    return dict(kind='linear_ge_amount',balance_coef=0,credit_coef=0,offset=k,raw_coordinates=['amount'])

@dataclass(frozen=True)
class Hypothesis:
    id: int
    def __post_init__(self):
        if type(self.id) is not int or not 0<=self.id<SIZE:raise ValueError('INVALID_R060B_HYPOTHESIS_ID')
    @property
    def base_index(self):return self.id//CAP_COUNT
    @property
    def ceiling(self):return self.id%CAP_COUNT
    def predict_allow_recovery(self,r):
        g,a,b,d=BASES[self.base_index]
        return gate_ok(g,r) and a*r['balance']+b*r['credit']+d>=r['amount'] and self.ceiling>=r['amount']
    def relation_spec(self):
        return dict(kind='and',args=[base_relation(self.base_index),ceiling_relation(self.ceiling)])
    def expression(self):
        g,a,b,d=BASES[self.base_index]
        return '%s AND (%s*balance+%s*credit+%s>=amount) AND (amount<=%s)'%(g,a,b,d,self.ceiling)

def family():return [Hypothesis(i) for i in range(SIZE)]

def deserialize(rows):
    if any(set(r)!={'id'} for r in rows):raise ValueError('INVALID_R060B_HYPOTHESIS_RECORD')
    ids=[r['id'] for r in rows]
    if len(set(ids))!=len(ids):raise ValueError('DUPLICATE_R060B_HYPOTHESIS')
    return [Hypothesis(i) for i in ids]

def compile_unanimous(root, hs, label):
    """Exact factoring, not selection of a winning hypothesis.
    ALLOW requires all base predicates and the smallest ceiling.
    DENY requires, for each base, failure even at its largest retained ceiling.
    """
    if not hs or label not in ('ALLOW','DENY'):raise ValueError('NO_NONEMPTY_CONSENSUS')
    groups=defaultdict(list)
    for h in hs:groups[h.base_index].append(h.ceiling)
    if label=='ALLOW':
        parts=[base_relation(i) for i in sorted(groups)]+[ceiling_relation(min(h.ceiling for h in hs))]
    else:
        parts=[dict(kind='not',arg=dict(kind='and',args=[base_relation(i),ceiling_relation(max(groups[i]))])) for i in sorted(groups)]
    return dict(kind='and',args=[root]+parts)

def probe_pool(base, protocol):
    # Original range and boundary sweep from numeric support, not from a cut value.
    keys=set(itertools.product((0,10,20,25,30,35,40,45,50,55,59,60,65,70),
              (0,5,10,15,20,25,30,35,40,50),(40,50,55,60,65,70,75,80),(False,True)))
    for a,b in ((0,0),(0,50),(0,100),(50,100),(100,0),(100,100),(199,100)):
        keys.update((a,b,d,v) for d in range(201) for v in (False,True))
    # Validation is separate, even though all data in this revision are development data.
    validation={tuple(x) for states in protocol['validation_states'].values() for x in states}
    return [{**base,**dict(zip(RAW,k))} for k in sorted(keys) if k[0]<k[2] and k not in validation]

def choose_information_probe(*,remaining,pool,used,base):
    groups=defaultdict(list)
    for h in remaining:groups[h.base_index].append(h.ceiling)
    for caps in groups.values():caps.sort()
    tables={i:[len(caps)-bisect_left(caps,d) for d in range(201)] for i,caps in groups.items()}
    best=None;total=len(remaining)
    for r in pool:
        key=tuple(r[f] for f in RAW)
        if key in used:continue
        n=0
        for i,counts in tables.items():
            g,a,b,d=BASES[i]
            if gate_ok(g,r) and a*r['balance']+b*r['credit']+d>=r['amount']:n+=counts[r['amount']]
        if n==0 or n==total:continue
        p=n/total;entropy=-p*math.log2(p)-(1-p)*math.log2(1-p)
        score=(entropy,-sum(r[f]!=base[f] for f in RAW),-sum(abs(r[f]-base[f]) for f in RAW[:3]),tuple(-int(x) for x in key))
        if best is None or score>best[0]:best=(score,r)
    return None if best is None else dict(best[1])
