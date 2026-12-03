"""On-demand structural hypothesis synthesizer; no service/policy/proof imports.

Fixed *operator vocabulary* (field projections, affine sum, >=, conjunction)
with candidates created only after a witnessed observational collision.
This is bounded grammar induction, not open-ended program synthesis.
"""
import itertools, hashlib, json
FIELDS=('balance','credit','amount')


def key(p):
    return tuple(p[k] for k in FIELDS)


def relsum(p):
    return p['balance']+p['credit']-p['amount']


def predict(h,p):
    good=(p['vip'] is True and p['balance']>=h['b'] and relsum(p)>=h['t'])
    if h['kind']=='SYNTH_FEATURE':
        good=good and p[h['axis']]>=h['q']
    return 'ALLOW' if good else 'DENY'


def fit(hs,observations):
    return [h for h in hs if all(predict(h,p)==label for p,label in observations)]


def initial(bounds):
    # The old relation family is mechanically generated from bounds, not imported.
    b0=bounds['balance'][0]
    return [{'id':f'R_{b}_{t}','kind':'REL','b':b,'t':t}
            for b in range(b0,b0+4) for t in range(65,73)]


def signature(p):
    return (p['vip'],p['balance'],relsum(p))


def collision(observations):
    for i,(a,ya) in enumerate(observations):
        for b,yb in observations[i+1:]:
            if signature(a)==signature(b) and ya!=yb:
                return a,ya,b,yb
    return None


def propose_axes(observations):
    pair=collision(observations)
    if pair is None: return []
    a,ya,b,yb=pair
    positive,negative=(a,b) if ya=='ALLOW' else (b,a)
    # Identify changed raw fields, whose order could separate labels.
    return sorted(k for k in FIELDS
                  if positive[k]>negative[k] and positive[k]!=negative[k])


def synthesize(observations,bounds,cap=5000):
    axes=propose_axes(observations)
    if not axes:return [],{'axes':[],'candidates':0,'source':'NO_IDENTIFIABLE_CONTRAST'}
    a,ya,b,yb=collision(observations)
    positive,negative=(a,b) if ya=='ALLOW' else (b,a)
    # Generate threshold cut-points from observation values; no private threshold.
    # Other thresholds of the old relational axes are derived from public bounds.
    b0=bounds['balance'][0]
    sallow=relsum(positive)
    bvalues=range(b0,min(bounds['balance'][1],positive['balance'])+1)
    tvalues=range(max(0,sallow-6),sallow+1)
    out=[]
    for axis in axes:
        for q in range(negative[axis]+1,positive[axis]+1):
            for bb,t in itertools.product(bvalues,tvalues):
                h={'id':f'SYN_{axis}_{bb}_{t}_{q}','kind':'SYNTH_FEATURE',
                   'axis':axis,'b':bb,'t':t,'q':q}
                if all(predict(h,p)==lab for p,lab in observations):out.append(h)
                if len(out)>cap:raise ValueError('SYNTH_CAP')
    return sorted(out,key=lambda h:h['id']),{'axes':axes,'candidates':len(out),
      'source':'COUNTEREXAMPLE_DIFF_AND_OPERATOR_COMPOSITION','input_observations':len(observations)}


def scope(bounds):
    for b,c,a in itertools.product(*(range(bounds[k][0],bounds[k][1]+1) for k in FIELDS)):
        yield {'balance':b,'credit':c,'amount':a,'vip':True}


def choose(hs,observations,bounds):
    if not hs:return None
    seen={key(p) for p,_ in observations}
    best=None
    for p in scope(bounds):
        if key(p) in seen:continue
        yes=sum(predict(h,p)=='ALLOW' for h in hs);no=len(hs)-yes
        if not yes or not no:continue
        # Largest minority vote; deterministic tie-breaking.
        rank=(-min(yes,no),-yes*no,p['amount'],-p['credit'],p['balance'])
        if best is None or rank<best[0]:best=(rank,p)
    return best[1] if best else None


def consensus(hs,p):
    if not hs:return None
    vals={predict(h,p) for h in hs}
    return next(iter(vals)) if len(vals)==1 else None


def normalize_for_legacy(h):
    if h['kind']=='SYNTH_FEATURE' and h['axis']=='credit':
        return {'id':f'C_{h["b"]}_{h["t"]}_{h["q"]}',
                'kind':'REL_CREDIT','b':h['b'],'t':h['t'],'q':h['q']}
    return None
