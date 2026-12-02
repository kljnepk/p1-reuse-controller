"""Reconstruct the chain from E1 through a later client response in one R016 instance."""
import itertools
import json
from pathlib import Path
import sys
import tempfile

def need(value, note):
    if not value:
        raise ValueError("R017 " + note)

def flat(q):
    return {g + "." + k: v for g, fields in q.items() for k, v in fields.items()}

def vote(model, point):
    p = flat(point)
    def linear(terms):
        return sum(t['coefficient'] * p[t['field']] for t in terms)
    if linear(model['g1']['terms']) != model['g1']['value']:
        return 'DENY'
    need(model['kind'] == 'RELATIONAL_LINEAR', 'rodzaj modelu')
    value = linear(model['terms'])
    need(model['op'] in ('<=','>='), 'operator')
    ok = value >= model['threshold'] if model['op'] == '>=' else value <= model['threshold']
    return 'ALLOW' if ok else 'DENY'

def verify(d):
    name='short'
    cfg=d['contract']['schema']
    rows=d['wire']
    need([r['seq'] for r in rows] == list(range(1,len(rows)+1)), 'kolejność na węźle')
    reads={r['body']['id']:r for r in rows if r['path']=='/origin' and r['reply']['class_id']==name}
    orig=reads['original/target/E1']
    effect,=d['training']['result']['effects']
    e2=reads[effect['reference']]
    e1q,q2=orig['reply']['coord'],e2['reply']['coord']
    a,b=flat(e1q),flat(q2)
    delta=sorted(k for k in a if a[k]!=b[k])
    need(delta==['number.magnitude','number.negative'], 'delta')
    need(d['at_pause']['saved']['request']==q2 and d['at_pause']['saved']['client_value']==orig['reply']['client_value']
         and d['at_pause']['saved']['source']==orig['body']['id'] and d['at_pause']['exact']==0
         and d['at_pause']['origins']==[r['body']['id'] for r in rows if r['path']=='/origin' and r['reply']['class_id']==name and r['seq']<=d['at_pause']['seq']]
         and not any(r['reply']['coord']==q2 and r['seq']<=d['at_pause']['seq'] for r in reads.values())
         and orig['seq']<=d['at_pause']['seq']<e2['seq'], 'płatny odczyt przed skutkiem')
    need(effect['kind']=='INITIAL_Y1' and effect['matches'] is False and effect['comparable'] is True and effect['delivered']==orig['reply']['client_value']
         and effect['observed']==e2['reply']['client_value']!=effect['delivered'] and b['client.enabled']==1
         and all(orig['reply'][k]==e2['reply'][k] for k in ('version','epoch','context','schema_sha')), 'użycie Y1 i E2')
    masks=[]
    for r in reads.values():
        if r['reply']['mode']!='DELTA_SUBSET':continue
        patch=r['body']['patch']; mask=tuple(sorted(patch));masks.append(mask)
        need(set(patch)<=set(delta) and patch=={k:b[k] for k in mask} and flat(r['reply']['coord'])=={**a,**patch}, 'podstawione wartości E2')
        valid=[c['body'] for c in orig['reply']['checkpoints'] if set(mask)<=set(c['body']['mutable'])]
        cp=r['body']['checkpoint']
        need(r['reply']['replay']['stage']==max(c['stage'] for c in valid)==2 and
             cp['id']==next(c['id'] for c in valid if c['stage']==2) and e2['seq']<r['seq'], 'najnowszy punkt')
        for f in cfg['fields']:
            k=f['path']
            need(r['body']['prepared'][k]==flat(r['reply']['coord'])[k]*f['multiplier']+f['offset'], 'stan przygotowany')
    need(sorted(masks)==sorted(c for n in (1,2) for c in itertools.combinations(delta,n)) and d['upstream_subset']==[0,0], 'trzy próby, pominięcie A/B')
    need(d['neighbour_before']==d['neighbour_after'] and d['neighbour_before']['mode']=='READY', 'pozostała klasa')
    fam,=[f for f in d['learned']['families'] if f['status']=='ACTIVE']; models=json.loads(fam['models'])
    paid=[reads[i] for i in json.loads(fam['evidence'])]
    need(len(models)==4 and len(paid)>len(masks) and all({t['field'] for t in h['terms']}==set(delta) for h in models)
         and all(vote(h,r['reply']['coord'])==r['reply']['label'] for r in paid for h in models)
         and all(vote(h,e1q)=='ALLOW' and vote(h,q2)=='DENY' for h in models), 'modele po eliminacji')
    need(d['learned']['mode']=='READY' and d['learned']['revision']==2, 'publikacja potomków')
    events=d['events']
    def unique(op,**fields):
        match,=[n for n,o,p in events if o==op and all(p.get(k)==v for k,v in fields.items())]
        return match
    e2_id=effect['reference']
    cut=unique('C6L_LOCAL_QUARANTINE',physical_id=e2_id)
    pub=unique('FAMILY_PUBLISHED',rev=2)
    validations={r['body']['id'] for r in paid if r['reply']['mode']=='PROSPECTIVE_VALIDATION'}
    need(len(validations)==2 and unique('R013_INITIAL_VALUE_DELIVERED',id=effect['id'])<unique('PAID',id=e2_id)<cut
         and all(cut<unique('PAID',id=i)<pub for i in validations)
         and all(pub<unique('CERTIFIED',revision=2,label=v) for v in ('ALLOW','DENY')), 'wyłączenie, walidacja i aktywacja')
    scopes=[json.loads(c['box']) for c in d['learned']['certificates'] if c['status']=='ACTIVE']
    def cell(coord):
        idx=0;f=flat(coord)
        for item in cfg['fields']:
            vals=item['values'];idx=idx*len(vals)+vals.index(f[item['path']])
        return idx
    new=d['cached']['result'];out=d['outside']['result']
    need(new['status']=='CACHED_UNCHECKED' and new['client_value']==orig['reply']['client_value']
         and all(vote(h,new['coord'])=='ALLOW' for h in models)
         and any(cell(new['coord']) in s['cells'] for s in scopes)
         and not any(r['reply']['coord']==new['coord'] for r in reads.values())
         and any(r['path']=='/commit' and r['reply']['class_id']==name and r['reply']['coord']==new['coord']
                 and r['reply']['client_value']==new['client_value'] and r['seq']>max(v['seq'] for v in paid) for r in rows), 'późniejszy klient z pamięci')
    need(out['coord']['client']['enabled']==1 and all(cell(out['coord']) not in s['cells'] for s in scopes)
         and all(vote(h,out['coord'])=='ALLOW' for h in models) and out['mode']=='PHYSICAL_FALLBACK'
         and not out['effects'] and any(r['reply']['coord']==out['coord'] and r['reply']['mode']=='PAID_FALLBACK'
         and r['reply']['client_value']==out['client_value'] for r in reads.values()), 'G1 spełnione, poza zakresem')
    return dict(delta=delta,subsets=len(masks),models=len(models),paid_evidence=len(paid),cached_value=float.fromhex(new['client_value']['binary64']),
                outside_value=float.fromhex(out['client_value']['binary64']),omitted_exact=1,neighbour_preserved=True,
                early_effects_at_pause=1,own_reads_at_pause=0,outside_g1_satisfied=True)

def run(root):
    sys.path.insert(0,str(root/'KLASY_R014'))
    from design import CODE,case,q,save,workers,encoded,sql
    from scope_trial import invoke,interrupted,last_seq
    from evidence_r014 import snapshot,traffic,reference,parser,argv
    cfg,job,_=case('ordinary')
    cfg['schema']['result_contract']['audit_every']=3
    with tempfile.TemporaryDirectory(prefix='p1-r017-sciezka-') as td:
        work=Path(td)
        save(work/'PUBLIC_CONTRACT.json',cfg)
        def args(r,p):return ('--submit',r,'--coord',encoded(p))
        with workers(CODE,work,cfg['schema'],job):
            invoke(work)
            invoke(work,*args('ucz-dluga',q(43,0,sign=1)))
            before=snapshot(work,'long')
            pt=q(43,1,sign=1); train=args('ucz-krotka',pt)
            with interrupted(work,'short','R013_INITIAL_REMOTE',train):
                saved,=sql(work/'klasy/short/INITIAL_VALUE.sqlite','SELECT body FROM deliveries')
                current=[r for r in traffic(work,'TARGET') if r['path']=='/origin' and r['reply']['class_id']=='short']
                pause=dict(saved=json.loads(saved[0]),seq=last_seq(work),origins=[r['body']['id'] for r in current],
                           exact=sum(r['reply']['coord']==pt for r in current))
            training=invoke(work,*train)
            learned=snapshot(work,'short')
            invoke(work,*args('kontrola',q(47,1,zeros=2)))
            cached=invoke(work,*args('nowa-pisownia',q(47,1,zeros=3)))
            outside=invoke(work,*args('inne-pole-zachowane-G1',q(47,1,zeros=4,sep=1)))
            for p in [training,cached,outside]:
                x=p['result']
                need(x['client_value']==reference(parser(),argv(x['coord']),job['control_literal']), 'osobny parser')
            d=dict(contract=cfg,training=training,at_pause=pause,learned=learned,neighbour_before=before,neighbour_after=snapshot(work,'long'),
                   cached=cached,outside=outside,wire=traffic(work,'TARGET'),
                   events=[(n,op,json.loads(raw)) for n,op,raw in sql(work/'klasy/short/MACHINE.sqlite',"SELECT seq,op,payload FROM events WHERE domain='JOINT' ORDER BY seq")],
                   upstream_subset=[sql(work/('LIVE_'+role)/'PHYSICAL.sqlite',"SELECT count(*) FROM origins WHERE scope=? AND json_extract(receipt,'$.mode')='DELTA_SUBSET'",('short',))[0][0] for role in ('A','B')])
            return dict(evidence=d,summary=verify(d))

if __name__=='__main__':
    root,dest=map(Path,sys.argv[1:])
    dest.write_text(json.dumps(run(root.resolve()),ensure_ascii=False),encoding='utf-8')
