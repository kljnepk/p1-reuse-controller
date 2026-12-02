"""Reconstruct comparisons from frozen predictions and subsequent physical evidence."""
from collections import Counter
from design import PANELS,SPEC,must

def score(pairs):
    pairs=list(pairs)
    return dict(correct=sum(p==y for p,y in pairs),error=sum(p is not None and p!=y for p,y in pairs),
                abstain=sum(p is None for p,_ in pairs),n=len(pairs))

def stats(d):
    records=d['results'];f=d['frozen'];comps={}
    obs={x['id']:x for x in d['p1_ledger']}
    for group in ('w_zakresie','inna_pisownia'):
        matches=[r for r in records if r['group']==group]
        predictions={}
        counters={}
        for r in matches:
            rid=r['id'];p=f['p1']['predictions'][rid]
            methods=dict(early=(r['early'] or {}).get('label'),family=p['family'],class_scope=p['certificate'],
                         **f['classics']['predictions'][rid])
            for method,label in methods.items():
                predictions.setdefault(method,[]).append((label,r['verified']))
            if r['early']:
                src=obs[r['early']['source']];request=obs[r['paid_id']]
                same=all(src[k]==request[k] for k in ('label','parsed','error'))
                must(same==r['early']['source_value_equals_verified'],'source/result comparison')
                key='same_full_result' if same else 'different_full_result'
                counters[key]=counters.get(key,0)+1
        comps[group]=dict(metrics={m:score(pairs) for m,pairs in predictions.items()},full_result=counters,
                          verified=len(matches),fallback=sum(r['mode']=='PHYSICAL_FALLBACK' for r in matches))
    probes=[r for r in d['p1_ledger'] if r['mode']=='DELTA_SUBSET']
    must(d['delta_evidence']['source_label']==obs[d['delta_evidence']['source_id']]['label'] and len(probes)==15 and
         len(d['delta_evidence']['physical_subsets'])==15,'diagnostic evidence completeness')
    learned=d['minimal_from_p1_observations']
    actual=Counter(r['kind'] for r in d['dd_ledger'])
    must(d['training_target']==sum(d['training_modes'].values()) and len(obs)==d['total_target'] and
         len(d['dd_ledger'])==d['dd_total'] and d['dd_training']==actual['ddmin']+actual['missing_argument_control'],
         'physical call accounting')
    diagnosis=dict(ground_truth=d['minimal_reference'],p1_evidence=learned,ddmin=f['dd']['minimal'],
                   p1_models=len(f['p1']['models']),p1_subsets=len(probes),
                   latest_checkpoint_stages=dict(Counter(str(s['stage']) for s in d['delta_evidence']['physical_subsets'])))
    controlled={m:{k:arm[k] for k in ('origins','all_http','wire')} for m,arm in d['paired'].items()}
    early=[r for r in records if r['early']]
    receipts={tuple(row['early']['ack_fields']) for row in early}
    must(len(receipts)==1,'common pre-read commit payload')
    return dict(diagnosis=diagnosis,groups=comps,paired=controlled,verified=len(records),wrong_initial=sum(
                not e['matched'] for r in records for e in r['effects'] if e['kind']=='INITIAL_Y1'),
                wrong_after=sum(not e['matched'] for r in records for e in r['effects'] if e['kind']=='YCHILD'),
                p1_calls=d['total_target'],ddmin_calls=d['dd_total'],p1_training=d['training_target'],ddmin_training=d['dd_training'],
                ddmin_monitor=actual['matched_canary'],ddmin_checks=actual['verification'],
                early_ack_fields=sorted(next(iter(receipts))))

def summary(phases):
    both=[stats(phases[n]) for n in PANELS]
    groups={}
    for group in ('w_zakresie','inna_pisownia'):
        merge={}
        for m in both[0]['groups'][group]['metrics']:
            merge[m]={key:sum(panel['groups'][group]['metrics'][m][key] for panel in both)
                      for key in ('correct','error','abstain','n')}
        groups[group]=merge
    payload=Counter()
    for panel in both:
        for group in panel['groups'].values():
            payload.update(group['full_result'])
    totals={k:sum(row[k] for row in both) for k in ('verified','wrong_initial','wrong_after','p1_calls','ddmin_calls','p1_training','ddmin_training')}
    replay={}
    for mode in ('FULL','DELTA_SUBSET'):
        rows=[p['paired'][mode] for p in both]
        replay[mode]=dict(prep_a=sum(r['origins']['A'] for r in rows),prep_b=sum(r['origins']['B'] for r in rows),
                          target=sum(r['origins']['TARGET'] for r in rows),http=sum(r['all_http'] for r in rows))
    return dict(panels={n:r for n,r in zip(PANELS,both)},groups=groups,totals=totals,early_full_result=dict(payload),
                same_interventions=replay)
