"""Summaries; supplemental replay of a domain-aware rule with the exact earlier P1 observations."""
from collections import Counter
import csv
import io
from zipfile import ZipFile

from protokol import ARMS, ROOT, PRIMARY, SPEC, check
from prog import AvailableStops


def matched_threshold(result):
    """No current/future answer. For an early P1 effect stop at the physical commit."""
    arm=result['arms']['R011']
    trace=arm['physical']
    rows=[]
    for item in arm['results'][1:-1]:
        cutoff=item['early']['commit'] if item['early'] else item['first_read']
        model=AvailableStops()
        seen=0
        for seq,ident,mode,coord,label,_ in trace:
            if seq>=cutoff:
                break
            check(coord!=item['q'],'fresh question for threshold replay')
            model.observe(coord,label)
            seen+=1
        forecast,capacities=model.predict(item['q'])
        rows.append(dict(id=item['id'],cutoff=cutoff,physical_seen=seen,capacities=capacities,
                         forecast=forecast,label=item['label']))
    return dict(correct=sum(r['forecast']==r['label'] for r in rows),
                wrong=sum(r['forecast'] is not None and r['forecast']!=r['label'] for r in rows),
                abstained=sum(r['forecast'] is None for r in rows),rows=rows)


def summary(phases):
    selected=[phases[n] for n in PRIMARY]
    trips={r['trip'] for r in selected}
    check(len(trips)==len(PRIMARY) and [r['rank'] for r in selected]==[18,21,24] and
          all(not r['synthetic'] for r in selected),'independent primary trips')
    with ZipFile(ROOT/'POMIAR_R006/GTFS.zip') as z, z.open('stop_times.txt') as f, io.TextIOWrapper(f,encoding='utf-8-sig',newline='') as inp:
        reader=csv.reader(inp); header=next(reader);t=header.index('trip_id');p=header.index('pickup_type')
        counts=Counter(row[t] for row in reader if row[t] in trips and row[p]=='0')
    keys=('verified','wrong_initial','wrong_after','early_correct','early_wrong','held_fallback','target','held_read_during_training')
    sums={m:{k:sum(r['arms'][m][k] for r in selected) for k in keys} for m in ARMS}
    classes={k:sum(r['arms']['INDEX']['classical'][k] for r in selected) for k in ('correct','wrong','abstained')}
    matches={r['profile']:matched_threshold(r) for r in selected}
    equal_inputs={k:sum(v[k] for v in matches.values()) for k in ('correct','wrong','abstained')}
    new=sums['R011'];baseline=sums['INDEX']
    return dict(primary=sorted(trips),eligible_stops={t:counts[t] for t in sorted(trips)},requests_per_method=sums['INDEX']['verified'],
                held_windows=sum(len(r['arms']['R011']['results'])-2 for r in selected),arms=sums,
                classical_prior_deliveries=classes,supplemental_same_evidence=equal_inputs,matched_traces=matches,
                pre_read_capability=new['early_correct']>0 and new['early_wrong']==0,
                whole_task_advantage=(new['target']<baseline['target'] and
                 new['wrong_after']+new['wrong_initial']<=baseline['wrong_after']+baseline['wrong_initial']))
