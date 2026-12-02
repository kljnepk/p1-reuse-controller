"""Physical file trials with disagreement, evidence binding and ordered elimination."""
import collections
import json
from pathlib import Path
import sys
import tempfile

def verify(d):
    from sciezka import need,vote
    probes=d['probes']
    need(len(probes)==3,'trzy próby aktywne')
    last=0;prior=None;counts=[]
    for p in probes:
        plan,answer,r=p['plan'],p['answer'],p['receipt']
        old=plan['before_h']
        votes=collections.Counter(vote(h,plan['coord']) for h in old)
        selected=[h for h in old if vote(h,plan['coord'])==r['label']]
        need((prior is None or prior==old) and votes['ALLOW']==plan['allow_votes'] and votes['DENY']==plan['deny_votes']
             and min(votes['ALLOW'],votes['DENY'])>0 and selected==answer['after_h'] and selected!=old
             and plan['coord']==r['coord'] and r['label']==p['direct'][0]==answer['label'] and r['read_evidence']==p['direct'][1]
             and r['mode']=='ACTIVE_CHECKPOINT' and r['replay']['stage']==2
             and d['last_subset']<p['planned']<p['paid']<p['answered'] and last<p['planned'],'wybór i zapłacona obserwacja')
        last=p['answered'];counts.append(len(old));prior=selected
    counts.append(len(prior))
    h,=prior;terms={t['field']:t['coefficient'] for t in h['terms']}
    need(counts==[8,4,2,1] and h['op']=='>=' and h['threshold']==0 and terms=={'file.extent':1,'range.offset':-1,'range.length':-1},
         'nierówność trzech pól')
    return dict(counts=counts,physical_probes=len(probes),terms=terms)

def run(root):
    sys.path.insert(0,str(root/'RDZEN_R005'))
    import uruchom as task
    from audyt import rows,direct_read
    with tempfile.TemporaryDirectory(prefix='p1-r017-hipotezy-') as td:
        work=Path(td)/'pliki';task.run_case(work,'active')
        db=work/'MACHINE.sqlite';bank=work/'PRIVATE/pliki'
        events=rows(db,"select seq,payload from events where domain='JOINT' and op='PAID' order by seq")
        paid={json.loads(e['payload'])['id']:e['seq'] for e in events}
        origin={r['id']:json.loads(r['receipt']) for r in rows(work/'LIVE_TARGET/PHYSICAL.sqlite','select id,receipt from origins')}
        probes=[]
        for plan in rows(db,'select * from c78_active_plans order by event_seq'):
            k=plan['id'];r=origin[k];a,=task.rows(db,"select * from c78_active_answers where id=?",(k,))
            probes.append(dict(plan=json.loads(plan['body']),answer=json.loads(a['body']),receipt=r,
                               planned=plan['event_seq'],paid=paid[k],answered=a['event_seq'],direct=direct_read(bank,r['coord'])))
        data=dict(probes=probes,last_subset=max(paid[k] for k,r in origin.items() if r['mode']=='DELTA_SUBSET'))
        return dict(evidence=data,summary=verify(data))

if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    root,dest=map(Path,sys.argv[1:]);dest.write_text(json.dumps(run(root.resolve()),ensure_ascii=False),encoding='utf-8')
