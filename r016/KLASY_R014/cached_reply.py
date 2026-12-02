"""A client receives a complete cached answer while the other local class is waiting for repair."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
from scope_trial import invoke,interrupted,last_seq,stage
from design import CODE,E,case,q,encoded,digest,check,save,workers
from evidence_r014 import snapshot,active,query,traffic,argv,parser,reference
from KERNEL_C6D import dg

PROTOCOL_SHA='82ce0cf3e5bb603999968c196ad4a1758f81c5c3c4c13ec4ce4ecdafa4b82dd2'
def verify_cached(d):
    check(digest((E/'PROBA_BEZ_WYWOLANIA.json').read_bytes())==PROTOCOL_SHA,'protokół próby uzupełniającej')
    cfg,job,_=case('ordinary');cfg['schema']['result_contract']['audit_every']=3
    check(d['contract']==cfg,'konfiguracja próbkowania')
    rows=d['wire'];marks=d['marks'];app=parser();snap=d['healthy_before']
    check(snap==d['healthy_during']==d['healthy_after'] and len(active(snap))==2,'zachowanie obu warunków')
    cert=next(c for c in active(snap) if c['label']=='ALLOW')
    check(not active(d['bad_paused']) and d['bad_paused']['mode']=='REPAIR' and d['bad_stage']=='SOURCE' and d['resumed_stage']=='OFF_FINAL' and
          d['process_alive_at_return'] is True,'uszkodzona klasa nadal czekała')
    check([r['seq'] for r in rows]==list(range(1,len(rows)+1)) and all(r['status']==200 for r in rows),'cały dziennik')
    origins={};effects={};seen=set()
    for row in rows:
        if row['path']=='/status':continue
        b=row['body'];r=row['reply'];scope=('long','short')[b['coord']['cli']['alias']]
        key=(scope,b['id']);check(r['class_id']==scope and r['coord']==b['coord'],'wspólna trasa')
        if row['path']=='/origin':
            check(key not in origins and r['argv']==argv(b['coord']) and
                  r['client_value']==reference(app,r['argv'],job['control_literal']),'wynik aplikacji')
            origins[key]=(row['seq'],r);seen.add(tuple(r['argv']))
        else:
            check(row['path']=='/commit' and key not in effects and r['client_value']==b['client_value'] and
                  r['value_sha256']==dg(b['client_value']) and r['lease_sha']==dg(b['lease']),'fizyczna dostawa')
            effects[key]=(row['seq'],r)
    points={'nauka-short':q(43,1,sign=1),'nauka-long':q(43,0,sign=1),'zdrowa-2':q(47,1,zeros=2),
            'wyjatek':q(40,0,zeros=3),'zdrowa-3':q(47,1,zeros=3),'zdrowa-4':q(47,1,zeros=4),'uszkodzona-po':q(40,0,zeros=4)}
    published={row['request_id']:row for row in d['published']}
    check(set(points)==set(published) and len(published)==len(d['published']),'pełny strumień odbiorcy')
    wrong_pre=wrong_late=0
    for rid,point in points.items():
        item=published[rid];x=item['result'];truth=reference(app,argv(point),job['control_literal'])
        check(x['client_value']==truth and item['class_id']==x['class_id']==('long','short')[point['cli']['alias']]
              and x['coord']==point and x['request_id']=='client/'+digest(rid.encode()),'wynik klienta '+rid)
        for e in x['effects']:
            if e['kind']=='INITIAL_Y1':
                wrong_pre+=e['delivered']!=truth
            else:
                _,ack=effects[(x['class_id'],e['id'])]
                check(e['delivered']==ack['client_value'],'treść wysłana przed kontrolą')
                wrong_late+=e['delivered']!=truth
    check(published['wyjatek']['result']['status']=='EFFECT_CONTRADICTED' and wrong_pre==2 and wrong_late==1,'historia skutków')
    check(marks['paused']<marks['running_return']<=marks['resumed'] and
          not any(r['path'] in ('/origin','/commit') and r['reply']['class_id']=='long'
                  and marks['paused']<r['seq']<=marks['running_return'] for r in rows),'kolejność naprawy')
    for rid,n in [('zdrowa-3',2),('zdrowa-4',3)]:
        x=published[rid]['result'];effect=x['effects'][0]
        seq,ack=effects[('short',effect['id'])]
        anchor_seq,anchor=origins[('short',ack['value_source'])]
        check(anchor_seq<seq and anchor['mode']=='PROSPECTIVE_VALIDATION' and
              ack['cert_sha']==dg(json.loads(cert['proof'])) and ack['value_source']==cert['source'] and
              x['status']=='CACHED_UNCHECKED' and x['verified_observation'] is None and len(x['effects'])==1 and
              x['audit']==dict(ordinal=n,selected=False) and effect['observed'] is None and
              tuple(argv(x['coord'])) not in seen and anchor['client_value']==ack['client_value']==x['client_value'],
              'pełna odpowiedź bez własnego wywołania celu')
        check(marks['paused']<seq<=marks['running_return'] if n==2 else marks['resumed']<seq,'moment dostawy')
    check(d['client_during']==published['zdrowa-3'] and d['client_after']==published['zdrowa-4'] and
          published['uszkodzona-po']['result']['mode']=='PHYSICAL_FALLBACK','rzeczywista odpowiedź publicznego klienta')
    return dict(requests=7,correct_final=7,exact_parser_omitted=2,omitted_during_neighbour_pause=1,
                correct_answer=published['zdrowa-3']['result']['client_value'],target_calls=len(origins),direct_calls=7,
                initial_wrong=wrong_pre,later_wrong=wrong_late,local_sigkills=1)

def run(work):
    import os
    cfg,job,_=case('ordinary');cfg['schema']['result_contract']['audit_every']=3;save(work/'PUBLIC_CONTRACT.json',cfg)
    def args(rid,point):return ('--submit',rid,'--coord',encoded(point))
    with workers(CODE,work,cfg['schema'],job):
        invoke(work)
        invoke(work,*args('nauka-short',q(43,1,sign=1)));invoke(work,*args('nauka-long',q(43,0,sign=1)))
        invoke(work,*args('zdrowa-2',q(47,1,zeros=2)));healthy=snapshot(work,'short')
        bad=args('wyjatek',q(40,0,zeros=3));marks={}
        with interrupted(work,'long','R014_BRANCH_QUARANTINED',bad) as stopped:
            marks['paused']=last_seq(work);bad_snap=snapshot(work,'long')
            during=invoke(work,*args('zdrowa-3',q(47,1,zeros=3)))
            marks['running_return']=last_seq(work);middle=snapshot(work,'short');bad_stage=stage(work,'long')[-1]['stage']
            alive=os.getpgid(stopped['pid'])>0
        invoke(work,*bad);marks['resumed']=last_seq(work)
        after=invoke(work,*args('zdrowa-4',q(47,1,zeros=4)));invoke(work,*args('uszkodzona-po',q(40,0,zeros=4)))
        data=dict(contract=cfg,wire=traffic(work,'TARGET'),healthy_before=healthy,healthy_during=middle,healthy_after=snapshot(work,'short'),
                  bad_paused=bad_snap,bad_stage=bad_stage,resumed_stage=stage(work,'long')[-1]['stage'],process_alive_at_return=alive,marks=marks,client_during=during,client_after=after,
                  published=[json.loads(x['response']) for x in query(work/'LOCAL_ROUTER.sqlite','SELECT response FROM requests ORDER BY seq')])
    return dict(evidence=data,evidence_sha256=dg(data),portable=verify_cached(data))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wynik',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r014-odpowiedz-') as tmp:result=run(Path(tmp))
    save(a.wynik,result);print('R014_BEZ_WYWOLANIA='+str(result['portable']['exact_parser_omitted']),flush=True)
