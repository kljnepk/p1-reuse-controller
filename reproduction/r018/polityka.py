"""Cross the hidden change and the publication policy on the identical unseen stream."""
import json
import sys
import tempfile
from pathlib import Path

def verify(rows):
    def need(ok,why):
        if not ok: raise ValueError(why)
    ref=rows['zmiana_long/DIRECT']
    stable=rows['staly/P1_post3']
    changed=rows['zmiana_long/P1_post3']
    first=next(i for i,(a,b) in enumerate(zip(ref['results'],stable['results'])) if a['value']!=b['value'])
    rid=ref['results'][first]['id']
    def observable(d):
        # Initializing the two branches is concurrent. Compare the semantic inputs/outputs
        # in order within each branch and each public client. Independent startup ordering varies.
        bounds=[0,d['init_cut'],*d['cuts'][:first+1]]
        keys=('id','scope','q','path','mode','value','source','patch','version','context')
        return [[[{k:e.get(k) for k in keys} for e in d['wire'] if lo<e['seq']<=hi and e['scope']==s]
                 for s in ('long','short')] for lo,hi in zip(bounds,bounds[1:])]
    need(observable(stable)==observable(changed) and all(stable['results'][i]['value']==changed['results'][i]['value'] for i in range(first+1)),
         'publiczne wyniki i obserwacje nie są identyczne do decyzji')
    summary={}
    for name,d in rows.items():
        world,method=name.split('/')
        need(d['world']==world and d['method']==method and d['variant']=='unseen' and len(d['results'])==len(ref['results'])==24,'metadane')
        truth=rows[world+'/DIRECT']['results']
        initial=[];late=[];wrong=[]
        for i,(r,t) in enumerate(zip(d['results'],truth)):
            need((r['id'],r['q'],r['scope'])==(t['id'],t['q'],t['scope']) and t['paid'] and not t['effects'],'wejście')
            if t['value']!=r['value']:wrong.append(r['id'])
            for e in r['effects']:
                if e['delivered']!=t['value']:(initial if e['kind']=='INITIAL_Y1' else late).append(r['id'])
        if method.startswith('P1_'):
            for branch in d['branches'].values():need(branch[0]['stage']=='DONE' and len(branch[0]['fields'])==2,'pełne uczenie')
        item=d['results'][first];beg=d['cuts'][first-1];end=d['cuts'][first]
        exact=[e for e in d['wire'] if e['path']=='/origin' and e['q']==item['q'] and e['seq']<=end and e['scope']==item['scope']]
        summary[name]=dict(correct=24-len(wrong),wrong=wrong,initial=initial,later=late,target=d['counts']['TARGET']['/origin'],
                           first_client=rid,first_value=float.fromhex(item['value']['binary64']),reads_for_first=len(exact))
    need(first>0 and changed['results'][first]['paid'] is None and summary['zmiana_long/P1_post3']['wrong']==[rid] and
         summary['zmiana_long/P1_before']['wrong']==[] and summary['zmiana_long/P1_before']['later']==[]
         and summary['zmiana_long/P1_before']['initial']==summary['zmiana_long/P1_post3']['initial'],'tryby')
    return summary

def run(root):
    sys.path.insert(0,str(root/'POROWNANIE_R015'))
    from plan_r015 import laboratory
    from measure_r015 import run_arm
    with tempfile.TemporaryDirectory(prefix='p1-r018-tryb-') as td:
        tmp=Path(td);code=tmp/'kod';pin=laboratory(code);rows={}
        for world,method in [('staly','P1_post3'),('zmiana_long','P1_post3'),('zmiana_long','P1_before'),
                             ('zmiana_long','CACHE_fresh_seen'),('zmiana_long','DIRECT'),('staly','DIRECT')]:
            key=world+'/'+method
            print('R018_TRYB='+key,flush=True)
            work=tmp/(world+'-'+method);work.mkdir()
            rows[key]=run_arm(code,pin,work,world,method,'unseen')

    return dict(rows=rows,summary=verify(rows))

if __name__=='__main__':
    root,path=map(Path,sys.argv[1:]);result=run(root.resolve());path.write_text(json.dumps(result))
