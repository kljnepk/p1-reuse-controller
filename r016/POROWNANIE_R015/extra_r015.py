"""Follow-up controls declared after one preliminary pair. Timings are outside the paired series."""
from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
from plan_r015 import E,PLAN,NUM,SCOPES,WORLDS,check,contract,encoded,laboratory,rule_file,save,sha,stamp,stream
from measure_r015 import cli,committed,cut,evidence,invoke,run_arm
from audit_r015 import analyze,expected
from evidence_r014 import argv,query,snapshot
from design import workers

SUPPLEMENT_SHA='3a3615b13a48e997f69f4bbc20c27948746d8024f7c04ed56c81f3897a8a6c65'
check(sha((E/'UZUPELNIENIE.json').read_bytes())==SUPPLEMENT_SHA,'protokół dodatkowych prób')

def condition(work,method,scope):
    if method.startswith('P1_'):
        return snapshot(work,scope)
    db=work/'klasy_cache'/scope/'cache.sqlite'
    return dict(state=query(db,'SELECT mode,revision FROM state'),entries=query(db,'SELECT * FROM entry ORDER BY key'))

def child_answer(text):
    values=[json.loads(r.split('=',1)[1]) for r in text.splitlines() if r.startswith(('C76_RESULT=','R015_RESULT='))]
    check(len(values)==1,'zakończenie procesu klienta')
    return values[0]

def pause_trial(code,pin,work,method,variant):
    cfg,job=contract(method,work);save(work/'PUBLIC_CONTRACT.json',cfg);rows=stream(variant)
    by_id={r['id']:r for r in rows};world='zmiana_long';p1=method.startswith('P1_')
    with workers(code,work,cfg['schema'],job) as (ready,_):
        rule_file(work,world,False);invoke(code,work,method)
        for i,r in enumerate(rows[:8]):
            if i==PLAN['switch_after_requests']:
                rule_file(work,world,True)
            invoke(code,work,method,r)
        invoke(code,work,method,by_id['q04-short'])
        good=by_id['q05-short'];bad=by_id['q04-long']
        healthy_before=condition(work,method,'short');bad_before=condition(work,method,'long')
        marker=(work/'klasy/long/FAULT_R014_BRANCH_QUARANTINED.json' if p1 else work/'klasy_cache/long/PAUSED.json')
        check(not marker.exists(),'świeża próba zatrzymania')
        proc=subprocess.Popen(cli(code,work,method,bad,pause=True),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        try:
            deadline=time.monotonic()+180
            while not marker.exists() and proc.poll() is None:
                check(time.monotonic()<deadline,'przekroczony czas wejścia w naprawę');time.sleep(.025)
            paused=marker.exists()
            if not paused:
                out,err=proc.communicate(timeout=10);check(proc.returncode==0,'kontroler przed kwarantanną '+err[-1000:])
                result=committed(work,method,bad,child_answer(out))
                return dict(method=method,variant=variant,entered=False,bad=result,bad_before=bad_before,
                            bad_after=condition(work,method,'long'),outcome='PHYSICAL_RETURN_WITHOUT_QUARANTINE')
            info=json.loads(marker.read_text());pid=info['pid']
            check(os.getpgid(pid)==proc.pid,'tożsamość rzeczywiście zatrzymanego procesu')
            frozen_damaged=condition(work,method,'long')
            lo=cut(work);_,answer=invoke(code,work,method,good);hi=cut(work)
            check(os.getpgid(pid)==proc.pid and proc.poll() is None,'żądanie sąsiada przed wznowieniem')
            healthy_during=condition(work,method,'short');bad_during=condition(work,method,'long')
            os.kill(pid,signal.SIGKILL)
            proc.communicate(timeout=30);check(proc.returncode!=0,'przerwanie zablokowanego wykonawcy')
            marker.unlink(missing_ok=True)
            _,resumed=invoke(code,work,method,bad);last=cut(work)
            _,again=invoke(code,work,method,bad)
            check(resumed==again and cut(work)==last,'ponowne odczytanie jednego wyniku')
            traces=evidence(work,method,cfg,pin)
            return dict(method=method,variant=variant,entered=True,bad=committed(work,method,bad,resumed),good=committed(work,method,good,answer),
                        bad_before=bad_before,bad_paused=frozen_damaged,bad_during=bad_during,healthy_before=healthy_before,
                        healthy_during=healthy_during,healthy_after=condition(work,method,'short'),bounds=[lo,hi,last],wire=traces['wire'],
                        target_epoch=ready['TARGET']['epoch'],retry_extra_calls=0,sigkill=1,outcome='HEALTHY_RETURN_DURING_QUARANTINE')
        finally:
            if proc.poll() is None:
                with suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGKILL)
                proc.communicate(timeout=20)
            marker.unlink(missing_ok=True)

def audit_pause(data):
    p1=data['method']=='P1_post3';before=data['bad_before'];x=data['bad']
    check(x['id']=='q04-long' and x['value']==expected(tuple(argv(x['q'])),'long','long'),'wynik uszkodzonej klasy')
    if not data['entered']:
        check(bool(x['paid']) and not x['effects'] and data['bad_after']==before and data['outcome']=='PHYSICAL_RETURN_WITHOUT_QUARANTINE',
              'przyczyna braku kwarantanny')
        return dict(entered=False,healthy_during=None,reason='physical_read_without_local_rule_change',sigkills=0)
    lo,hi,end=data['bounds'];events=data['wire'];g=data['good'];snap=data['bad_paused']
    check(snap==data['bad_during'] and data['healthy_before']==data['healthy_during']==data['healthy_after'] and
          data['retry_extra_calls']==0 and data['sigkill']==1 and lo<hi<=end,'granice rzeczywistej pauzy')
    if p1:
        check(snap['mode']=='REPAIR' and not any(r['status']=='ACTIVE' for r in snap['certificates']),'kwarantanna P1')
    else:
        check(snap['state']==[{'mode':'exact','revision':2}],'wyłączenie klasycznej normalizacji')
    window=[e for e in events if lo<e['seq']<=hi];effects=g['effects']
    check(g['id']=='q05-short' and g['scope']=='short' and g['value']==expected(tuple(argv(g['q'])),'short',None)
          and len(effects)==1 and effects[0]['delivered']==g['value'] and g['paid'] is None,'zdrowy klient podczas pauzy')
    check(window and all(e['scope']=='short' for e in window) and
          any(e['path'] in ('/commit','/cache-commit') and e['id']==effects[0]['id'] and e['value']==g['value'] for e in window) and
          not any(e['path']=='/origin' and e['argv']==argv(g['q']) and e['seq']<=hi for e in events),'pełna odpowiedź bez własnego wykonania')
    return dict(entered=True,healthy_during=True,value=g['value'],exact_calls_before_client_return=0,sigkills=1,resume_target_calls=
                sum(hi<e['seq']<=end and e['path']=='/origin' for e in events))

def extras(code,pin):
    result={'measurements':{},'pauses':{}}
    cases=[(w,'CACHE_fresh_seen','fixed') for w in WORLDS]
    cases.extend([('zmiana_long',m,'unseen') for m in ('P1_post3','CACHE_post3','CACHE_fresh_seen')])
    for world,method,variant in cases:
        name='/'.join([world,method,variant])
        with tempfile.TemporaryDirectory(prefix='p1-r015-dodatkowa-') as td:
            d=run_arm(code,pin,Path(td),world,method,variant)
        result['measurements'][name]=dict(evidence=d,metrics=analyze(d,pin))
        print('R015_PROBA_DODATKOWA='+name,flush=True)
    for variant in ('fixed','unseen'):
        for method in ('P1_post3','CACHE_post3'):
            with tempfile.TemporaryDirectory(prefix='p1-r015-pauza-') as td:
                d=pause_trial(code,pin,Path(td),method,variant)
            name=variant+'/'+method;result['pauses'][name]=dict(evidence=d,metrics=audit_pause(d))
            print('R015_PAUSE='+name+' '+str(d['entered']),flush=True)
    return result

def check_extras(data,pin):
    names={w+'/CACHE_fresh_seen/fixed' for w in WORLDS}|{'zmiana_long/'+m+'/unseen' for m in ('P1_post3','CACHE_post3','CACHE_fresh_seen')}
    check(set(data['measurements'])==names,'wszystkie dodatkowe strumienie')
    for name,entry in data['measurements'].items():
        d=entry['evidence'];check(name=='/'.join((d['world'],d['method'],d['variant'])) and entry['metrics']==analyze(d,pin),'porównanie dodatkowe')
    check(set(data['pauses'])=={v+'/'+m for v in ('fixed','unseen') for m in ('P1_post3','CACHE_post3')},'obie próby pauzy')
    for name,entry in data['pauses'].items():
        d=entry['evidence'];check(name==d['variant']+'/'+d['method'] and entry['metrics']==audit_pause(d),'próba lokalnej kwarantanny')

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--wynik',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r015-prywatne-') as td:
        code=Path(td)/'KOD';pin=laboratory(code);val=extras(code,pin);check_extras(val,pin)
    save(a.wynik,val)
