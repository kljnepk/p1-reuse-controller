"""Crash a real class worker at the source upgrade, the physical read and local quarantine."""
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import signal
import subprocess
import time

from study import FIXTURE_SHA, local_checks
from plan_r015 import contract, encoded, save, sha, stamp, check
from measure_r015 import cli, committed, cut, invoke
from design import q, workers
from evidence_r014 import argv, query, snapshot, traffic
from LOCAL_ROUTER_R014 import replace_file
from RUNTIME_C71 import call

PARENT_NATIVE='693682f3007a7a2c5d1d951ce1c4fab806d62c264e4808bcaf16e02d3b864485'
LONG=300+int(PARENT_NATIVE[:2],16)
SHORT=LONG+7
METHOD='P1_post3'

def save_switch(work,scope=None):
    setting=dict(class_id=scope,literal=str(SHORT)+'.000' if scope=='short' else None)
    replace_file(work/'PRIVATE/R015_data.json',(encoded(setting)+'\n').encode())

def setup(work):
    cfg,job=contract(METHOD,work)
    for f in cfg['schema']['fields']:
        if f['path']=='number.magnitude':
            f['values']=[LONG,LONG+3,SHORT]
    for i,(scope,num) in enumerate([('long',LONG),('short',SHORT)]):
        cfg['sources'][scope]=dict(e1=q(num,i),seed_negative=q(LONG+3,i,enabled=0))
    save(work/'PUBLIC_CONTRACT.json',cfg)
    return cfg,job

def task(name,scope,point):
    return dict(id=name,scope=scope,point=point)

def train(code,work):
    save_switch(work)
    invoke(code,work,METHOD)
    for i,(scope,value) in enumerate([('long',LONG),('short',SHORT)]):
        for rid,point in [('train',q(LONG+3,i,sign=1)),('seen',q(value,i,zeros=3)),('other',q(value,i,zeros=2))]:
            invoke(code,work,METHOD,task(rid+'-'+scope,scope,point))

@contextmanager
def stopped(code,work,request,boundary):
    scope=request['scope']
    marker=work/'klasy'/scope/('FAULT_'+boundary+'.json')
    check(not marker.exists(),'nowy proces '+boundary)
    command=cli(code,work,METHOD,request)+['--fault',boundary]
    with (work/(boundary+'.log')).open('w+') as out:
        proc=subprocess.Popen(command,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            end=time.monotonic()+120
            while not marker.exists():
                if proc.poll() is not None or time.monotonic()>end:
                    out.seek(0);raise RuntimeError('nie osiągnięto '+boundary+' '+out.read()[-1800:])
                time.sleep(.025)
            pid=json.loads(marker.read_text())['pid']
            check(os.getpgid(pid)==proc.pid,'tożsamość zatrzymanego wykonawcy')
            yield pid
            check(proc.poll() is None and os.getpgid(pid)==proc.pid,'proces czekał do końca kontroli')
            os.kill(pid,signal.SIGKILL)
            check(proc.wait(timeout=30)!=0,'rzeczywisty SIGKILL '+boundary)
        finally:
            if proc.poll() is None:
                with suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGKILL)
                proc.wait(timeout=25)
            marker.unlink(missing_ok=True)

def historic(work):
    return query(work/'LOCAL_ROUTER.sqlite',"SELECT id,response,digest FROM requests WHERE response IS NOT NULL ORDER BY seq")

def binding(db):
    row=query(db,'SELECT body,digest FROM r013_binding')[0]
    check(stamp(json.loads(row['body']))==row['digest'],'wiązanie wersji')
    return row['digest']

def values(work,scope,obs):
    return [r for r in traffic(work,'TARGET') if r['path']=='/origin' and r['body']['id']==obs and
            r['reply']['class_id']==scope]

def run(old,new,work,context=False):
    cfg,job=setup(work);scope='short';db=work/'klasy'/scope/'MACHINE.sqlite'
    bad=task('zmiana',scope,q(SHORT,1,zeros=3))
    good=task('zdrowa','long',q(LONG,0,zeros=4))
    key='client/'+sha(bad['id'].encode());phys=key+':FALLBACK'
    with workers(new,work,cfg['schema'],job) as (ready,tokens):
        train(new if context else old,work)
        old_history=historic(work);old_binding=binding(db)
        old_rule=snapshot(work,scope);check(old_rule['mode']=='READY','reguła na starcie')
        previous_checks=[r for r in local_checks(work) if r['scope']==scope]
        check(previous_checks==[],'nowa obserwacja w działającej regule')
        save_switch(work,scope)
        if context:
            with stopped(new,work,bad,'R013_CHECK_BEFORE_READ'):
                advance=call(ready['TARGET'],'/advance',{'token':tokens['TARGET']})
            _,reply=invoke(new,work,METHOD,bad)
            result=committed(work,METHOD,bad,reply)
            changed=[x for x in local_checks(work) if x['request']==key]
            chain=query(db,"SELECT stage FROM l_repairs ORDER BY rowid")
            retired=query(db,"SELECT payload FROM events WHERE op='R013_RETIRED_CONTEXT'")
            after=snapshot(work,scope)
            return dict(advance=advance,result=result,checks=changed,chain=chain,retired=retired,versions=[
                values(work,scope,'original/target/E1')[0]['reply']['version'],values(work,scope,phys)[0]['reply']['version']],
                active_after=sum(c['status']=='ACTIVE' for c in after['certificates']),sigkills=1)
        marker_before=cut(work)
        with stopped(new,work,bad,'R016_UPGRADE_BEFORE_COMMIT'):
            check(binding(db)==old_binding and historic(work)==old_history,'migracja przed zatwierdzeniem')
        check(binding(db)==old_binding and cut(work)==marker_before,'wycofanie przerwanej migracji')
        with stopped(new,work,bad,'R013_CHECK_PAID'):
            check(len(values(work,scope,phys))==1 and historic(work)==old_history and
                  not any(r['request']==key for r in local_checks(work)),'odczyt trwały przed decyzją')
        new_binding=binding(db);check(new_binding!=old_binding,'nowe wiązanie')
        start=snapshot(work,'long')
        with stopped(new,work,bad,'R014_BRANCH_QUARANTINED'):
            suspended=snapshot(work,scope)
            check(not any(c['status']=='ACTIVE' for c in suspended['certificates']) and
                  suspended['mode']=='REPAIR' and len(values(work,scope,phys))==1,'wyłączenie przed obsługą sąsiada')
            before=cut(work);_,healthy=invoke(new,work,METHOD,good);after=cut(work)
            client=committed(work,METHOD,good,healthy)
            wire=traffic(work,'TARGET')
            window=[r for r in wire if before<r['seq']<=after]
            check(snapshot(work,scope)==suspended and snapshot(work,'long')==start,'stabilność podczas równoległej pracy')
            exact=sum(r['path']=='/origin' and r['reply']['argv']==argv(good['point']) for r in wire)
            sends=[r['reply']['client_value'] for r in window if r['path']=='/commit']
            check(sends==[client['value']] and not exact,'zdrowa klasa bez odczytu tej pisowni')
        _,public=invoke(new,work,METHOD,bad);mark=cut(work)
        _,again=invoke(new,work,METHOD,bad)
        check(public==again and cut(work)==mark,'wznowienie i ponowienie bez duplikatu')
        restored=historic(work)
        check(restored[:len(old_history)]==old_history,'zachowanie całych sześciu wcześniejszych odpowiedzi')
        # Re-read old responses through the public router after both branches have migrated.
        for row in old_history:
            p=subprocess.run(cli(new,work,METHOD)+['--read-result',row['id']],capture_output=True,text=True,check=True,timeout=45)
            answers=[json.loads(line.split('=',1)[1]) for line in p.stdout.splitlines() if line.startswith('C76_RESULT=')]
            check(answers==[json.loads(row['response'])],'odczyt historycznej odpowiedzi')
        check(cut(work)==mark,'odczyty historii bez wywołania węzła')
        changes=[r for r in local_checks(work) if r['request']==key]
        origins=values(work,scope,phys)
        before_value=next(r['reply']['client_value'] for r in traffic(work,'TARGET') if r['path']=='/origin'
                          and r['reply']['class_id']==scope and r['reply']['argv']==argv(bad['point']))
        return dict(before_value=before_value,bad=committed(work,METHOD,bad,public),good=client,
                    healthy_exact=exact,healthy_sent=sends,first_paid=len(origins),fresh=origins[0]['reply']['client_value'],
                    branches=query(db,'SELECT stage FROM l_repairs ORDER BY rowid'),checked=changes,scope_mode=suspended['mode'],
                    old_history=[r['digest'] for r in old_history],restored_history=[r['digest'] for r in restored[:len(old_history)]],
                    old_binding=old_binding,new_binding=new_binding,migrations=[len(query(work/'klasy'/s/'MACHINE.sqlite',
                    "SELECT seq FROM events WHERE op='R016_VALUE_READER_UPGRADED'")) for s in ('long','short')],
                    sigkills=3,retry_calls=cut(work)-mark)

def assess(name,d):
    changed={'kind':'number','binary64':float(SHORT+1).hex()}
    if name=='inna_wersja':
        check(d['versions']==[1,2] and d['advance']['new']==d['advance']['old']+1 and d['result']['value']==changed and
              not d['result']['effects'] and len(d['checks'])==len(d['retired'])==1 and d['checks'][0]['comparable'] is False and
              d['chain']==[{'stage':'DONE'}] and d['active_after']==0 and d['sigkills']==1,'odmowa porównania między wersjami')
        return dict(comparable=False,repairs_from_incomparable=0,verified=SHORT+1,sigkills=1)
    check(d['before_value']=={'kind':'number','binary64':float(SHORT).hex()} and
          d['bad']['value']==d['fresh']==changed and not d['bad']['effects'] and
          d['good']['value']=={'kind':'number','binary64':float(LONG).hex()} and len(d['good']['effects'])==1 and
          d['healthy_sent']==[d['good']['value']] and d['healthy_exact']==d['retry_calls']==0 and
          d['first_paid']==1 and d['old_binding']!=d['new_binding'] and d['migrations']==[1,1] and
          d['restored_history']==d['old_history'] and len(set(d['old_history']))==6 and
          len(d['checked'])==1 and d['checked'][0]['comparable'] and d['checked'][0]['label']=='DENY' and
          d['branches']==[{'stage':'DONE'},{'stage':'OFF_FINAL'}] and d['scope_mode']=='REPAIR' and
          d['sigkills']==3,'wznowienie wyłączenia jednej reguły na nowych liczbach')
    return dict(previous=SHORT,verified=SHORT+1,healthy=LONG,healthy_exact=0,client_fallback_reads=1,
                saved_history=6,sigkills=3,repeat_calls=0)
