"""Exercise request conflicts, persistence, class boundaries and a real R013 data upgrade."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from scope_trial import invoke,cli,interrupted,last_seq
from evidence_r014 import traffic
from design import CODE,case,q,save,encoded,check,workers,sql
from RUNTIME_C71 import auth_headers,call

def submit_args(ident,point):
    return ('--submit',ident,'--coord',encoded(point))

def refused(work,error,*args):
    attempt=subprocess.run(cli(work,*args),capture_output=True,text=True)
    check(attempt.returncode!=0 and error in attempt.stderr,'odmowa '+error)

def reject(ready,path,b,reason,authenticated=True,headers=None):
    with closing(http.client.HTTPConnection('127.0.0.1',ready['TARGET']['port'],timeout=15)) as c:
        c.request('POST',path,body=encoded(b).encode(),headers=headers or
                  (auth_headers(ready['TARGET'],path,b) if authenticated else {'Content-Type':'application/json'}))
        response=c.getresponse();body=json.loads(response.read())
    check((response.status,body)==(409,{'error':'KERNEL_C6D_'+reason}),'wiązanie fizyczne '+reason)

def shared(work):
    cfg,job,_=case('ordinary');save(work/'PUBLIC_CONTRACT.json',cfg)
    def rows(table):
        return sql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT count(*) FROM '+table)[0][0]
    def ask(ident,point):
        return invoke(work,*submit_args(ident,point))
    with workers(CODE,work,cfg['schema'],job) as (ready,tokens):
        invoke(work)
        for i,mag in enumerate((40,47)):
            ask('nauka-'+str(i),q(43,i,sign=1));ask('pierwszy-'+str(i),q(mag,i,zeros=2))
        logs=traffic(work,'TARGET')
        bodies={r['reply']['class_id']:r['body'] for r in logs if r['path']=='/commit'}
        old=bodies['short'];other=bodies['long']
        initial_calls=(rows('origins'),rows('effects'));initial_wire=rows('wire')
        origin=next(r['body'] for r in logs if r['path']=='/origin')
        reject(ready,'/origin',{**origin,'id':'bez-uprawnienia-origin'},'R014_CONTROLLER_NONCE',False)
        reject(ready,'/commit',{**old,'id':'bez-uprawnienia-commit'},'R014_CONTROLLER_NONCE',False)
        tampered={**old,'cert_sha':'0'*64,'id':'zly-dispatch'}
        headers=auth_headers(ready['TARGET'],'/commit',old)
        headers.update({k:v for k,v in auth_headers(ready['TARGET'],'/commit',tampered).items() if k!='X-P1-Dispatch-MAC'})
        reject(ready,'/commit',tampered,'R014_DISPATCH_AUTH',headers=headers)
        check((rows('origins'),rows('effects'),rows('wire'))==(*initial_calls,initial_wire),'brak zapisu bez autoryzacji')
        headers=auth_headers(ready['TARGET'],'/origin',origin)
        with closing(http.client.HTTPConnection('127.0.0.1',ready['TARGET']['port'],timeout=15)) as c:
            c.request('POST','/origin',body=encoded(origin).encode(),headers=headers)
            response=c.getresponse();reply=json.loads(response.read())
        check(response.status==200 and reply['id']==origin['id'],'autoryzowane powtórzenie źródła')
        reject(ready,'/origin',origin,'R014_CONTROLLER_REPLAY',headers=headers)
        reject(ready,'/commit',{**old,'coord':other['coord'],'class_id':other['class_id'],'id':'sprawdzenie-1'},'R014_FOREIGN_LEASE')
        reject(ready,'/commit',{**other,'source_sha':old['source_sha'],'client_value':old['client_value'],
                                'value_sha256':old['value_sha256'],'id':'sprawdzenie-2'},'R014_SCOPE_VALUE_BIND')
        replays={r['reply']['class_id']:r['body'] for r in logs if r['path']=='/origin' and r['body']['mode']=='DELTA_SUBSET'}
        reject(ready,'/origin',{**replays['long'],'checkpoint':replays['short']['checkpoint'],'id':'sprawdzenie-3'},
               'R014_SCOPE_CHECKPOINT')
        check((rows('origins'),rows('effects'))==initial_calls,'brak zapisu po błędnym powiązaniu')
        point=q(47,1,zeros=3)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=list(pool.map(lambda _:ask('równolegle',point),range(2)))
        check(a==b and a['result']['status']=='EFFECT_CONFIRMED' and rows('effects')==initial_calls[1]+1,'współbieżne ponowienie')
        mark=last_seq(work)
        refused(work,'R014_REQUEST_ID_CONFLICT',*submit_args('równolegle',q(40,0,zeros=3)))
        check(invoke(work,'--read-result','równolegle')==a and last_seq(work)==mark,'odczyt bez nowego wywołania')
        args=submit_args('zapisywany',q(47,1,zeros=4))
        with interrupted(work,'short','R014_BEFORE_PUBLICATION',args,router=True):
            rid,raw=sql(work/'LOCAL_ROUTER.sqlite','SELECT local_id,response FROM requests WHERE id=?',('zapisywany',))[0]
            saved=sql(work/'klasy/short/MACHINE.sqlite','SELECT body FROM c76_results WHERE request_id=?',(rid,))[0][0]
            check(raw is None,'wynik przed publikacją')
            refused(work,'R014_RESULT_PENDING_OR_UNKNOWN','--read-result','zapisywany')
        mark=last_seq(work);count=rows('effects')
        restored=invoke(work,*args)
        check(restored['result']==json.loads(saved) and last_seq(work)==mark and rows('effects')==count,
              'ponowna publikacja bez ponownej pracy')
        args=submit_args('stara-generacja',q(40,0,zeros=4))
        with interrupted(work,'long','SEND_STARTED_DURABLE',args):
            advance=call(ready['TARGET'],'/advance',{'token':tokens['TARGET']})
        check(advance['new']==advance['old']+1,'wspólna generacja')
        stale=invoke(work,*args)['result']
        check(stale['mode']=='PHYSICAL_FALLBACK' and len(stale['denied_effect_attempts'])==1 and not stale['effects']
              and rows('effects')==count,'odmowa starego zezwolenia mimo restartu')
        neighbour=ask('sąsiad-po-zmianie',q(47,1,zeros=5))['result']
        check(neighbour['mode']=='PHYSICAL_FALLBACK' and not neighbour['effects'] and rows('effects')==count
              and invoke(work,'--read-result','równolegle')==a,'zmiana generacji na całym węźle')
        db=work/'klasy/long/MACHINE.sqlite';backup=db.with_suffix('.test-copy')
        db.rename(backup)
        try:
            mark=last_seq(work)
            refused(work,'R014_MISSING_CLASS_HISTORY',*submit_args('brak-bazy',q(40,0,zeros=1)))
            check(not db.exists() and last_seq(work)==mark and invoke(work,'--read-result','równolegle')==a,
                  'brak historii jednej klasy, działający odczyt drugiej')
        finally:
            backup.rename(db)
        check(ask('brak-bazy',q(40,0,zeros=1))['class_id']=='long','odzyskanie po przywróceniu własnej bazy')
    return dict(refused_memberships=['lease','value_source','checkpoint'],extra_origins_and_effects_on_refusal=[0,0],
                submissions_same_id=2,duplicate_deliveries=0,conflicting_id_refused=True,interrupted_publication=True,
                new_calls_to_republish=0,shared_generation_checked_in_both_classes=True,stale_attempts_without_effect=1,
                missing_history_refused=True,real_sigkills=2)

def migration(work,parent):
    cfg,job,_=case('ordinary')
    wanted=json.loads(json.dumps(cfg))
    sources=cfg.pop('sources');cfg['schema'].pop('local_classes_r014')
    cfg.update(profile='SCHEMA_LIFECYCLE_C71',source_id=cfg['schema']['result_contract']['source_id'],**sources['long'])
    save(work/'PUBLIC_CONTRACT.json',cfg)
    db=work/'MACHINE.sqlite';old=parent/'KOD'
    def bindings():
        return [sql(db,'SELECT digest FROM '+name) for name in ('c81_binding','r013_binding')]
    def stored():
        return sql(db,'SELECT request_id,body,digest,event_seq FROM c76_results ORDER BY event_seq')
    with workers(old,work,cfg['schema'],job):
        invoke(work,code=old)
        for rid,point in [('nauka',q(43,0,sign=1)),('historia',q(40,0,zeros=2))]:
            with closing(sqlite3.connect(db)) as c,c:
                c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,encoded(point)))
            invoke(work,code=old)
        saved=stored();before=bindings();history=invoke(work,'--read-result','historia',code=old)
        check(history['status']=='EFFECT_CONFIRMED' and len(saved)==2,'oryginalna baza i wysłany wynik R013')
        mark=last_seq(work)
        with interrupted(work,None,'R014_VALUE_UPGRADE_BEFORE_COMMIT',('--read-result','historia')):
            check(bindings()==before,'niezatwierdzona migracja')
        check(bindings()==before and stored()==saved and invoke(work,'--read-result','historia',code=old)==history,'wycofanie obu wiązań')
        for _ in range(2):
            check(invoke(work,'--read-result','historia')==history and stored()==saved,'historia po migracji')
        after=bindings();check(all(a!=b for a,b in zip(before,after)),'migracja obu czytników')
        check(sql(db,"SELECT op,count(*) FROM events WHERE op LIKE 'R014%UPGRADED' GROUP BY op")==
              [('R014_C81_READER_UPGRADED',1),('R014_VALUE_READER_UPGRADED',1)],'jednorazowy zapis migracji')
        save(work/'PUBLIC_CONTRACT.json',wanted)
        refused(work,'R014_KEEP_SINGLE_CLASS_HISTORY','--read-result','historia')
        save(work/'PUBLIC_CONTRACT.json',cfg)
        check(invoke(work,'--read-result','historia')==history and last_seq(work)==mark,'historia bez ruchu sieciowego')
    return dict(historical_publications=2,byte_identical=True,pending_upgrade_rolled_back=True,old_reader_after_kill=True,
                binding_changes=2,upgrade_events=2,new_calls_on_migration=0,refused_reinterpretation=True,real_sigkills=1)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--rodzic',type=Path,required=True);ap.add_argument('--wynik',type=Path,required=True)
    args=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r014-bramy-') as tmp:
        a=Path(tmp)/'two';b=Path(tmp)/'old';a.mkdir();b.mkdir()
        data={'shared':shared(a),'migration':migration(b,args.rodzic.resolve()),'real_sigkills':3}
    save(args.wynik,data);print('R014_BRAMY=OK',flush=True)
