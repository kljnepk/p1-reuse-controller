"""Process-level recovery and value/lease checks at the actual durable boundaries."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from design import CODE,ROOT,SOURCE,profile,job,workers,invoke,check,save,sql
from measure import enqueue,read_public,wire,independent_argv
from VALUE_R013 import number,validate,application_id
from RUNTIME_C71 import call

@contextmanager
def paused(code,work,name):
    signal_file=work/('FAULT_'+name+'.json')
    with (work/('pause_'+name+'.log')).open('wb') as log:
        proc=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),
                               '--work',str(work),'--fault',name],stdout=log,stderr=subprocess.STDOUT)
        try:
            until=time.monotonic()+180
            while not signal_file.exists():
                if proc.poll() is not None:
                    raise ValueError(name+' '+(work/log.name).read_text()[-1500:])
                if time.monotonic()>=until:
                    raise ValueError('timeout '+name)
                time.sleep(.03)
            yield json.loads(signal_file.read_text())
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=20)
            signal_file.unlink(missing_ok=True)
    check(proc.returncode==-9,'rzeczywisty SIGKILL '+name)

def count(work,table):
    return sql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT count(*) FROM '+table)[0][0]

def final_bytes(work,rid):
    return sql(work/'MACHINE.sqlite','SELECT body,digest,event_seq FROM c76_results WHERE request_id=?',(rid,))

def target_calls(work,rid):
    return sql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT id FROM origins WHERE id=?',(rid,))

def flow(work):
    cfg,train,held=profile('liczba');save(work/'PUBLIC_CONTRACT.json',cfg)
    numbers=[(rid,q) for rid,_,q in held if q['number']['magnitude']==40 and not q['number']['negative'] and rid.startswith('z')]
    check(len(numbers)==3,'three independent unseen spellings')
    with workers(CODE,work,cfg['schema'],job('liczba')) as (ready,tokens):
        invoke(CODE,work,'init');enqueue(work,'training',train)
        with paused(CODE,work,'R013_INITIAL_REMOTE'):
            check(sql(work/'INITIAL_VALUE.sqlite','SELECT count(*) FROM deliveries')[0][0]==1 and
                  not target_calls(work,'training/REFERENCE/PAID') and not final_bytes(work,'training'),'initial delivery before reference')
        invoke(CODE,work,'resume-training')
        check(sql(work/'INITIAL_VALUE.sqlite','SELECT count(*) FROM deliveries')[0][0]==1 and
              read_public(work,'training')['status']=='EFFECT_CONTRADICTED','idempotent actual initial value')
        rid,q=numbers[0];enqueue(work,rid,q)
        with paused(CODE,work,'REMOTE_COMMIT'):
            check(count(work,'effects')==1 and not final_bytes(work,rid) and not target_calls(work,rid+':POST'),
                  'remote full value before first postcheck')
        invoke(CODE,work,'resume-remote')
        check(count(work,'effects')==1 and read_public(work,rid)['verified_observation']['paid_id']==rid+':POST',
              'reconciled one remote delivery')
        for (rid,q),cut in zip(numbers[1:],('R013_CACHED_DONE','R007_RESULT_BEFORE_COMMIT')):
            enqueue(work,rid,q)
            with paused(CODE,work,cut):
                check(not final_bytes(work,rid) and not target_calls(work,rid+':POST'),'no phantom final or postcheck')
            invoke(CODE,work,'resume-'+rid)
            result=read_public(work,rid)
            check(result['status']=='CACHED_UNCHECKED' and result['client_value']==number(40.) and
                  result['verified_observation'] is None,'recovered cached value')
        check(count(work,'effects')==3,'three physically committed cached values')
        previous=final_bytes(work,numbers[0][0])
        rid='stara-generacja';enqueue(work,rid,numbers[1][1])
        with paused(CODE,work,'SEND_STARTED_DURABLE'):
            check(count(work,'effects')==3,'no additional effect in intent')
            call(ready['TARGET'],'/advance',dict(token=tokens['TARGET']))
        invoke(CODE,work,'resume-lease')
        result=read_public(work,rid)
        check(len(result['denied_effect_attempts'])==1 and result['mode']=='PHYSICAL_FALLBACK' and count(work,'effects')==3
              and result['client_value']==number(40.) and final_bytes(work,numbers[0][0])==previous,'definite stale refusal and value fallback')
    return dict(sigkills=5,initial_deliveries=1,child_deliveries=3,postchecks_for_children=1,
                unchecked_children=2,refusal_without_effect=1,old_publication_intact=True)

def changed_initial(work):
    cfg,train,_=profile('liczba');save(work/'PUBLIC_CONTRACT.json',cfg)
    with workers(CODE,work,cfg['schema'],job('liczba')) as (ready,tokens):
        invoke(CODE,work,'init');enqueue(work,'different-context',train)
        with paused(CODE,work,'R013_INITIAL_REMOTE'):
            call(ready['TARGET'],'/advance',dict(token=tokens['TARGET']))
        invoke(CODE,work,'finish')
        a=read_public(work,'different-context')
        check(a['status']=='INCOMPARABLE_REFERENCE' and a['effects'][0]['matches'] is None and
              a['client_value']==number(-43.) and not sql(work/'MACHINE.sqlite','SELECT id FROM l_repairs'),
              'comparison forbidden across generations')
    return dict(sigkills=1,status=a['status'],result=a['client_value'],repairs=0)

def changed_check(work,name):
    before=name=='wyjatek_przed_wydaniem'
    cfg,train,held=profile(name);save(work/'PUBLIC_CONTRACT.json',cfg)
    cases=[(rid,q) for rid,_,q in held if rid in ('z2-m40-n0','z3-m40-n0')]
    with workers(CODE,work,cfg['schema'],job(name)) as (ready,tokens):
        invoke(CODE,work,'init');enqueue(work,'training',train);invoke(CODE,work,'learn')
        if before:
            rid,q=cases[0];enqueue(work,rid,q)
            with paused(CODE,work,'R013_CHECK_PAID'):
                check(len(target_calls(work,rid+':FALLBACK'))==1 and not final_bytes(work,rid),'unpublished precheck')
            invoke(CODE,work,'recover')
            check(read_public(work,rid)['client_value']==number(40.) and
                  count(work,'effects')==0 and len(target_calls(work,rid+':FALLBACK'))==1,'recovered one physical precheck')
        rid,q=cases[1 if before else 0];enqueue(work,rid,q)
        with paused(CODE,work,'R013_CHECK_BEFORE_READ'):
            check(count(work,'effects')==(0 if before else 1),'actual deliveries before changed context')
            call(ready['TARGET'],'/advance',dict(token=tokens['TARGET']))
        invoke(CODE,work,'changed-context')
        a=read_public(work,rid);db=work/'MACHINE.sqlite'
        check(len(sql(db,'SELECT id FROM l_repairs'))==1 and
              not sql(db,"SELECT id FROM certificates WHERE domain='JOINT' AND status='ACTIVE'"),'no cross-generation repair')
        check(sql(db,"SELECT COUNT(*) FROM events WHERE op='R013_RETIRED_CONTEXT'")[0][0]==1,'durable context fence')
        if before:
            check(not a['effects'] and a['client_value']==number(41.) and a['status']=='PHYSICAL_RESULT','changed precheck')
        else:
            check(a['status']=='INCOMPARABLE_REFERENCE' and a['effects'][0]['matches'] is None and
                  a['effects'][0]['comparable'] is False and a['client_value']==number(40.),'changed sampled reference')
        return dict(sigkills=2 if before else 1,status=a['status'],child_deliveries=count(work,'effects'),retired=True)

def migrate(old_root,work):
    from study_design import contract,subset,FIELDS
    cfg=contract('relation');save(work/'PUBLIC_CONTRACT.json',cfg)
    old=old_root/'KOD'
    job_old=dict(source=str(old_root/'RDZEN_R004/vendor/argparse_cpython.py'))
    with workers(old,work,cfg['schema'],job_old):
        invoke(old,work,'init');enqueue(work,'legacy',subset(FIELDS));invoke(old,work,'train')
        db=work/'MACHINE.sqlite';saved=final_bytes(work,'legacy')
        old_binding=sql(db,'SELECT digest FROM c81_binding')
        with paused(CODE,work,'R013_UPGRADE_BEFORE_COMMIT'):
            check(sql(db,'SELECT digest FROM c81_binding')==old_binding,'uncommitted upgrade')
        check(sql(db,'SELECT digest FROM c81_binding')==old_binding,'rolled back reader change')
        invoke(CODE,work,'upgrade');a=read_public(work,'legacy')
        check(sql(db,'SELECT digest FROM c81_binding')!=old_binding and final_bytes(work,'legacy')==saved and
              a==json.loads(saved[0][0]) and a['verified_label']=='DENY' and 'client_value' not in a,'unaltered historical conclusion')
        check(sql(db,"SELECT count(*) FROM events WHERE op='R013_BINARY_READER_UPGRADED'")[0][0]==1,'one upgrade event')
        revised=json.loads(json.dumps(cfg))
        revised['schema']['result_contract']=dict(kind='PARSER_FULL_VALUE_R013',source_id=cfg['source_id'],audit_every=1,application_sha256=application_id({}))
        save(work/'PUBLIC_CONTRACT.json',revised)
        bad=subprocess.run([sys.executable,'-I','-B','-S',str(CODE/'CONTROLLER_C81.py'),'--code',str(CODE),
                            '--work',str(work),'--read-result','legacy'],capture_output=True)
        check(bad.returncode!=0 and final_bytes(work,'legacy')==saved,'old label cannot become full answer')
        save(work/'PUBLIC_CONTRACT.json',cfg)
        check(read_public(work,'legacy')==a,'read after refused reinterpretation')
    return dict(sigkills=1,same_historical_bytes=True,upgraded_once=True,refused_reinterpretation=True)

def run(base,old):
    for n in ('flow','changed','migrate','before','after'):
        (base/n).mkdir()
    test=flow(base/'flow');context=changed_initial(base/'changed');legacy=migrate(old,base/'migrate')
    before=changed_check(base/'before','wyjatek_przed_wydaniem');after=changed_check(base/'after','liczba')
    check(number(0.)!=number(-0.),'signed zero')
    for bad in ({'kind':'number','binary64':'nan'},{'kind':'number','binary64':'0x1p0'},
                {'kind':'error','type':'ArgumentError','message':'example'}, {'kind':'number','binary64':42}):
        try:
            validate(bad)
        except (AssertionError,TypeError,ValueError,RuntimeError):
            continue
        raise AssertionError('bad full-value contract accepted')
    return dict(flow=test,generation=context,migration=legacy,precheck=before,postcheck=after,
                real_sigkills=sum(x['sigkills'] for x in (test,context,legacy,before,after)),
                distinct_signed_zero=True,rejected_payloads=4)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--rodzic',type=Path,required=True);ap.add_argument('--wynik',type=Path,required=True)
    args=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r013-bramy-') as td:
        result=run(Path(td),args.rodzic.resolve())
    save(args.wynik,result);print('R013_PRZERWANIA='+str(result['real_sigkills']),flush=True)
