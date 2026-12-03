"""Drive both production class lifecycles on one host while one class is stopped mid-repair."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from design import CODE,case,q,check,save,workers,encoded,sql,digest
from evidence_r014 import snapshot,query,traffic,verify

def cli(root,*args,code=CODE):
    return [sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(root),*args]

def invoke(root,*args,code=CODE):
    p=subprocess.run(cli(root,*args,code=code),capture_output=True,text=True)
    if p.returncode:
        raise RuntimeError(p.stderr[-2200:])
    rows=[s.split('=',1)[1] for s in p.stdout.splitlines() if s.startswith('C76_RESULT=')]
    return json.loads(rows[0]) if rows else None

@contextmanager
def interrupted(root,scope,fault,args,router=False):
    area=root if scope is None else root/'klasy'/scope
    marker=area/('FAULT_'+fault+'.json');log=root/('przerwanie_'+fault+'.log')
    check(not marker.exists(),'świeży znacznik '+fault)
    with log.open('wb') as stream:
        proc=subprocess.Popen(cli(root,'--fault',fault,*args),stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            end=time.monotonic()+180
            while not marker.exists():
                if proc.poll() is not None or time.monotonic()>=end:
                    raise RuntimeError('brak pauzy '+fault+' '+log.read_text()[-2200:])
                time.sleep(.025)
            detail=json.loads(marker.read_text())
            expected=proc.pid if router or scope is None else detail['pid']
            check(expected==detail['pid'] and os.getpgid(expected)==proc.pid,'kontrolowany proces')
            yield detail
            os.kill(expected,signal.SIGKILL);proc.wait(timeout=25)
            check(proc.returncode!=0,'rzeczywiste przerwanie')
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=20)
            marker.unlink(missing_ok=True)

def last_seq(work):
    return sql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT coalesce(max(seq),0) FROM wire')[0][0]

def stage(work,scope):
    return query(work/'klasy'/scope/'MACHINE.sqlite','SELECT stage,data FROM l_repairs ORDER BY rowid')

def run(name,work):
    cfg,job,spec=case(name);save(work/'PUBLIC_CONTRACT.json',cfg)
    bad=spec['damaged'];good=next(s for s in spec['classes'] if s!=bad)
    def point(scope,z):
        i=spec['classes'].index(scope);return q(spec['first_values'][i],i,zeros=z)
    requests={}
    def args(rid,pt):
        requests[rid]=pt
        return ('--submit',rid,'--coord',encoded(pt))
    def ask(rid,pt):
        return invoke(work,*args(rid,pt))
    snaps={};marks={}
    with workers(CODE,work,cfg['schema'],job) as (ready,_):
        invoke(work)
        for scope in (good,bad):
            ask('nauka-'+scope,q(abs(spec['train']),spec['classes'].index(scope),sign=1))
            snaps['healthy_trained' if scope==good else 'healthy_after_other_training']=snapshot(work,good)
        ask('zdrowa-przed',point(good,2));ask('druga-przed',point(bad,2))
        snaps['healthy_before_damage']=snapshot(work,good);snaps['damaged_before']=snapshot(work,bad)
        damage=args('wyjatek',point(bad,3))
        with interrupted(work,bad,'R014_BRANCH_QUARANTINED',damage) as interrupted_at:
            snaps['healthy_at_quarantine']=snapshot(work,good);snaps['damaged_at_quarantine']=snapshot(work,bad)
            marks['paused']=last_seq(work);phase=stage(work,bad)[-1]['stage'];check(phase=='SOURCE','etap naprawy')
            ask('zdrowa-w-trakcie',point(good,3))
            snaps['healthy_during']=snapshot(work,good);marks['healthy_finished']=last_seq(work)
            check(stage(work,bad)[-1]['stage']==phase and os.getpgid(interrupted_at['pid'])>0,'naprawa nadal zatrzymana')
        direct=invoke(work,*damage);marks['resumed']=last_seq(work);snaps['healthy_after']=snapshot(work,good)
        check(invoke(work,*damage)==direct and last_seq(work)==marks['resumed'],'odtworzenie wyniku bez sieci')
        ask('zdrowa-po',point(good,4));ask('uszkodzona-po',point(bad,4))
        i=spec['classes'].index(good);ask('poza-G1',q(spec['first_values'][i],i,zeros=4,enabled=0))
        snaps['healthy_final']=snapshot(work,good);snaps['damaged_final']=snapshot(work,bad)
        published=[json.loads(r['response']) for r in query(work/'LOCAL_ROUTER.sqlite','SELECT response FROM requests ORDER BY seq')]
        receipts={s:sql(work/'klasy'/s/'INITIAL_VALUE.sqlite','SELECT count(*) FROM deliveries')[0][0] for s in spec['classes']}
        repairs={s:[dict(stage=r['stage'],off=json.loads(r['data']).get('off_reason'),
                        fields=json.loads(r['data']).get('delta_fields'),models=json.loads(r['data']).get('model_counts')) for r in stage(work,s)]
                for s in spec['classes']}
        counts={s:[sql(work/('LIVE_'+role)/'PHYSICAL.sqlite',"SELECT count(*) FROM origins WHERE scope=? AND json_extract(receipt,'$.mode')='DELTA_SUBSET'",(s,))[0][0]
                   for role in ('A','B')] for s in spec['classes']}
        details=dict(target=ready['TARGET'],healthy=good,requests=requests,published=published,snapshots=snaps,
                     wire=traffic(work,'TARGET'),marks=marks,real_sigkills=1,bad_was_paused_while_good_completed=True,bad_stage=phase,
                     prep_replay_calls=counts,repairs=repairs,saved_initial_deliveries=receipts,same_after_retry=True)
        portable=verify(name,details)
    return dict(evidence=details,evidence_sha256=digest(encoded(details).encode()),portable=portable)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--profil',required=True);p.add_argument('--wynik',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r014-klasy-') as tmp:
        result=run(a.profil,Path(tmp))
    save(a.wynik,result);print(a.profil,result['portable']['correct'],result['portable']['early'],result['portable']['target_calls'],flush=True)
