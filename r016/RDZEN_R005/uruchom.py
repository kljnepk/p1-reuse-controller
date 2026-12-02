"""Run and audit P1 claims 3, 4, 8 and 12 using one controller executable."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import platform
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
CODE=ROOT/'KOD'
sys.path[:0]=[str(HERE),str(CODE),str(ROOT/'CI_GIT')]
from protokol import SCENARIOS, CONTEXT, sha, encode, coord, contract, design, requests, materialize
from run_ci import workers
from RUNTIME_C71 import call
from audyt import audit
from odbior import parent_evidence, regression, semantics
from proba_poprzednia import compare


def require(ok,message):
    if not ok:
        raise ValueError('R005 '+message)


def save(p, value):
    p.write_text(json.dumps(value,indent=2,sort_keys=True,ensure_ascii=False)+'\n',encoding='utf-8')


def rows(path, query, args=()):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        return [dict(r) for r in db.execute(query,args)]


def ledger(work):
    db=work/'MACHINE.sqlite'
    fam=rows(db,"select domain,revision,status,models,evidence from family where domain='JOINT' order by revision")
    cert=rows(db,"select id,revision,label,status from certificates where domain='JOINT' order by revision,label")
    mode=rows(db,"select value from l_state where key='mode'")[0]['value']
    return {'mode':json.loads(mode),'families':[[r['revision'],r['status'],len(json.loads(r['models']))] for r in fam],
            'certificates':cert,'pending':rows(db,"select id,revision from issues where domain='JOINT' and status='PENDING' order by id")}


def parent_state(work):
    db=work/'MACHINE.sqlite'
    result={t:rows(db,'select * from '+t+" where domain in ('PREP_A','PREP_B') order by domain") for t in ('family','certificates','epochs')}
    result['source']=rows(db,'select body,digest from c70_original')
    return sha(encode(result).encode())


def enqueue(work, rid, point):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
        db.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,encode(point)))


def controller(work,cut=None,while_paused=None):
    command=[sys.executable,'-I','-B','-S',str(CODE/'CONTROLLER_C81.py'),'--code',str(CODE),'--work',str(work)]
    if cut:
        command+=['--fault',cut]
    log=work/'controller.log'
    with log.open('ab') as stream:
        proc=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT)
        try:
            if not cut:
                require(proc.wait(timeout=150)==0,'controller '+log.read_text()[-2200:])
                return None
            marker=work/('FAULT_'+cut+'.json')
            stop=time.monotonic()+100
            while not marker.is_file():
                require(proc.poll() is None and time.monotonic()<stop,'missing boundary '+cut+' '+log.read_text()[-1900:])
                time.sleep(.025)
            body=json.loads(marker.read_text())
            require(body['pid']==proc.pid and body['where']==cut,'fault marker')
            snapshot=while_paused(body) if while_paused else {}
            proc.send_signal(signal.SIGKILL)
            require(proc.wait(timeout=10)==-signal.SIGKILL,'process still running')
            marker.rename(work/('OBSERVED_'+cut+'.json'))
            return {'boundary':cut,'killed':True,'item':body.get('id',body.get('job')),'snapshot':snapshot}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def output(work, rid):
    from OUTCOMES_C81 import stored
    with closing(sqlite3.connect((work/'MACHINE.sqlite').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        db.execute('BEGIN')
        row=db.execute('select * from l_inbox where id=?',(rid,)).fetchone()
        record=stored(db,row)
        require(record['request_id']==rid and row['state']=='DONE','durable result for '+rid)
        ver=record['verified_observation']
        p=db.execute('select receipt from paid where id=?',(ver['paid_id'],)).fetchone()
        require(p and sha(p['receipt'].encode())==ver['receipt_sha'],'local paid receipt '+rid)
        raw=json.loads(p['receipt'])['join_receipt']
        require(raw['coord']==record['coord'] and raw['label']==record['verified_label'] and raw['id']==ver['paid_id'],'verified receipt '+rid)
        return dict(id=rid,point=record['coord'],label=raw['label'],mode=record['historical_result']['mode'],
                    ok=record['ok'],status=record['status'],effects=[{k:e[k] for k in ('kind','historical_label','matches_verification','committed','compensated')} for e in record['effects']],
                    paid_id=raw['id'],read=raw['read_evidence'])


def stats_at_cut(work, marker):
    db=work/'MACHINE.sqlite'
    ident=marker['id']
    live=work/'LIVE_TARGET'/'PHYSICAL.sqlite'
    return {'id':ident,'target_origins':len(rows(live,'select id from origins where id=?',(ident,))),
            'local_paid':len(rows(db,'select id from paid where id=?',(ident,))),
            'active_plans':len(rows(db,'select id from c70_calls where id=?',(ident,))),
            'retired_plans':len(rows(db,'select id from r005_retired_replays where id=?',(ident,)))}


def run_case(work,scenario):
    cfg=contract(scenario)
    work.mkdir()
    save(work/'PUBLIC_CONTRACT.json',cfg)
    bank=work/'PRIVATE'/'pliki'
    job={'profile':'file_read_R005','folder':str(bank),'bank_id':'R005_FIXED_NINE_FILES'}
    transitions=[]; faults=[]; results=[]; snapshots={}
    with workers(CODE,work,cfg['schema'],job) as (ready,tokens):
        hashes=materialize(bank)
        def change(role, kind):
            before=call(ready[role],'/status',{})
            if kind=='version':
                reply=call(ready[role],'/advance',{'token':tokens[role]})
            else:
                reply=call(ready[role],'/test-context',{'token':tokens[role],'context':CONTEXT+'_CHANGED'})
            after=call(ready[role],'/status',{})
            require(before['epoch']==after['epoch'] and before['schema_sha']==after['schema_sha'] and before['role']==after['role']==role,'unexpected generation change')
            require((after['version']==before['version']+1 and before['context']==after['context']) if kind=='version' else
                    (after['version']==before['version'] and before['context']!=after['context']),'unclear change')
            transitions.append({'role':role,'kind':kind,'old_version':before['version'],'new_version':after['version'],
                                'old_context':before['context'],'new_context':after['context'],'epoch_unchanged':True,'reply':reply})
        controller(work)
        initial=parent_state(work)
        if scenario in ('older_version','fresh_b_changed'):
            change('B','version')
        if scenario=='no_version':
            change('A','version')
        for rid,point in requests(scenario):
            enqueue(work,rid,point)
            if rid=='training' and scenario in ('late_context','no_context','fresh_b_changed','already_read'):
                cut='R005_REPLAY_RECEIVED' if scenario=='already_read' else 'R005_REPLAY_PLANNED'
                faults.append(controller(work,cut,lambda m:stats_at_cut(work,m)))
                change('A' if scenario=='no_context' else 'B','context')
                if scenario in ('late_context','no_context','fresh_b_changed'):
                    faults.append(controller(work,'R005_REPLAY_RETIRED',lambda m:stats_at_cut(work,m)))
            if scenario=='replacement' and rid=='dispute':
                faults.append(controller(work,'CLARIFICATION_DURABLE',lambda m:ledger(work)))
            if scenario=='replacement' and rid=='short-copy':
                faults.append(controller(work,'EMPTY_DURABLE',lambda m:ledger(work)))
            controller(work)
            res=output(work,rid)
            require(res==output(work,rid),'repeat public read')
            results.append(res)
            if scenario!='active' or rid=='training':
                snapshots[rid]=ledger(work)
        before=ledger(work); counters_before=rows(work/'MACHINE.sqlite','select count(*) as n from events')
        controller(work)
        require(ledger(work)==before and rows(work/'MACHINE.sqlite','select count(*) as n from events')==counters_before,'restart changed work')
        require(parent_state(work)==initial,'unrelated class or source was changed')
        require({f.name:sha(f.read_bytes()) for f in bank.iterdir()}==hashes,'file bank changed')
    return dict(outputs=results,states=snapshots,transitions=transitions,faults=faults,parents_and_E1_preserved=True,
                immutable_bank=hashes,final=before)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--wynik',type=Path,required=True)
    ap.add_argument('--roboczy',type=Path)
    ap.add_argument('--przypadek',choices=SCENARIOS)
    args=ap.parse_args()
    def run(folder):
        require(encode(design())==encode(json.loads((HERE/'PROTOKOL.json').read_text())),'protocol')
        selected=(args.przypadek,) if args.przypadek else SCENARIOS
        result={'host':platform.system(),'python':platform.python_version(),'arch':platform.machine(),
                'protocol':sha((HERE/'PROTOKOL.json').read_bytes()),'scenarios':{}}
        for name in selected:
            print('R005 '+name,flush=True)
            result['scenarios'][name]=run_case(folder/name,name)
            s=result['scenarios'][name]
            s['audit']=audit(folder/name,name,s)
        result['source']={n:sha((CODE/n).read_bytes()) for n in
             ('CONTROLLER_C81.py','SCHEMA_C70.py','CONTROLLER_SCHEMA_C70.py','RELATIONS_C6Z.py',
              'KERNEL_C6D.py','RUNTIME_C71.py','RUNTIME_C74.py','RUNTIME_C81.py','SERVICE_C71.py','ODCZYT_PLIKU_R005.py')}
        result['parent']=parent_evidence()
        if not args.przypadek:
            print('R005 ta sama zmiana wersji, kod R004 i R005',flush=True)
            result['prior_comparison']=compare(folder)
            print('R005 regresja trzech profili R004',flush=True)
            result['regression']=regression(folder)
            result['summary']=semantics(result)
        save(args.wynik,result)
        print('R005_ODBIOR=ZAKONCZONY',flush=True)
    if args.roboczy:
        args.roboczy.mkdir(parents=True,exist_ok=False)
        run(args.roboczy.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='p1-r005-') as temp:
            run(Path(temp))

if __name__=='__main__':
    main()
