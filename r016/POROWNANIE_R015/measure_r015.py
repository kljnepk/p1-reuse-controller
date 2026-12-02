"""Measure normal client calls; reconstruct the ledger after the timer stops."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from time import perf_counter_ns

HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
from plan_r015 import PLAN,SCOPES,check,contract,encoded,laboratory,rule_file,save,sha,stamp,stream
from evidence_r014 import query
from design import workers
from SCHEMA_C70 import Schema

def cli(code,work,method,row=None,pause=False):
    args=[sys.executable,'-I','-B','-S']
    if method.startswith('P1_'):
        args.append(str(code/'CONTROLLER_C81.py'))
        if pause:
            args+=['--fault','R014_BRANCH_QUARANTINED']
    else:
        args += [str(HERE/'classical_r015.py'),'--method',method]
        if pause:
            args+=['--pause']
    args+=['--code',str(code),'--work',str(work)]
    if row is not None:
        args+=['--submit',row['id'],'--coord',encoded(row['point'])]
    return args

def invoke(code,work,method,row=None):
    cmd=cli(code,work,method,row)
    start=perf_counter_ns()
    proc=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
    elapsed=perf_counter_ns()-start
    if proc.returncode!=0:
        raise RuntimeError(method+' '+str(row and row['id'])+' '+proc.stderr[-2600:])
    if row is None:return elapsed,None
    prefix='C76_RESULT=' if method.startswith('P1_') else 'R015_RESULT='
    lines=[line[len(prefix):] for line in proc.stdout.splitlines() if line.startswith(prefix)]
    check(len(lines)==1,'odpowiedź publiczna '+method)
    return elapsed,json.loads(lines[0])

def cut(work):
    return query(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT coalesce(max(seq),0) AS n FROM wire')[0]['n']

def evidence(work,method,cfg,endpoint):
    counts={};wire=[];private_initial={};local={};schema=Schema(cfg['schema'])
    for role in ('A','B','TARGET'):
        place=work/('LIVE_'+role)/'PHYSICAL.sqlite'
        counts[role]={r['path']:r['n'] for r in query(place,'SELECT path,count(*) AS n FROM wire GROUP BY path')}
        check(not query(place,'SELECT seq FROM wire WHERE status<>200'),'nieudana transmisja')
        check(counts[role].get('/origin',0)==query(place,'SELECT count(*) AS n FROM origins')[0]['n'],'nieoczekiwane powtórzenie odczytu')
        if role!='TARGET':continue
        for x in query(place,"SELECT seq,path,body,reply FROM wire WHERE path!='/status' ORDER BY seq"):
            b=json.loads(x['body']);r=json.loads(x['reply']);p=x['path']
            row=dict(seq=x['seq'],path=p,id=b['id'],scope=SCOPES[b['coord']['cli']['alias']],q=b['coord'])
            check(row['scope']==r['class_id'] and b['coord']==r['coord'] and r['id']==b['id'],'powiązanie z węzłem')
            if p=='/origin':
                check(schema.coherent(b['coord'],b['prepared']) and r['value_sha256']==stamp(r['client_value']),'dane przygotowane lub treść')
                outer=dict(id=r['id'],coord=r['coord'],label=r['label'],epoch=r['epoch'],mode=r['mode'],
                           join_receipt=r,request_sha=stamp(b),source_sha=endpoint)
                row.update(argv=r['argv'],value=r['client_value'],mode=r['mode'],epoch=r['epoch'],version=r['version'],
                           context=r['context'],receipt=stamp(r),outer=stamp(outer),patch=b.get('patch'))
            else:
                check(p in ('/commit','/cache-commit') and b['value_sha256']==r['value_sha256']==stamp(b['client_value']) and
                      b['client_value']==r['client_value'] and r['status']=='COMMITTED' and r['lease_sha']==stamp(b['lease']) and
                      b['lease']['class_id']==row['scope'] and b['value_source']==r['value_source'],'dostawa utrwalona')
                key='source_sha' if p=='/commit' else 'source_digest'
                check(b[key]==r[key] and not r['reconciled'],'źródło dostawy')
                row.update(value=r['client_value'],source=r['value_source'],anchor=r[key])
            wire.append(row)
        check(sum(1 for e in wire if e['path']!='/origin')==query(place,'SELECT count(*) AS n FROM effects')[0]['n'],'odbiorca')
    if method.startswith('P1_'):
        for scope in SCOPES:
            d=work/'klasy'/scope;initial=[]
            for r in query(d/'INITIAL_VALUE.sqlite','SELECT body,digest FROM deliveries'):
                body=json.loads(r['body']);check(stamp(body)==r['digest'],'dostawa początkowa')
                initial.append(dict(id=body['op_id'],q=body['request'],value=body['client_value'],source=body['source']))
            private_initial[scope]=initial
            repairs=[]
            for r in query(d/'MACHINE.sqlite','SELECT stage,data FROM l_repairs ORDER BY rowid'):
                data=json.loads(r['data']);repairs.append(dict(stage=r['stage'],fields=data['delta_fields'],models=data.get('model_counts'),off=data.get('off_reason'),e2=data.get('e2_id')))
            local[scope]=repairs
    else:
        for scope in SCOPES:
            db=work/'klasy_cache'/scope/'cache.sqlite'
            local[scope]=dict(state=query(db,'SELECT mode,revision FROM state')[0],
                              changes=query(db,'SELECT id,old_revision,changed_to FROM changes ORDER BY rowid'))
    return dict(counts=counts,wire=wire,initial=private_initial,branches=local)

def committed(work,method,row,raw):
    if method.startswith('P1_'):
        rec=query(work/'LOCAL_ROUTER.sqlite','SELECT response,digest FROM requests WHERE id=?',(row['id'],))[0]
        check(stamp(raw)==rec['digest'] and json.loads(rec['response'])==raw and raw['request_id']==row['id'],'publikacja P1')
        x=raw['result'];check(x['request_id']=='client/'+sha(row['id'].encode()) and x['class_id']==raw['class_id'],'lokalny klient')
        verify=x['verified_observation']
        return dict(id=row['id'],scope=raw['class_id'],q=x['coord'],value=x['client_value'],mode=x['mode'],status=x['status'],
                    effects=x['effects'],paid=verify and verify['paid_id'],audit=x['audit'])
    rec=query(work/'klasy_cache'/row['scope']/'cache.sqlite','SELECT body FROM result WHERE id=?',(row['id'],))[0]
    check(json.loads(rec['body'])==raw and raw['request_id']==row['id'],'publikacja klasyczna')
    return dict(id=row['id'],scope=raw['class_id'],q=raw['coord'],value=raw['client_value'],mode=raw['cache_mode'],
                effects=raw['effects'],paid=raw['paid_id'],selected=raw['selected'],changed=raw['changed'],
                cache_hit=raw['cache_hit'],candidate_source=raw['candidate_source'])

def run_arm(code,endpoint,work,world,method,variant="fixed"):
    cfg,job=contract(method,work);save(work/'PUBLIC_CONTRACT.json',cfg)
    rows=stream(variant);received=[];durations=[];marks=[]
    start=perf_counter_ns()
    with workers(code,work,cfg['schema'],job) as (ready,_):
        startup=perf_counter_ns()-start
        check(ready['TARGET']['service_sha']==endpoint,'wersja usługi próbnej')
        original=rule_file(work,world,False)
        init_ns,_=invoke(code,work,method);begin=cut(work)
        for i,row in enumerate(rows):
            if i==PLAN['switch_after_requests']:
                boundary=cut(work);new=rule_file(work,world,True)
            elapsed,reply=invoke(code,work,method,row);durations.append(elapsed)
            received.append(reply);marks.append(cut(work))
        data=evidence(work,method,cfg,endpoint)
        results=[committed(work,method,r,reply) for r,reply in zip(rows,received)]
    return dict(world=world,method=method,variant=variant,table_before=original,table_after=new,endpoint=endpoint,
                init_cut=begin,boundary=boundary,cuts=marks,results=results,**data,
                time=dict(service_ns=startup,init_ns=init_ns,requests_ns=durations,total_ns=init_ns+sum(durations)))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--swiat',choices=PLAN['panels'],required=True)
    parser.add_argument('--metoda',choices=PLAN['methods'],required=True);parser.add_argument('--wynik',type=Path,required=True);args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r015-pomiar-') as td:
        root=Path(td);code=root/'KOD';pin=laboratory(code);work=root/'praca';work.mkdir()
        raw=run_arm(code,pin,work,args.swiat,args.metoda)
    save(args.wynik,raw)
