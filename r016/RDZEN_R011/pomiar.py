"""Run the normal P1 and direct clients; independently audit all worker reads and commits."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protokol import ROOT, SPEC, SCENARIOS, ARMS, check, canonical, digest, gtfs, contract, sources, oracle, trial_evidence
from prog import requests as simple_requests


def task_name(name):
    return 'closed_window' if name=='wyjatek_kontrolny' else SPEC['scenarios'][name][0]


def client_run(code,work,name,arm):
    import client
    cfg,items = contract(name)
    check(cfg==json.loads((work/'PUBLIC_CONTRACT.json').read_text()),'same public schema')
    with patch.object(client,'requests',side_effect=lambda:simple_requests(work,items) if arm=='INDEX' else items):
        client.serve(code,work,'INDEX' if arm=='INDEX' else 'P1',task_name(name))


def cell_number(q, schema):
    index = 0
    for f in schema['fields']:
        datum=q
        for key in f['path'].split('.'):
            datum=datum[key]
        index=index*len(f['values'])+f['values'].index(datum)
    return index


def audit_arm(work,name,arm,calc,inventory):
    cfg,items = contract(name)
    with patch.object(gtfs.audit,'requests',return_value=items):
        sem,_,raw=gtfs.audit.audit(work,'INDEX' if arm=='INDEX' else 'P1',task_name(name),calc,inventory)
    schema=cfg['schema']
    held={canonical(q) for _,q in items[1:-1]}
    check(len(held)==20,'twenty distinct held-out questions')
    with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as target:
        reads={};first={};commits={};physical=[]
        for seq,path,body in target.execute("SELECT seq,path,reply FROM wire WHERE status=200 AND path IN ('/origin','/commit') ORDER BY seq"):
            r=json.loads(body)
            if path=='/origin':
                qk=canonical(r['coord'])
                first.setdefault(qk,seq)
                check(r['id'] not in reads,'duplicate physical read ID')
                reads[r['id']]=(seq,r)
                physical.append([seq,r['id'],r['mode'],r['coord'],r['label'],r['window']['sha256']])
            else:
                commits[r['id']]=(seq,r)
    train_end=commits['training/R006_FINAL'][0]
    seen_in_training=sum(first[q]<train_end for q in held)
    if arm=='R011':
        check(seen_in_training==0,'held-out request read before end of training')
    idx=lambda q: cell_number(q,schema)
    details=[];certs={};repaired=[]
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        causal=trial_evidence(db,work,cfg,raw) if arm!='INDEX' else None
        for job,stage,data in db.execute('SELECT id,stage,data FROM l_repairs ORDER BY rowid'):
            d=json.loads(data)
            repaired.append(dict(id=job,stage=stage,reason=d.get('off_reason'),fields=d.get('delta_fields'),models=d.get('models'),
                                 remaining_counts=d.get('model_counts'),revision=d.get('revision')))
        for cid,label,box,proof,rev,status in db.execute("SELECT id,label,box,proof,revision,status FROM certificates WHERE domain='JOINT' ORDER BY revision,label"):
            proof=json.loads(proof);cells=json.loads(box)['cells']
            scope=proof['r010_scope']; extra=scope.get('sampling')
            if arm=='R011':
                check(extra and extra['axis']=='range.offset' and extra['calibration']==SPEC['calibration_offsets'],'bound criterion')
            certs[cid]=dict(label=label,cells=cells,scope=scope,status=status,revision=rev)
        for r in sem['results']:
            rid,q=r['id'],r['q']
            y=next((e for e in r['effects'] if e['kind']=='YCHILD'),None)
            label=r['label']
            row=dict(id=rid,q=q,label=label,status=r['status'],verified_read=reads[r['paid_id']][0],
                     first_read=first[canonical(q)],early=None)
            if y:
                commit,ack=commits[y['effect_id']]
                check(ack['coord']==q and y['historical_label']==ack['label'],'remote effect identity')
                if commit<row['first_read']:
                    cid=db.execute('SELECT certificate FROM issues WHERE id=?',(y['effect_id'],)).fetchone()[0]
                    cert=certs[cid];pred=ack['label']
                    row['early']=dict(commit=commit,certificate=cid,label=pred,correct=label==pred)
                    if arm=='R011':
                        atlas={i:(a,b) for i,a,b in cert['scope']['sampling']['cell_witnesses']}
                        a,b=atlas[idx(q)]
                        witnesses=[]
                        for cell in (a,b):
                            witness=next(((seq,s) for seq,s in reads.values() if seq<commit and s['label']==pred and
                                         s['mode']=='PROSPECTIVE_GRID_VALIDATION' and idx(s['coord'])==cell),None)
                            check(witness and witness[1]['coord']['trip']==q['trip'] and
                                  witness[1]['coord']['input']==q['input'] and witness[1]['coord']['range']['length']==q['range']['length'],
                                  'physically observed same-trip neighbours before use')
                            w=witness[1]
                            witnesses.append(dict(seq=witness[0],offset=w['coord']['range']['offset'],id=w['id'],label=w['label']))
                        check(witnesses[0]['offset']<q['range']['offset']<witnesses[1]['offset'],'strict interior')
                        row['early']['witnesses']=witnesses
            if rid=='obcy_kurs' and arm=='R011':
                check(row['early'] is None and y is None,'foreign trip requires physical route after repair')
            details.append(row)
    early=[r['early'] for r in details[1:-1] if r['early']]
    check(len(early)==sem['early_after_training'],'physical order and number of early decisions')
    classic=None
    if arm=='INDEX':
        with closing(sqlite3.connect(work/'PROG.sqlite')) as pred:
            forecasts=[dict(id=i,prior=p,label=lab,capacities=json.loads(v)) for i,p,lab,v in
                       pred.execute('SELECT id,prior_count,forecast,capacities FROM forecasts ORDER BY rowid')]
        check([r['id'] for r in details]==[r['id'] for r in forecasts],'online predictions completed')
        correct=sum(f['label']==r['label'] for f,r in zip(forecasts[1:-1],details[1:-1]))
        wrong=sum(f['label'] is not None and f['label']!=r['label'] for f,r in zip(forecasts[1:-1],details[1:-1]))
        classic=dict(correct=correct,wrong=wrong,abstained=20-correct-wrong,forecasts=forecasts)
    return dict(verified=sem['verified'],wrong_initial=sum(e[1]=='INITIAL_Y1' for e in sem['wrong_effects']),
                wrong_after=sum(e[1]=='YCHILD' for e in sem['wrong_effects']),wrong_effects=sem['wrong_effects'],
                early_correct=sum(e['correct'] for e in early),early_wrong=sum(not e['correct'] for e in early),
                held_fallback=sum(r['status'] in ('PHYSICAL_RESULT','VERIFIED_THEN_COMMITTED') for r in details[1:-1]),
                target=sem['origins']['TARGET'],origins=sem['origins'],wire=sem['wire'],
                held_read_during_training=seen_in_training,labels_sha=sem['labels_digest'],
                final_mode=sem['final_mode'],modes=sem['target_modes'],certificates=certs,causal=causal,
                repairs=repaired,results=details,physical=physical,classical=classic)


def run(name,folder,parent):
    cfg,items=contract(name)
    feed=ROOT/'POMIAR_R006/GTFS.zip'
    method_results={}
    for arm,source in [('R010',parent),('R011',ROOT/'KOD')]:
        sources(source,folder/('kod_'+arm),name)
    # The private checker sees the CSV outside the controller process, after all arms are complete.
    for arm in ARMS:
        work=folder/arm;work.mkdir()
        code=folder/('kod_'+('R010' if arm=='R010' else 'R011'))
        (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
        job=dict(profile='gtfs_R006',question=SPEC['scenarios'][name][0],feed=str(feed),folder=str(work/'PRIVATE'))
        with gtfs.workers(code,work,cfg['schema'],job):
            subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_client',
                            str(code),str(work),name,arm],check=True,stdout=subprocess.DEVNULL,timeout=1200)
    calc,inventory=oracle(name)
    for arm in ARMS:
        method_results[arm]=audit_arm(folder/arm,name,arm,calc,inventory)
    check(len({r['labels_sha'] for r in method_results.values()})==1 and
          all(r['verified']==len(items) for r in method_results.values()),'matched final labels')
    trip=next(r['trip'] for r in inventory['catalog'] if r['size']==SPEC['size'] and r['member']==SPEC['member'])
    return dict(profile=name,trip=trip,rank=3*SPEC['scenarios'][name][1]+3,requests=len(items),
                synthetic=name=='wyjatek_kontrolny',arms=method_results)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_client':
        client_run(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],sys.argv[5])
    else:
        p=argparse.ArgumentParser();p.add_argument('--profil',choices=SCENARIOS,required=True)
        p.add_argument('--rodzic',type=Path,required=True);p.add_argument('--wynik',type=Path,required=True)
        args=p.parse_args()
        with tempfile.TemporaryDirectory(prefix='p1-r011-kurs-') as td:
            result=run(args.profil,Path(td),args.rodzic.resolve())
        gtfs.save(args.wynik,result)
        print(result['profile'],[(arm,r['early_correct'],r['early_wrong'],r['wrong_initial'],r['target']) for arm,r in result['arms'].items()],flush=True)
