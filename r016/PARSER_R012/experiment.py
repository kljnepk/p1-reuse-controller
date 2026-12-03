"""Execute one complete repair and preserve physical evidence for every measured input."""
import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from design import (ROOT,SPEC,SOURCE,PANELS,PATTERNS,bits_of,digest,encoded,inputs,load_file,make_code,
                    must,oracle,point,reference_argv,worker_job)
from classic import PhysicalDD, freeze_classics, minimal_denials
from uruchom import invoke, save, sql
from run_ci import workers
from OUTCOMES_C81 import stored
from SCHEMA_C70 import Schema
sys.path.insert(0,str(ROOT/'POMIARY/RDZEN_R010/P1_R009_AUDYT_1-15.zip'))
from odtworz import trial_evidence

def enqueue(work,rid,q):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
        db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,encoded(q)))

def target_log(work):
    physical=work/'LIVE_TARGET/PHYSICAL.sqlite'
    rows=[]
    commits={}
    for seq,path,body in sql(physical,"SELECT seq,path,reply FROM wire WHERE status=200 AND path IN ('/origin','/commit') ORDER BY seq"):
        rec=json.loads(body)
        if path=='/commit':
            must(rec['id'] not in commits and rec['status']=='COMMITTED','one acknowledged child')
            commits[rec['id']]=dict(seq=seq,q=rec['coord'],label=rec['label'],fields=sorted(rec))
        else:
            must(rec['parser_sha256']==SPEC['parser_sha256'] and rec['version']==1,'pinned physical parser')
            rows.append(dict(seq=seq,id=rec['id'],q=rec['coord'],mode=rec['mode'],label=rec['label'],
                             argv=rec['argv'],parsed=rec['parsed'],error=rec['parser_error'],stage=rec.get('replay',{}).get('stage')))
    must(len(rows)==len({r['id'] for r in rows})==sql(physical,'SELECT count(*) FROM origins')[0][0],'unique counted physical calls')
    return rows,commits

def wire(work):
    result={}
    for role in ('A','B','TARGET'):
        path=work/('LIVE_'+role)/'PHYSICAL.sqlite'
        must(sql(path,'SELECT COUNT(*) FROM wire WHERE status<>200')[0][0]==0,'failed service request '+role)
        result[role]=dict(sql(path,'SELECT path,count(*) FROM wire GROUP BY path'))
    return result

def scoped_predictions(work,cfg,held):
    schema=Schema(cfg['schema'])
    rev,raw,state=sql(work/'MACHINE.sqlite',"SELECT revision,models,status FROM family WHERE domain='JOINT' ORDER BY revision DESC LIMIT 1")[0]
    models=json.loads(raw)
    active=sql(work/'MACHINE.sqlite',"SELECT id,label,box,proof,source FROM certificates WHERE domain='JOINT' AND status='ACTIVE' AND revision=? ORDER BY label",(rev,))
    certs={}
    for ident,label,rawbox,proof,source in active:
        proof=json.loads(proof)
        certs[ident]=dict(label=label,source=source,box=json.loads(rawbox),scope=proof['r010_scope'])
    pred={}
    for rid,_,q in held:
        apps=[(key,c['label']) for key,c in certs.items() if schema.contains(q,c['box'])]
        must(len(apps)<=1,'overlapping classes')
        pred[rid]=dict(family=schema.consensus(models,q) if state=='ACTIVE' else None,
                       certificate_id=apps[0][0] if apps else None,certificate=apps[0][1] if apps else None)
    return dict(revision=rev,state=state,models=models,certificates=certs,predictions=pred)

def inspect_outcomes(work,rows,reads,commits,frozen,cfg):
    by_id={r['id']:r for r in reads}
    first={}
    for r in reads:
        first.setdefault(tuple(r['argv']),r['seq'])
    result=[]
    schema=Schema(cfg['schema'])
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        db.row_factory=sqlite3.Row
        for rid,group,q in rows:
            row=db.execute('SELECT * FROM l_inbox WHERE id=?',(rid,)).fetchone()
            must(row['state']=='DONE' and json.loads(row['coord'])==q,'durable request '+rid)
            out=stored(db,row)
            obs=out['verified_observation']
            r=by_id[obs['paid_id']]
            local=db.execute("SELECT receipt FROM paid WHERE id=? AND domain='JOINT'",(r['id'],)).fetchone()[0]
            must(digest(local.encode())==obs['receipt_sha'] and
                 out['coord']==q==r['q'] and out['verified_label']==r['label'] and
                 json.loads(local)['join_receipt']['argv']==r['argv'],'published and physically verified input '+rid)
            effects=[]; early=None
            for eff in out['effects']:
                effects.append(dict(kind=eff['kind'],label=eff['historical_label'],matched=eff['matches_verification'],
                                    id=eff['effect_id'],compensated=eff['compensated']))
                if eff['kind']!='YCHILD':
                    continue
                ident=eff['effect_id'];ack=commits[ident]
                must(ack['q']==q and ack['label']==eff['historical_label'],'remote commit')
                if group=='trening':
                    continue
                cid=db.execute('SELECT certificate FROM issues WHERE id=?',(ident,)).fetchone()[0]
                cert=frozen['certificates'][cid]
                must(frozen['predictions'][rid]['certificate_id']==cid,'frozen rule used')
                cell=schema._cell_number(q)
                witness={i:(a,b) for i,a,b in cert['scope']['sampling']['cell_witnesses']}[cell]
                bounds=[]
                for i in witness:
                    witness_q=schema._point_for_cell(i)
                    match=next((x for x in reads if x['q']==witness_q and x['mode']=='PROSPECTIVE_GRID_VALIDATION'
                                and x['label']==ack['label'] and x['seq']<ack['seq']),None)
                    must(match and all(match['q'][k]==q[k] for k in ('input','cli','number')),'physical bracket at fixed syntax')
                    bounds.append(dict(id=match['id'],seq=match['seq'],magnitude=match['q']['data']['sample']))
                must(bounds[0]['magnitude']<q['data']['sample']<bounds[1]['magnitude'],'strict bracket')
                must(ack['seq']<first[tuple(r['argv'])]==r['seq'],'first ever parse of exact argv is after use')
                anchor=by_id[cert['source']]
                must(anchor['seq']<ack['seq'] and anchor['label']==ack['label'],'physical source of issued result')
                must('parsed' not in ack['fields'] and 'parser_error' not in ack['fields'],'issued parser label contract')
                early=dict(label=ack['label'],seq=ack['seq'],witnesses=bounds,
                           source=anchor['id'],ack_fields=ack['fields'],
                           source_value_equals_verified=all(anchor[k]==r[k] for k in ('label','parsed','error')))
            result.append(dict(id=rid,group=group,q=q,status=out['status'],mode=out['historical_result']['mode'],
                               verified=r['label'],paid_id=r['id'],first=first[tuple(r['argv'])],effects=effects,early=early))
    emitted={e['id'] for row in result for e in row['effects'] if e['kind']=='YCHILD'}
    must(emitted==set(commits),'unaccounted or duplicate remote effects')
    return result

def replay_cli(code,work,mode):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    c=Controller(code,work)
    try:
        c.init()
        for i,q in enumerate(json.loads((work/'subset_inputs.json').read_text())):
            c.paid('paired/'+str(i),q,mode)
    finally:
        c.close()

def replay_control(folder,code,cfg,reference):
    expected=[r for r in reference if r['mode']=='DELTA_SUBSET']
    must(len(expected)==15,'all fifteen actual subset tests')
    answer={}
    for mode in ('FULL','DELTA_SUBSET'):
        work=folder/('paired_'+mode);work.mkdir()
        save(work/'PUBLIC_CONTRACT.json',cfg)
        save(work/'subset_inputs.json',[r['q'] for r in expected])
        with workers(code,work,cfg['schema'],worker_job(work/'deploy')):
            invoke(code,work,'setup')
            setup=wire(work)
            subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_replay',str(code),str(work),mode],
                           check=True,timeout=300,stdout=subprocess.DEVNULL)
            end=wire(work)
            calls,_=target_log(work)
        rows=[r for r in calls if r['id'].startswith('paired/')]
        comparable=lambda rs:[[r[k] for k in ('q','argv','label','error','parsed')] for r in rs]
        must(comparable(rows)==comparable(expected),'paired physical parse '+mode)
        delta={role:{p:n-setup[role].get(p,0) for p,n in v.items() if n!=setup[role].get(p,0)} for role,v in end.items()}
        answer[mode]=dict(setup=setup,wire=delta,origins={role:v.get('/origin',0) for role,v in delta.items()},
                          all_http=sum(sum(v.values()) for v in delta.values()),labels_digest=digest(encoded(comparable(rows)).encode()))
    return answer

def run(name,folder):
    os.environ['LC_ALL']=os.environ['LANGUAGE']='C'
    cfg,train,held=inputs(name);code=folder/'code';pins=make_code(code)
    work=folder/'P1';work.mkdir()
    save(work/'PUBLIC_CONTRACT.json',cfg)
    domain=load_file('physical_parser_r012',code/'ARGPARSE_DOMAIN.py')
    switch=work/'deploy'; classic_switch=folder/'dd_deploy'
    classical=PhysicalDD(domain,cfg,classic_switch)
    dd=classical.train()
    dd_training=len(classical.ledger)
    with workers(code,work,cfg['schema'],worker_job(switch)):
        invoke(code,work,'init')
        enqueue(work,'training',train);invoke(code,work,'training')
        training,_=target_log(work)
        must(not ({tuple(reference_argv(q)) for _,_,q in held} & {tuple(r['argv']) for r in training+classical.ledger}),
             'held argv already queried during training')
        all_keys=[tuple(reference_argv(q)) for _,_,q in held]
        must(len(set(all_keys))==len(all_keys)==48,'distinct unseen argument lists')
        frozen=scoped_predictions(work,cfg,held)
        comparison=freeze_classics(training,dd,held,cfg)
        before=dict(p1=frozen,classics=comparison,dd=dd)
        freeze_path=folder/'frozen.json';save(freeze_path,before)
        frozen_sha=digest(freeze_path.read_bytes())
        switch.touch(exist_ok=False);classic_switch.touch(exist_ok=False)
        for rid,_,q in held:
            enqueue(work,rid,q)
        invoke(code,work,'followups')
        reads,commits=target_log(work)
        totals=wire(work)
    must(digest(freeze_path.read_bytes())==frozen_sha,'frozen forecasts')
    results=inspect_outcomes(work,[('training','trening',train),*held],reads,commits,frozen,cfg)
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        evidence=trial_evidence(db,work,cfg,[(r['id'],r['q'],r['mode'],r['label'],None,r['stage']) for r in reads])
        jobs=[dict(stage=s,delta=d.get('delta_fields'),reason=d.get('off_reason'),model_counts=d.get('model_counts'),
                   hypothesis_derivation=d.get('derivation')) for s,v in db.execute('SELECT stage,data FROM l_repairs ORDER BY rowid')
              for d in [json.loads(v)]]
    # Replay identical monitoring overhead; the ddmin/tree forecasts were already fixed.
    follow=reads[len(training):]
    for r in follow:
        if r['mode']=='GUARD_CANARY':
            v=classical.read(r['q'],'matched_canary')
            must(v['label']==r['label'] and v['argv']==r['argv'],'physical canary parity')
    for _,_,q in held:
        classical.read(q,'verification')
    # Independent evaluator first reads labels only after training and completion of all forecasts.
    independent=load_file('r012_independent_argparse',SOURCE)
    direct={}
    for r in reads+classical.ledger:
        key=encoded(r['q'])
        if key not in direct:
            direct[key]=oracle(independent,r['q'])
        must(all(direct[key][k]==r[k] for k in ('argv','label','parsed','error')),'independent parser or argv disagreement')
    table={}
    src=cfg['e1']
    for pattern in PATTERNS:
        q=point(pattern,src['data']['sample'],src['number']['spelling'])
        key=encoded(q)
        if key not in direct:
            direct[key]=oracle(independent,q)
        table[pattern]=direct[key]['label']
    measured={bits_of(src):evidence['source_label']}
    for trial in evidence['physical_subsets']:
        measured[bits_of(trial['coord'])]=trial['label']
    must(measured==table,'all replay intervention labels equal independent runs')
    controls=replay_control(folder,code,cfg,training)
    result=dict(profile=name,code_adapter=pins,initial=src,training_case=train,training_target=len(training),dd_training=dd_training,
                training_modes=dict(Counter(r['mode'] for r in training)),total_target=len(reads),dd_total=len(classical.ledger),
                p1_wire=totals,dd_ledger=classical.ledger,p1_ledger=reads,results=results,repairs=jobs,
                delta_evidence=evidence,minimal_from_p1_observations=minimal_denials(measured),minimal_reference=minimal_denials(table),
                independent_evaluation_calls=len(direct),frozen=before,freeze_sha256=frozen_sha,
                paired=controls,training_novelty=dict(held=48,p1_overlap=0,ddmin_overlap=0))
    must(len(training)<=SPEC['budget']['training'] and len(reads)<=SPEC['budget']['whole_panel'] and
         dd_training<=SPEC['budget']['training'] and len(classical.ledger)<=SPEC['budget']['whole_panel'],'shared ceiling')
    return result

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_replay':
        replay_cli(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])
    else:
        ap=argparse.ArgumentParser();ap.add_argument('--profil',choices=PANELS,required=True)
        ap.add_argument('--wynik',type=Path,required=True);a=ap.parse_args()
        with tempfile.TemporaryDirectory(prefix='p1-r012-pomiar-') as tmp:
            data=run(a.profil,Path(tmp))
        save(a.wynik,data)
        print(a.profil,'P1',data['total_target'],'ddmin',data['dd_total'],flush=True)
