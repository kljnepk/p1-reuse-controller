"""Independently reconstruct full parser outputs, routing, certificates, target calls and their order."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sqlite3
from contextlib import closing
from design import SOURCE,case,check,encoded,digest
from KERNEL_C6D import dg
from SCHEMA_C70 import Schema

def query(path,statement,args=()):
    with closing(sqlite3.connect(path)) as c:
        c.row_factory=sqlite3.Row
        return [dict(row) for row in c.execute(statement,args)]

def snapshot(work,scope):
    db=work/'klasy'/scope/'MACHINE.sqlite'
    return {
        'families':query(db,"SELECT * FROM family WHERE domain='JOINT' ORDER BY revision"),
        'certificates':query(db,"SELECT * FROM certificates WHERE domain='JOINT' ORDER BY id"),
        'source':query(db,'SELECT * FROM c70_original'),
        'checkpoints':query(db,"SELECT * FROM checkpoints WHERE domain='JOINT' ORDER BY id"),
        'epochs':query(db,'SELECT * FROM epochs ORDER BY domain'),
        'contract':query(db,'SELECT * FROM c70_binding'),
        'parents':query(db,"SELECT * FROM certificates WHERE domain IN ('PREP_A','PREP_B') ORDER BY id"),
        'mode':json.loads(query(db,"SELECT value FROM l_state WHERE key='mode'")[0]['value']),
        'revision':json.loads(query(db,"SELECT value FROM l_state WHERE key='revision'")[0]['value'])}

def argv(q):
    n=q['number'];c=q['cli'];opt=('-a' if c['alias'] else '--Value')
    literal=('-' if n['negative'] else '')+str(n['magnitude'])+'.'+('0'*n['zeros'])+('e0' if n['exponent'] else '')
    return [opt,literal] if c['separate'] else [opt+'='+literal]

def parser():
    spec=importlib.util.spec_from_file_location('reference_argparse',SOURCE)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def reference(module,args,exception):
    p=module.ArgumentParser(prog='reference',allow_abbrev=False,add_help=False,exit_on_error=False)
    def number(s):return float(s)+(1 if s==exception else 0)
    p.add_argument('-a','--Value',type=number,required=True,dest='answer')
    try:
        return dict(kind='number',binary64=p.parse_args(args).answer.hex())
    except module.ArgumentError as e:
        return dict(kind='error',type='ArgumentError',argument=e.argument_name,message=e.message)

def traffic(work,role):
    rows=query(work/('LIVE_'+role)/'PHYSICAL.sqlite','SELECT seq,path,status,body,reply FROM wire ORDER BY seq')
    return [{**r,'body':json.loads(r['body']),'reply':json.loads(r['reply'])} for r in rows]

def active(snap):
    return [c for c in snap['certificates'] if c['status']=='ACTIVE']

def verify(name,d):
    cfg,job,spec=case(name);healthy=d['healthy'];bad=spec['damaged'];sampled=name!='before'
    check({healthy,bad}=={'long','short'} and healthy!=bad,'właściciele')
    snaps=d['snapshots'];h=snaps['healthy_trained']
    check(all(snaps[n]==h for n in ('healthy_after_other_training','healthy_before_damage','healthy_at_quarantine',
          'healthy_during','healthy_after','healthy_final')),'zmieniono zapisaną rodzinę sąsiada')
    certs=active(h);bad_old=active(snaps['damaged_before'])
    check(len(certs)==len(bad_old)==2 and h['revision']==snaps['damaged_before']['revision']==2 and
          {c['label'] for c in certs}=={c['label'] for c in bad_old}=={'ALLOW','DENY'},'dwie wyuczone rodziny i ich potomkowie')
    for scope,states in [(healthy,h),(bad,snaps['damaged_before'])]:
        root=json.loads(states['source'][0]['body'])
        check(root['coord']==cfg['sources'][scope]['e1'] and dg(root)==states['source'][0]['digest'],'pierwotny stan E1')
        models=json.loads(next(row['models'] for row in states['families'] if row['status']=='ACTIVE'))
        check(len(models)>=2 and all(len(model['terms'])>=2 for model in models),'rodzina predykatów relacyjnych')
        schema=Schema(cfg['schema'])
        for cert in active(states):
            proof=json.loads(cert['proof']);tag=proof['local_class']
            check(tag['class_id']==scope and tag['field']=='cli.alias' and tag['value']==spec['classes'].index(scope) and
                  tag['catalog']==dg(cfg['schema']['local_classes_r014']) and proof['label']==cert['label'] and
                  proof['full_result']['authorizes_cached_value']==(cert['label']=='ALLOW') and
                  proof['box']==json.loads(cert['box']),'warunek potomny z tożsamością klasy')
            # Decode cell indices without asking the controller to interpret the region.
            fields=cfg['schema']['fields'];box=proof['box'];check(box['kind']=='unanimous_cells_v1' and box['cells'],'pusty zakres')
            for i in box['cells']:
                pt={}
                for f in reversed(fields):
                    i,j=divmod(i,len(f['values']));pt[f['path']]=f['values'][j]
                check(i==0 and pt['cli.alias']==tag['value'] and pt['client.enabled']==1,'zakres przecina G1 lub klasy')
                qp={group:{path.split('.')[1]:value for path,value in pt.items() if path.startswith(group+'.')} for group in ('number','cli','client')}
                check(all(schema.hypothesis(model,qp)==cert['label'] for model in models),'brak jednomyślności potomka')
    check(not active(snaps['damaged_at_quarantine']) and snaps['damaged_at_quarantine']['mode']=='REPAIR' and
          not active(snaps['damaged_final']) and snaps['damaged_final']['mode']=='SAFE_FALLBACK','lokalność wyłączenia')
    check(d['bad_stage']=='SOURCE' and d['bad_was_paused_while_good_completed'] and d['real_sigkills']==1,'rzeczywista pauza naprawy')
    check(snaps['damaged_final']['parents']==snaps['damaged_before']['parents'] and
          snaps['damaged_final']['source']==snaps['damaged_before']['source'],'źródło i klasy przygotowania')
    ready=d['target'];epochs=[r['epoch'] for r in h['epochs']+snaps['damaged_before']['epochs'] if r['domain']=='JOINT']
    check(type(ready['pid']) is int and type(ready['port']) is int and ready['pid']>0 and ready['port']>0 and
          epochs==[ready['epoch'],ready['epoch']] and ready['role']=='TARGET','jeden węzeł i generacja')
    mod=parser();events=d['wire'];reads={};commits={};first={};origin_counts=Counter();pairs=Counter()
    check([x['seq'] for x in events]==list(range(1,len(events)+1)),'ciągłość dziennika wspólnego węzła')
    for row in events:
        b,r=row['body'],row['reply'];kind=row['path'];seq=row['seq']
        check(row['status']==200,'nieoczekiwana odmowa usługi')
        if kind=='/status':continue
        scope=spec['classes'][b['coord']['cli']['alias']];key=(scope,b['id'])
        check(r['class_id']==scope and r['coord']==b['coord'],'trasa fizyczna')
        if kind=='/origin':
            check(r['argv']==argv(b['coord']) and r['client_value']==reference(mod,r['argv'],job['control_literal'])
                  and r['epoch']==ready['epoch'] and r['lease']['class_id']==scope,'niezależny parser i generacja')
            first.setdefault(tuple(r['argv']),seq);pairs[(scope,r['mode'])]+=1
            check(key not in reads,'powtórne wykonanie w tym pomiarze')
            reads[key]=(r,seq,b);origin_counts[scope]+=1
        else:
            check(kind=='/commit' and key not in commits,'powtórna dostawa w tym pomiarze')
            anchor,paid_seq,paid_body=reads[(scope,r['value_source'])]
            original=reads[(scope,cfg['schema']['result_contract']['source_id'])][0]
            outer=dict(id=anchor['id'],coord=anchor['coord'],label=anchor['label'],epoch=anchor['epoch'],mode=anchor['mode'],
                       join_receipt=anchor,request_sha=dg(paid_body),source_sha=ready['service_sha'])
            check(anchor['mode']=='PROSPECTIVE_VALIDATION' and paid_seq<seq and
                  anchor['client_value']==r['client_value']==b['client_value']==original['client_value'] and
                  b['lease']['class_id']==scope and r['lease_sha']==dg(b['lease']) and
                  b['value_sha256']==r['value_sha256']==dg(r['client_value']) and r['source_sha']==b['source_sha']==dg(outer),
                  'źródło pełnej dostawy na tym samym węźle')
            commits[key]=(seq,r)
    # Reconstruct every patched coordinate and both prepared representations from original physical E1.
    for owner in (healthy,bad):
        root=reads[(owner,cfg['schema']['result_contract']['source_id'])][0]
        targets=[(r,b) for (scope,_),(r,_,b) in reads.items() if owner==scope and r['mode']=='DELTA_SUBSET']
        masks=[]
        for r,b in targets:
            cp=next(v for v in root['checkpoints'] if v['body']['id']==b['checkpoint']['id'])
            check(cp['digest']==b['checkpoint']['digest']==dg(cp['body']) and cp['body']['class_id']==owner and
                  cp['body']['stage']==r['replay']['stage']==2 and 'cli.alias' not in cp['body']['mutable'],'właściwy punkt i klasa')
            masks.append(tuple(sorted(b['patch'])))
            for e in cfg['schema']['fields']:
                p,k=e['path'].split('.')
                x=b['patch'].get(e['path'],root['coord'][p][k])
                check(r['coord'][p][k]==x and b['prepared'][e['path']]==x*e['multiplier']+e['offset'],'rzeczywiste podstawienie')
        check(set(masks)=={('number.magnitude',),('number.negative',),('number.magnitude','number.negative')} and
              len(masks)==3 and d['prep_replay_calls'][owner]==[0,0],'rzeczywiste ominięcie A i B')
    public=d['published'];metrics=[];wrong_initial=wrong_after=wrong_final=early=unchecked=0
    healthy_cert=next(c for c in certs if c['label']=='ALLOW')
    cut=d['marks'];early_at=[]
    for item in public:
        scope=item['class_id'];x=item['result'];args=argv(x['coord']);truth=reference(mod,args,job['control_literal'])
        check(item['request_id'] in d['requests'] and d['requests'][item['request_id']]==x['coord'] and
              x['request_id']=='client/'+digest(item['request_id'].encode()) and scope==x['class_id']==spec['classes'][x['coord']['cli']['alias']],'publiczny klient')
        check(x['client_value']==truth,'błędna odpowiedź końcowa')
        wrong_final+=x['client_value']!=truth
        for e in x['effects']:
            if e['kind']=='INITIAL_Y1':
                wrong_initial+=e['delivered']!=truth
                check(e['observed']==truth and e['matches']==(e['delivered']==truth),'historia pierwszego skutku')
            else:
                seq,ack=commits[(scope,e['id'])]
                check(seq<first.get(tuple(args),10**20) and e['delivered']==ack['client_value'],'dostawa przed tymi argumentami')
                check(e['observed']==truth and e['matches']==(e['delivered']==truth),'późniejsza obserwacja')
                if scope==healthy:
                    check(ack['cert_sha']==dg(json.loads(healthy_cert['proof'])) and ack['value_source']==healthy_cert['source'],
                          'ten sam dowód zachowanej klasy')
                    early_at.append(seq)
                early+=1;wrong_after+=e['delivered']!=truth
                unchecked+=tuple(args) not in first
        metrics.append([item['request_id'],scope,x['status'],x['mode'],len(x['effects'])])
    check(len(public)==len({r['request_id'] for r in public})==len(d['requests'])==9 and wrong_initial==2 and
          wrong_final==0 and wrong_after==int(sampled) and len(commits)==early,'pełny strumień')
    during=next(r for r in public if r['request_id']=='zdrowa-w-trakcie')['result']
    after=next(r for r in public if r['request_id']=='zdrowa-po')['result']
    damaged=next(r for r in public if r['request_id']=='wyjatek')['result']
    check(any(r['seq']>cut['paused'] and r['seq']<=cut['healthy_finished'] and r['path']=='/origin' and r['reply']['class_id']==healthy for r in events) and
          not any(r['path'] in ('/origin','/commit') and r['reply']['class_id']==bad and cut['paused']<r['seq']<=cut['healthy_finished'] for r in events),
          'uszkodzona gałąź czekała podczas poprawnej odpowiedzi sąsiada')
    if sampled:
        check(len(early_at)==3 and any(cut['paused']<s<=cut['healthy_finished'] for s in early_at) and
              any(s>cut['resumed'] for s in early_at) and during['effects'] and after['effects'] and
              damaged['status']=='EFFECT_CONTRADICTED','wczesna dostawa podczas i po naprawie')
    else:
        check(early==0 and not damaged['effects'] and damaged['status']=='PHYSICAL_RESULT','kontrola przed wysłaniem')
    check(d['saved_initial_deliveries']=={healthy:1,bad:1} and d['same_after_retry'] and
          len(d['repairs'][healthy])==1 and len(d['repairs'][bad])==2 and d['repairs'][bad][-1]['off']=='EMPTY_SURVIVING_H_AFTER_LATE_OBSERVATION',
          'pozostałe hipotezy i zachowana historia')
    for rid in ('uszkodzona-po','poza-G1'):
        item=next(r['result'] for r in public if r['request_id']==rid)
        check(item['mode']=='PHYSICAL_FALLBACK' and item['status']=='PHYSICAL_RESULT' and not item['effects'],'odczyt po wyłączeniu lub poza G1')
    check(d['repairs'][bad][-1]['models']==[4,0],'pusta rodzina po fizycznej obserwacji')
    return dict(requests=len(public),correct=len(public)-wrong_final,initial_wrong=wrong_initial,after_wrong=wrong_after,
                early=early,healthy_before_during_after=len(early_at),unchecked=unchecked,target_calls=sum(origin_counts.values()),
                target_by_class=dict(origin_counts),direct_calls=len(public),healthy_same_condition=True,children_each=2,
                durable_pause=True,healthy_during=True,local_revision=2,after_exception=damaged['client_value'],
                diagnostic_subsets_per_class=3,skipped_prep_in_six_subsets=12,rows=metrics)
