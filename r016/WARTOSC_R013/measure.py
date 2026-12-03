"""Run the normal entry point and independently check full values and real calls."""
import argparse
from collections import Counter
from contextlib import closing
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from design import CODE,ROOT,SOURCE,check,profile,job,workers,encoded,digest,save,sql,invoke

def independent_argv(q):
    c,n=q['cli'],q['number']
    opt=['--Value','-a'][c['alias']]
    literal='{}{}'.format('-' if n['negative'] else '',n['magnitude'])+'.'+('0'*n['zeros'])
    literal+=('e0' if n['exponent'] else '')
    return [opt,literal] if c['separate'] else [opt+'='+literal]

def load_parser():
    spec=importlib.util.spec_from_file_location('reference_cpython_argparse',SOURCE)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

def parse(mod,argv,exception=None):
    parser=mod.ArgumentParser(prog='reference',allow_abbrev=False,add_help=False,exit_on_error=False)
    def convert(token):
        value=float(token)
        return value+1 if token==exception else value
    parser.add_argument('-a','--Value',type=convert,required=True,dest='answer')
    try:
        return {'kind':'number','binary64':parser.parse_args(argv).answer.hex()}
    except mod.ArgumentError as e:
        return {'kind':'error','type':'ArgumentError','argument':e.argument_name,'message':e.message}

def enqueue(work,rid,q):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
        db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,encoded(q)))

def read_public(work,rid):
    # This entry does not process the queue or issue physical calls.
    proc=subprocess.run([sys.executable,'-I','-B','-S',str(CODE/'CONTROLLER_C81.py'),'--code',str(CODE),'--work',str(work),
                         '--read-result',rid],check=True,capture_output=True,text=True)
    return json.loads(next(line.partition('=')[2] for line in proc.stdout.splitlines() if line.startswith('C76_RESULT=')))

def wire(work):
    return list(sql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT seq,path,status,body,reply FROM wire ORDER BY seq'))

def audit(work,cfg,name,items,train_cut):
    db=work/'MACHINE.sqlite';material=wire(work);origins=[];deliveries={}
    mod=load_parser();exception=job(name).get('control_literal')
    for seq,path,status,body,data in material:
        check(status==200,'nieudane wywołanie '+path)
        r=json.loads(data);b=json.loads(body)
        if path=='/origin':
            argv=independent_argv(r['coord'])
            check(r['argv']==argv and r['client_value']==parse(mod,argv,exception),'niezależna odpowiedź na argumenty')
            origins.append(dict(seq=seq,id=r['id'],mode=r['mode'],q=r['coord'],argv=argv,value=r['client_value'],
                                lab=r['label'],stage=r.get('replay',{}).get('stage')))
        if path=='/commit':
            check(b['client_value']==r['client_value'] and b['value_source']==r['value_source'],'rzeczywisty odbiorca')
            if r['id'] in deliveries:
                check(r['reconciled'] and deliveries[r['id']]['value']==r['client_value'],'identyczne uzgodnienie')
            else:
                deliveries[r['id']]=dict(seq=seq,value=r['client_value'],source=r['value_source'])
    by_id={r['id']:r for r in origins}
    original=by_id[cfg['source_id']]
    rows=[];classic_cache={};direct=norm=0;errors=0
    # Each baseline starts empty and sees the same client stream, including the training request.
    for rid,group,q in items:
        argv=independent_argv(q);true=parse(mod,argv,exception);direct+=1
        key=tuple(re.sub(r'(\.0+)($|e0$)',r'.0\2',t) for t in argv)
        if key not in classic_cache:
            classic_cache[key]=parse(mod,argv,exception);norm+=1
        errors+=classic_cache[key]!=true
        record=json.loads(sql(db,'SELECT body FROM c76_results WHERE request_id=?',(rid,))[0][0])
        check(record['client_value']==true or exception and record['status']=='CACHED_UNCHECKED','końcowa odpowiedź klienta')
        early=next((e for e in record['effects'] if e['kind']=='YCHILD'),None)
        p=next((r for r in origins if r['argv']==argv),None)
        if group=='nowe':
            check(p is None or p['seq']>train_cut,'wcześniejszy odczyt tych argumentów w nauce')
        if early:
            ack=deliveries[early['id']]
            check(ack['value']==early['delivered']==by_id[ack['source']]['value']==original['value']
                  and by_id[ack['source']]['seq']<ack['seq'] and (p is None or ack['seq']<p['seq']),'wczesna dostawa pełnej treści')
            if not record['audit']['selected']:
                check(record['verified_observation'] is None and p is None,'pominięcie wykonania dla danej listy argv')
        rows.append(dict(id=rid,group=group,argv=argv,expected=true,result=record['client_value'],mode=record['mode'],
                         status=record['status'],effects=record['effects'],slot=record['audit'],
                         first_parse=p['seq'] if p else None,early=deliveries[early['id']] if early else None))
    # Compare the paid lower/upper validation evidence of every actually issued certificate.
    from SCHEMA_C70 import Schema
    schema=Schema(cfg['schema'])
    for row in rows:
        if not row['early']:
            continue
        rid=row['id'];q=next(q for i,_,q in items if i==rid)
        raw=sql(db,"SELECT c.proof FROM certificates c JOIN issues i ON c.id=i.certificate WHERE i.id=?",(rid,))[0][0]
        proof=json.loads(raw);cell=schema._cell_number(q)
        lo,hi=next((a,b) for i,a,b in proof['r010_scope']['sampling']['cell_witnesses'] if i==cell)
        for at in (lo,hi):
            coord=schema._point_for_cell(at)
            check(any(r['mode']=='PROSPECTIVE_GRID_VALIDATION' and r['q']==coord and r['value']==row['early']['value']
                      and r['seq']<row['early']['seq'] for r in origins),'pełna wartość na obu krańcach')
    # The actual source checkpoints, patch subsets and spared upstream origins are reconstructed independently.
    sys.path.insert(0,str(ROOT/'POMIARY/RDZEN_R010/P1_R009_AUDYT_1-15.zip'));from odtworz import trial_evidence
    with closing(sqlite3.connect(db)) as con:
        trials=trial_evidence(con,work,cfg,[(r['id'],r['q'],r['mode'],r['lab'],None,r['stage']) for r in origins])
    return dict(rows=rows,origins=origins,training_reads=sum(r['seq']<=train_cut for r in origins),
                total_reads=len(origins),modes=dict(Counter(r['mode'] for r in origins)),delta_evidence=trials,
                baselines=dict(direct_calls=direct,normalised_calls=norm,normalised_errors=errors),
                initial_consumer=sql(work/'INITIAL_VALUE.sqlite','SELECT COUNT(*) FROM deliveries')[0][0],
                repairs=[dict(stage=st,reason=body.get('off_reason'),fields=body.get('delta_fields'),models=body.get('model_counts'))
                         for st,s in sql(db,'SELECT stage,data FROM l_repairs ORDER BY rowid') for body in [json.loads(s)]],
                wire={role:dict(sql(work/('LIVE_'+role)/'PHYSICAL.sqlite','SELECT path,COUNT(*) FROM wire GROUP BY path')) for role in ('A','B','TARGET')})

def preparation_classes(work):
    db=work/'MACHINE.sqlite'
    result={}
    for table in ('family','certificates','epochs'):
        result[table]=sql(db,"SELECT * FROM "+table+" WHERE domain IN ('PREP_A','PREP_B') ORDER BY domain,rowid")
    return result

def run(name,work):
    cfg,train,held=profile(name);save(work/'PUBLIC_CONTRACT.json',cfg)
    with workers(CODE,work,cfg['schema'],job(name)):
        invoke(CODE,work,'init');unchanged=preparation_classes(work)
        enqueue(work,'training',train);invoke(CODE,work,'training')
        train_cut=wire(work)[-1][0]
        for rid,_,q in held:
            enqueue(work,rid,q)
            # One exchange per client. Postchecks complete before the next request.
            invoke(CODE,work,rid)
        logsize=len(wire(work));public=read_public(work,held[0][0])
        check(len(wire(work))==logsize,'odczyt opublikowanego wyniku uruchomił sieć')
        result=audit(work,cfg,name,[('training','trening',train),*held],train_cut)
        check(unchanged==preparation_classes(work),'zmienione niezależne domeny A/B')
        result['preparation_domains_unchanged']=['PREP_A','PREP_B']
        result['target_local_domains']=[r[0] for r in sql(work/'MACHINE.sqlite',"SELECT DISTINCT domain FROM family WHERE domain NOT LIKE 'PREP_%' ORDER BY domain")]
        result['prechecks']=[dict(id=v['id'],matched=v['match']) for (raw,) in sql(work/'MACHINE.sqlite',"SELECT payload FROM events WHERE op='R013_CHECK_BEFORE_DELIVERY' ORDER BY seq") for v in [json.loads(raw)]]
        check(public['request_id']==held[0][0] and public['client_value']==result['rows'][1]['result'],'publiczny klient')
    return dict(profile=name,**result)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--profil',required=True);ap.add_argument('--wynik',type=Path,required=True)
    args=ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-wartosc-r013-') as folder:
        data=run(args.profil,Path(folder))
    save(args.wynik,data);print(args.profil,data['total_reads'],flush=True)
