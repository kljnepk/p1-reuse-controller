"""A real black-box workload and a same-information classical challenger."""
from collections import Counter
from contextlib import closing
import hashlib
import itertools
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

LAYOUTS=('simple','expanded')
AXES=('generator.left','generator.right','session.quota')
def check(v,n):
    if not v:raise ValueError('R018 '+n)
def sha(b):
    return hashlib.sha256(b).hexdigest()
def point(a,b,c,fmt=1,on=1):
    return dict(generator=dict(left=a,right=b,format=fmt),session=dict(quota=c),client=dict(enabled=on))
def fields(q):
    return tuple(q[g][k] for g,k in (p.split('.') for p in AXES))

def config():
    fs=[]
    for name,role,vs in [('generator.left','A',[1,2,3]),('generator.right','B',[1,2,3]),('session.quota','B',[3,5,7]),
                         ('generator.format','A',[1,2,3]),('client.enabled','A',[0,1])]:
        fs.append(dict(path=name,role=role,values=vs,representative_fixed=name=='client.enabled',
                       multiplier=2 if role=='A' else 3,offset=1))
    schema=dict(schema_id='SQL_R018',context='SQL_R018_FIXED',fields=fs,point_budget=162,
                g1=dict(terms=[dict(field='client.enabled',coefficient=1)],value=1),certificate_region='unanimous_cells_v1',
                validation_sampling=dict(kind='bracketed_axis_v1',axis='generator.format',calibration=[1,3]))
    return dict(profile='SCHEMA_LIFECYCLE_C71',hypothesis_mode='ACTIVE',source_id='source/E1',e1=point(1,1,7),
                seed_negative=point(1,1,7,on=0),schema=schema,max_subset_budget=7,max_linear_terms=3,linear_coefficients=[-2,-1,1,2],
                linear_search_budget=2000000,candidate_budget=2048,max_adaptive_queries=64)

def fixture(root,code,adapter):
    shutil.copytree(root/'KOD',code,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    shutil.copyfile(adapter,code/'SQL_R018.py')
    node=code/'SERVICE_C71.py';raw=node.read_bytes();old=sha(raw)
    hook=b" if job.get('profile')=='file_read_R005':"
    repl=(" if job.get('profile')=='sqlite_R018':\n  require(hashlib.sha256(Path(__file__).with_name('SQL_R018.py').read_bytes()).hexdigest()=='"+
          sha(adapter.read_bytes())+"','SQL_R018_PIN')\n  from SQL_R018 import SqlStages\n  stages=SqlStages(job)\n elif job.get('profile')=='file_read_R005':").encode()
    check(raw.count(hook)==1,'złącze stanowiska')
    node.write_bytes(raw.replace(hook,repl))
    bridge=code/'RUNTIME_C81.py';src=bridge.read_bytes();check(src.count(old.encode())==1,'wiązanie usługi')
    bridge.write_bytes(src.replace(old.encode(),sha(node.read_bytes()).encode()))
    return dict(node_sha=sha(node.read_bytes()),adapter_sha=sha(adapter.read_bytes()),old_node=old)

def classic(observed):
    # All affine halfspaces on the same 3 differing fields with the declared coefficient vocabulary.
    # Thresholds range over the calibrated domain, plus one on each side. Constant labels included when compatible.
    family=[]
    for weights in itertools.product(range(-2,3),repeat=3):
        if not any(weights):continue
        scores=[sum(a*b for a,b in zip(weights,x)) for x,y in observed]
        low=max(s for s,(_,y) in zip(scores,observed) if y=='ALLOW')
        high=min(s for s,(_,y) in zip(scores,observed) if y=='DENY')
        for threshold in range(low,high):
            family.append((weights,threshold))
    return family

def dot_votes(family,x):
    y={sum(a*b for a,b in zip(w,x))<=k for w,k in family}
    return (('ALLOW' if True in y else 'DENY') if len(y)==1 else None)
def convert(models):
    out=[]
    for h in models:
        terms={z['field']:z['coefficient'] for z in h['terms']}
        check(set(terms)<=set(AXES),'pole spoza hipotezy')
        sign=1 if h['op']=='<=' else -1
        out.append(([sign*terms.get(p,0) for p in AXES],sign*h['threshold']))
    return out

def score(a,p):
    return {'correct':sum(x is not None and x==y for x,y in zip(p,a)),'wrong':sum(x is not None and x!=y for x,y in zip(p,a)),
            'abstain':sum(x is None for x in p),'total':len(a)}

def holdout():
    inside=set(itertools.product([1,2,3],[1,2,3],[3,5,7]))
    return [x for x in itertools.product(range(1,6),range(1,6),range(2,11)) if x not in inside]

def truth(db,layout,x):
    a,b,c=x
    opt,=[s for (s,) in db.execute('pragma compile_options') if s.startswith('MAX_COMPOUND_SELECT=')]
    n=int(opt.partition('=')[2])
    # Independent execution. CPython 3.11+ can set the actual small connection limit directly.
    use_limit=hasattr(db,'setlimit')
    if use_limit:db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT,c)
    terms=['select 17']*(0 if use_limit else n-c)
    terms+=['select 19']*a+['select 23']*b
    if layout=='expanded':terms+=['select 29']*b
    try:
        list(db.execute(' union all '.join(terms)))
        return 'ALLOW'
    except sqlite3.OperationalError as e:
        check(str(e)=='too many terms in compound SELECT','nieoczekiwany błąd SQL '+str(e))
        return 'DENY'
    finally:
        if use_limit:db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT,n)

def readsql(path,stmt):
    with closing(sqlite3.connect(path)) as db:
        db.row_factory=sqlite3.Row
        return [dict(r) for r in db.execute(stmt)]

def result_metrics(d):
    obs={}
    for r in d['origins_train']:
        if r['coord']['client']['enabled']:
            key=fields(r['coord']);check(key not in obs or obs[key]==r['label'],'sprzeczne etykiety');obs[key]=r['label']
    check(d['repair']['stage']=='DONE' and d['delta']==sorted(AXES) and
          {tuple(sorted(r['replay']['patch'])) for r in d['origins_train'] if r['mode']=='DELTA_SUBSET'}==
          {v for k in (1,2,3) for v in itertools.combinations(sorted(AXES),k)},'pełne podstawienia i nauka')
    models=convert(d['models']);reference=classic(sorted(obs.items()))
    check(models and reference and all(dot_votes(models,x)==y and dot_votes(reference,x)==y for x,y in obs.items()),'hipotezy zgodne z historią')
    xs=holdout();actual=d['heldout'];check(len(xs)==len(actual)==198,'odłożone konfiguracje')
    with closing(sqlite3.connect(':memory:',cached_statements=0)) as db:
        check(actual==[truth(db,d['layout'],x) for x in xs],'odtworzenie niezależnego SQL')
        for r in d['origins_train']:
            check(r['label']==(truth(db,d['layout'],fields(r['coord'])) if r['coord']['client']['enabled'] else 'DENY'),'fizyczne dane uczenia')
    firm=score(actual,[dot_votes(models,x) for x in xs]);generic=score(actual,[dot_votes(reference,x) for x in xs])
    # Normal clients on the declared finite range. Distinguish an actual delivery before checking from a diagnostic prediction.
    replies=d['clients']
    check(len(replies)==27 and len({fields(r['coord']) for r in replies})==27,'klienci')
    with closing(sqlite3.connect(':memory:',cached_statements=0)) as db:
        labels=[truth(db,d['layout'],fields(r['coord'])) for r in replies]
    check(all(r['verified_label']==l for r,l in zip(replies,labels)),'końcowy wynik klienta')
    early=sum(r['historical_result']['mode']=='YCHILD_REUSE' for r in replies)
    for r,label in zip(replies,labels):
        events=[e for e in d['wire'] if e['coord']==r['coord']]
        if r['historical_result']['mode']=='YCHILD_REUSE':
            first_event=events[0]
            check(first_event['kind']=='/commit' and first_event['label']==label
                  and any(e['kind']=='/origin' and e['label']==label and e['seq']>first_event['seq'] for e in events),
                  'fizyczne sprawdzenie po trwałej wysyłce')
    wrong_early=sum(not e['matches_verification'] for r in replies for e in r['effects'])
    return dict(models=models,reference_models=len(reference),P1_rule=firm,affine=generic,exact=score(actual,[obs.get(x) for x in xs]),
                positives=actual.count('ALLOW'),negatives=actual.count('DENY'),in_scope=len(replies),early=early,wrong_early=wrong_early,
                origin_train=len(d['origins_train']),origin_total=d['origin_total'],subsets=sum(r['mode']=='DELTA_SUBSET' for r in d['origins_train']),
                initial=sum(not e['matches_verification'] for e in d['first']['effects']),stages=d['repair']['stage'])

def autonomous(layout):
    # A classic active learner starts with the same two enabled endpoints, no P1 observations.
    # All target checks here are live SQLite calls on the comparison connection.
    pool=list(itertools.product([1,2,3],[1,2,3],[3,5,7]))
    with closing(sqlite3.connect(':memory:',cached_statements=0)) as db:
        known={p:truth(db,layout,p) for p in [(1,1,7),(3,3,3)]}
        trace=list(known.items())
        family=classic(list(known.items()))
        while True:
            choices=[]
            for p in pool:
                if p in known:continue
                yes=sum(sum(i*j for i,j in zip(w,p))<=k for w,k in family)
                if 0<yes<len(family):choices.append((-min(yes,len(family)-yes),p))
            if not choices:break
            p=min(choices)[1];label=truth(db,layout,p)
            known[p]=label;trace.append((p,label))
            family=[(w,k) for w,k in family if (sum(i*j for i,j in zip(w,p))<=k)==(label=='ALLOW')]
            check(family,'aktywny model odniesienia')
        xs=holdout()
        labels=[truth(db,layout,x) for x in xs]
        return dict(queries=len(trace),trace=trace,models=len(family),heldout=score(labels,[dot_votes(family,x) for x in xs]))
    
def run(root,adapter,layout):
    sys.path[:0]=[str(root/'CI_GIT'),str(root/'RDZEN_R005')]
    from run_ci import workers
    from protokol import encode
    with tempfile.TemporaryDirectory(prefix='p1-r018-sql-') as td:
        tmp=Path(td);code=tmp/'kod';pin=fixture(root,code,adapter);work=tmp/'praca';work.mkdir()
        cfg=config();(work/'PUBLIC_CONTRACT.json').write_text(json.dumps(cfg))
        def invoke(rid=None,q=None):
            if rid is not None:
                with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
                    db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,encode(q)))
            cmd=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)]
            p=subprocess.run(cmd,capture_output=True,text=True);check(p.returncode==0,'controller '+p.stderr[-1700:])
            if rid:
                p=subprocess.run(cmd+['--read-result',rid],capture_output=True,text=True);check(p.returncode==0,'odczyt '+p.stderr[-1000:])
                return json.loads(next(l.split('=',1)[1] for l in p.stdout.splitlines() if l.startswith('C76_RESULT=')))
        def origins():
            return [json.loads(r['receipt']) for r in readsql(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT receipt FROM origins ORDER BY seq')]
        with workers(code,work,cfg['schema'],dict(profile='sqlite_R018',layout=layout)):
            invoke();first=invoke('nauka',point(3,3,3))
            repairs=readsql(work/'MACHINE.sqlite','SELECT stage,data FROM l_repairs ORDER BY rowid')
            learned=json.loads(repairs[0]['data'])
            check(repairs[0]['stage']=='DONE','naprawa '+str([repairs[0]['stage'],learned.get('off_reason'),learned.get('model_counts')]))
            train=origins();frozen=learned['models']
            replies=[invoke('klient-%d-%d-%d'%x,point(*x,fmt=2)) for x in itertools.product([1,2,3],[1,2,3],[3,5,7])]
            all_origins=origins()
            history=[]
            for e in readsql(work/'LIVE_TARGET/PHYSICAL.sqlite',"SELECT seq,path,body,status,reply FROM wire WHERE path IN ('/origin','/commit') ORDER BY seq"):
                req=json.loads(e['body']);result=json.loads(e['reply'])
                check(e['status']==200,'potwierdzenie celu')
                history.append(dict(seq=e['seq'],kind=e['path'],coord=req['coord'],ident=req['id'],label=result['label']))
        with closing(sqlite3.connect(':memory:',cached_statements=0)) as db:
            actual=[truth(db,layout,x) for x in holdout()]
        d=dict(layout=layout,fixture=pin,repair={'stage':repairs[0]['stage']},delta=learned['delta_fields'],models=frozen,first=first,
               origins_train=train,heldout=actual,clients=replies,wire=history,origin_total=len(all_origins),sqlite=sqlite3.sqlite_version)
        return {'data':d,'summary':result_metrics(d),'classic_active':autonomous(layout)}

if __name__=='__main__':
    root,dest=map(Path,sys.argv[1:3]);layout=sys.argv[3]
    data=run(root.resolve(),Path(__file__).with_name('sql_node.py'),layout)
    dest.write_text(json.dumps(data));print(layout,data['summary'],flush=True)
