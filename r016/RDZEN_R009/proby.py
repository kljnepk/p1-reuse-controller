"""Run R008/R009 and direct index clients on the same, frozen physical GTFS worker."""
import argparse, csv, hashlib, io, itertools, json, math, sqlite3, subprocess, sys, tempfile
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/'POMIAR_R006'),str(ROOT/'CI_GIT')]
import audit
from protocol import FEED, RAW, SALT, EXTENTS, contract, point, canonical, digest, requests
from overlay import materialize
from run_ci import workers

PROFILES=('kurs14','kurs_szeroki','relacja','odwrotna','inne_kursy','stary_filtr','stare_postoje','limit7','kontrast','kontrast_nowy')
ARMS=('R008','R009','INDEX')


def check(ok, why):
    if not ok:
        raise ValueError('R009 '+why)


def save(path, value):
    path.write_text(json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def question(name):
    return 'pickup' if name in ('kurs14','kurs_szeroki','inne_kursy','stary_filtr','kontrast','kontrast_nowy') else 'all_stops'


def protocol(name):
    cfg=contract(question(name))
    if name in ('stary_filtr','stare_postoje'):
        return cfg,requests()
    cfg['schema']['schema_id']+='_'+name
    cfg['schema']['context']+='_'+name
    if name in ('kontrast','kontrast_nowy'):
        first,second=point(9,3,14,2),point(9,5,14,1)
        for entry in cfg['schema']['fields']:
            if entry['path']=='range.offset':
                entry['values']=[9]
            elif entry['path']=='trip.size':
                entry['values']=[14]
        cfg['schema']['point_budget']=math.prod(len(f['values']) for f in cfg['schema']['fields'])
        coords=[point(9,n,14,m) for m in (1,2,0) for n in (3,4,5)]
    elif name in ('kurs14','kurs_szeroki','inne_kursy'):
        first,second=point(8,3,14,2),point(8,3,14,1)
        if name!='kurs_szeroki':
            domain={'range.offset':[8,9],'range.length':[3,4],'trip.size':[14]}
            for f in cfg['schema']['fields']:
                if f['path'] in domain:
                    f['values']=domain[f['path']]
            cfg['schema']['point_budget']=math.prod(len(f['values']) for f in cfg['schema']['fields'])
        coords=[point(o,n,14,m) for m in (1,2,0) for o,n in [(8,4),(9,3),(9,4)]]
    else:
        first,second=point(8,3,14,2),point(10,5,12,1)
        if name!='limit7':
            cfg['max_subset_budget']=15  # Four differing coordinates yield fifteen nonempty substitutions.
        if name=='odwrotna':
            first,second=second,first
        coords=[point(o,n,s,m) for m in (2,1,0) for o,n,s in [(8,4,13),(9,4,12),(9,3,14)]]
    cfg['e1']=first
    cfg['seed_negative']={**first,'input':{'present':0}}
    return cfg,[('training',second)]+[('q%d'%i,q) for i,q in enumerate(coords,1)]


def cohort_code(source, dest, held):
    materialize(source,dest)
    if not held:
        return
    # The same deterministic ranking as R006; turn only the next three trips of each size into inputs.
    module,worker,adapter=[dest/n for n in ('GTFS_R006.py','SERVICE_C71.py','RUNTIME_C81.py')]
    old_worker=digest(worker.read_bytes())
    old_module=digest(module.read_bytes())
    text=module.read_text()
    start=3*held
    for before,after in [('sorted(ids)[:3]',f'sorted(ids)[{start}:{start+3}]'),('if len(ids)<3:',f'if len(ids)<{start+3}:'),
                          ("'stop_times/sequence-pickup/v1/'",f"'stop_times/sequence-pickup/ranks{start+1}-{start+3}/'")]:
        check(text.count(before)==1,'cohort binding')
        text=text.replace(before,after)
    module.write_text(text)
    for file,previous,current in [(worker,old_module,digest(module.read_bytes())),(adapter,old_worker,None)]:
        original=file.read_text()
        check(original.count(previous)==1,'one worker source pin')
        file.write_text(original.replace(previous,current or digest(worker.read_bytes())))


def oracle_for_next(feed, held):
    from collections import Counter,defaultdict
    counts=Counter()
    with ZipFile(feed) as z,z.open('stop_times.txt') as f,io.TextIOWrapper(f,encoding='utf-8-sig',newline='') as t:
        for row in csv.DictReader(t):
            counts[row['trip_id']]+=1
    catalog={}
    for size in EXTENTS:
        ranking=sorted((k for k,v in counts.items() if v==size),key=lambda k:(hashlib.sha256(SALT+k.encode()).digest(),k))
        check(len(ranking)>=3*held+3,'new trips for each size')
        for member,trip in enumerate(ranking[3*held:3*held+3]):
            catalog[size,member]=trip
    chosen=set(catalog.values())
    every,eligible=defaultdict(list),defaultdict(list)
    with ZipFile(feed) as z,z.open('stop_times.txt') as f,io.TextIOWrapper(f,encoding='utf-8-sig',newline='') as t:
        for row in csv.DictReader(t):
            trip=row['trip_id']
            if trip in chosen:
                v=[int(row['stop_sequence']),row['stop_id'],row['departure_time']]
                every[trip].append(v)
                if row['pickup_type']=='0':
                    eligible[trip].append(v)
    def oracle(task,q):
        trip=catalog[q['trip']['size'],q['trip']['member']] if q['input']['present'] else None
        start,length=q['range']['offset'],q['range']['length']
        rows=sorted((eligible if task=='pickup' else every).get(trip,[]))[start:start+length]
        return ('ALLOW' if len(rows)==length else 'DENY'),dict(trip=trip,rows=len(rows),sha256=digest(canonical(rows).encode()))
    return oracle,dict(rows=sum(counts.values()),trips=len(counts),catalog=[
        dict(size=s,member=m,trip=t,eligible=len(eligible[t])) for (s,m),t in sorted(catalog.items())])


def child(code,work,name,arm):
    sys.path.insert(0,str(code))
    import client
    cfg,items=protocol(name)
    check(json.loads((work/'PUBLIC_CONTRACT.json').read_text())==cfg,'client inputs')
    with patch.object(client,'requests',return_value=items):
        client.serve(code,work,'INDEX' if arm=='INDEX' else 'P1',question(name))


def ledger(work, sem, items):
    def decoded(raw):return json.loads(raw)
    dbpath=work/'MACHINE.sqlite'
    target=work/'LIVE_TARGET/PHYSICAL.sqlite'
    with closing(sqlite3.connect(dbpath)) as db,closing(sqlite3.connect(target)) as ext:
        real={i:(seq,decoded(rec)) for i,seq,rec in ext.execute('SELECT id,seq,receipt FROM origins')}
        planseq={decoded(body)['id']:seq for seq,body in db.execute("SELECT seq,payload FROM events WHERE op='70_REPLAY_PLANNED'")}
        paidseq={decoded(body)['id']:seq for seq,body in db.execute("SELECT seq,payload FROM events WHERE op='PAID'")}
        jobs=[]
        for job,stage,raw in db.execute('SELECT id,stage,data FROM l_repairs ORDER BY rowid'):
            data=decoded(raw)
            endpoints=[]
            for tag,side in sorted(data.get('r009_sides',{}).items()):
                ident=side['id']
                before=real[side['earlier']]
                after=real[ident]
                p,ph=db.execute('SELECT body,digest FROM c70_replays WHERE id=?',(ident,)).fetchone()
                qb=decoded(p)
                paidraw,sh=db.execute('SELECT receipt,receipt_sha FROM paid WHERE id=?',(ident,)).fetchone()
                proof=decoded(paidraw)
                check(digest(p.encode())==ph==side['replay_sha'] and digest(paidraw.encode())==sh==side['receipt_sha']
                      and proof['join_receipt']==after[1] and before[0]<after[0]
                      and before[1]['coord']==after[1]['coord']==side['coord'] and before[1]['label']==side['earlier_label']
                      and side['label']==after[1]['label'] and qb['source']==data['source']['id']
                      and qb['source_binding_sha']==digest(canonical(data['source']).encode())
                      and qb['coord']==after[1]['coord']==qb['trial_state']['request'] and
                      after[1]['replay']['stage']==qb['stage'] and paidseq[side['earlier']]<planseq[ident]<paidseq[ident],
                      'independent bound side receipt and order')
                check(sum(1 for _,o in real.values() if o['id']==ident)==1,'one origin for side')
                endpoints.append(dict(side=tag,label=side['label'],earlier=side['earlier'],coord=side['coord'],
                                      source=qb['source'],stage=qb['stage'],patch=qb['patch'],paid_id=ident))
            checks=[(decoded(p),a,b) for p,a,b in db.execute('SELECT coord,expected,actual FROM u_checks WHERE job=? ORDER BY rowid',(job,))]
            jobs.append(dict(id=job,stage=stage,reason=data.get('off_reason'),fields=data.get('delta_fields'),sides=endpoints,
                             grid=len(checks),grid_members=sorted({q['trip']['member'] for q,a,b in checks}),
                             misses=[(q,a,b) for q,a,b in checks if a!=b],models=data['models'],evidence_counts=data['model_counts'],
                             anchors={k:v['coord'] for k,v in data['validations'].items()}))
        schema=json.loads((work/'PUBLIC_CONTRACT.json').read_text())['schema']
        certs=[]
        for rev,label,reg,proof,status in db.execute("SELECT revision,label,box,proof,status FROM certificates WHERE domain='JOINT' ORDER BY revision,label"):
            reg=decoded(reg);proof=decoded(proof)
            if 'cells' not in reg:
                continue
            coords=list(itertools.product(*(entry['values'] for entry in schema['fields'])))
            member=[entry['path'] for entry in schema['fields']].index('trip.member')
            certs.append(dict(revision=rev,label=label,status=status,cell_count=len(reg['cells']),
                              members=sorted({coords[n][member] for n in reg['cells']}),bound_sides=sorted(proof.get('r009_sides',{}))))
        modes={}
        for r in sem['results']:
            if r['q']['trip']['member']==0 and r['id']!='training':
                modes[r['id']]=[r['status'],bool(r['effects']),r['label'],real[r['paid_id']][1]['mode']]
        return {'repairs':jobs,'certificates':certs,'third_member':modes}


def run_case(name,folder,candidate,parent):
    cfg,items=protocol(name)
    held={'inne_kursy':1,'kontrast_nowy':2}.get(name,0)
    folder.mkdir(parents=True)
    feed=ROOT/'POMIAR_R006/GTFS.zip'
    check(digest(feed.read_bytes())==FEED,'frozen feed')
    oracle,inventory=oracle_for_next(feed,held) if held else audit.read_source(feed)
    if held:
        old=json.loads((ROOT/'POMIARY/RDZEN_R009/protokol.json').read_text())['original_trip_ids']
        check(not set(old)&{r['trip'] for r in inventory['catalog']},'separate trips from original cohort')
    baseline=folder/'kod_r008'; candidate_code=folder/'kod_r009'
    cohort_code(parent,baseline,held)
    cohort_code(candidate,candidate_code,held)
    measures={}
    history=[]
    for arm in ARMS:
        work=folder/arm;work.mkdir()
        code=baseline if arm=='R008' else candidate_code
        (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
        job=dict(profile='gtfs_R006',question=question(name),feed=str(feed),folder=str(work/'PRIVATE'))
        with workers(code,work,cfg['schema'],job):
            done=subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_child',str(code),str(work),name,arm],
                                capture_output=True,text=True,timeout=1200)
            if name=='limit7' and arm=='R008':
                check(done.returncode!=0 and 'KERNEL_C6D_70_SUBSET_BUDGET' in done.stderr,'historical budget refusal')
                with closing(sqlite3.connect(work/'client.sqlite')) as db:
                    delivered=db.execute('select count(*) from delivered').fetchone()[0]
                measures[arm]={'aborted':'70_SUBSET_BUDGET','verified':delivered}
                continue
            check(done.returncode==0,done.stdout[-600:]+done.stderr[-2200:])
        with patch.object(audit,'requests',return_value=items):
            sem,_,trace=audit.audit(work,'INDEX' if arm=='INDEX' else 'P1',question(name),oracle,inventory)
        if name.startswith('star') and arm in ('R008','R009'):
            history.append((sem,trace))
        measures[arm]={k:sem[k] for k in ('verified','early_after_training','wrong_effects','origins','wire','target_modes','labels_digest','final_mode')}
        measures[arm].update(ledger(work,sem,items))
    check(len({v['labels_digest'] for v in measures.values() if 'labels_digest' in v})==1,'same ordered CSV-confirmed results')
    if history:
        check(history[0]==history[1],'legacy physical trace exact parity')
    return dict(question=question(name),cohort=f'ranks{3*held+1}-{3*held+3}',catalog=inventory['catalog'],
                requests=len(items),arms=measures,legacy_physical_parity=bool(history))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_child':
        child(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],sys.argv[5])
    else:
        p=argparse.ArgumentParser()
        p.add_argument('--profil',choices=PROFILES,required=True)
        p.add_argument('--rodzic',type=Path,required=True)
        p.add_argument('--wynik',type=Path,required=True)
        args=p.parse_args()
        with tempfile.TemporaryDirectory(prefix='p1-r009-proba-') as temp:
            result=run_case(args.profil,Path(temp)/'praca',ROOT/'KOD',args.rodzic.resolve())
            save(args.wynik,result)
            print(args.profil,[(k,v['verified'],v.get('aborted'),v.get('origins',{}).get('TARGET'),[(r['stage'],r['reason']) for r in v.get('repairs',[])]) for k,v in result['arms'].items()],flush=True)
