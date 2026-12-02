"""Independent raw CSV oracle, audits of physical worker and client records, and paired statistics."""
import csv
import hashlib
import io
import json
import sqlite3
import statistics
import zipfile
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
from protocol import FEED, RAW, SALT, EXTENTS, ORDER, MIN_TIME_FRACTION, canonical, digest, requests, contract

def check(ok,reason):
    if not ok:
        raise ValueError('R006 '+reason)

def read_source(feed):
    counts=Counter()
    with zipfile.ZipFile(feed) as z, z.open('stop_times.txt') as f, io.TextIOWrapper(f,encoding='utf-8-sig',newline='') as t:
        reader=csv.reader(t)
        col=next(reader).index('trip_id')
        counts.update(row[col] for row in reader)
    chosen={}
    for n in EXTENTS:
        ids=sorted((v for v in counts if counts[v]==n),key=lambda v:(hashlib.sha256(SALT+v.encode()).digest(),v))
        check(len(ids)>=3,'three trips per size')
        for i,v in enumerate(ids[:3]):
            chosen[(n,i)]=v
    wanted=set(chosen.values())
    data=defaultdict(list)
    unfiltered=defaultdict(list)
    with zipfile.ZipFile(feed) as z,z.open('stop_times.txt') as f,io.TextIOWrapper(f,encoding='utf-8-sig',newline='') as t:
        reader=csv.reader(t)
        header=next(reader)
        a,b,c,d,e=[header.index(k) for k in ('trip_id','pickup_type','stop_sequence','stop_id','departure_time')]
        for row in reader:
            if row[a] in wanted:
                entry=[int(row[c]),row[d],row[e]]
                unfiltered[row[a]].append(entry)
                if row[b]=='0':
                    data[row[a]].append(entry)
    for trip in wanted:
        data[trip].sort()
        unfiltered[trip].sort()
    def oracle(question,q):
        trip=chosen[(q['trip']['size'],q['trip']['member'])] if q['input']['present'] else None
        start=q['range']['offset']
        length=q['range']['length']
        dataset=data if question=='pickup' else unfiltered
        found=dataset.get(trip,[])[start:start+length]
        return ('ALLOW' if len(found)==length else 'DENY'),dict(trip=trip,rows=len(found),sha256=digest(canonical(found).encode()))
    catalog=[{'size':s,'member':m,'trip':trip,'eligible':len(data[trip])} for (s,m),trip in sorted(chosen.items())]
    return oracle,{'rows':sum(counts.values()),'trips':len(counts),'catalog':catalog}

def sql(path,query):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        return db.execute(query).fetchall()

def audit(work,arm,question,oracle,inventory):
    responses=[json.loads(b) for (b,) in sql(work/'client.sqlite','SELECT body FROM delivered ORDER BY rowid')]
    query_list=requests()
    check([(r['id'],r['q']) for r in responses]==query_list,'durable client results for ordered requests')
    targets={}
    origins={}
    wire={}
    build_times={}
    modes={}
    raw_trace=[]
    for role in ('A','B','TARGET'):
        file=work/('LIVE_'+role)/'PHYSICAL.sqlite'
        records=[json.loads(b) for (b,) in sql(file,'SELECT receipt FROM origins ORDER BY seq')]
        origins[role]=len(records)
        wire[role]={}
        for path,status,total in sql(file,'SELECT path,status,count(*) FROM wire GROUP BY path,status'):
            check(status==200,'failed wire call')
            wire[role][path]=total
        if role=='TARGET':
            modes=dict(Counter(x['mode'] for x in records))
            for x in records:
                q=x['coord'];expected,rows=oracle(question,q)
                check((x['label'],x['window'])==(expected,rows),'independent CSV window '+x['id'])
                targets[x['id']]=x
                raw_trace.append([x['id'],q,x['mode'],x['label'],x['window'],x.get('replay',{}).get('stage')])
            commits={json.loads(b)['id']:json.loads(b) for (b,) in sql(file,'SELECT receipt FROM effects')}
            chronology={}
            for i,(path,reply) in enumerate(sql(file,'SELECT path,reply FROM wire ORDER BY seq')):
                b=json.loads(reply)
                if path in ('/origin','/commit'):
                    chronology[(path,b['id'])]=i
        else:
            built=[r for r in records if r['created']]
            check(len(built)==1 and built[0]['stage_ns']>0,'one cold build per role')
            if role=='B':
                check(built[0]['build_rows']==inventory['rows'],'index row count')
            build_times[role]=built[0]['stage_ns']
    wrong=[]
    early=0
    total_effects=0
    remote=set()
    first_origin={}
    for k,row in targets.items():
        qk=canonical(row['coord'])
        first_origin[qk]=min(first_origin.get(qk,10**12),chronology[('/origin',k)])
    for result in responses:
        rid,q=result['id'],result['q']
        observation=targets[result['paid_id']]
        expected=oracle(question,q)[0]
        check(result['direct_formula']==(expected if arm=='INDEX' and question=='all_stops' else None),'formula comparison')
        check(result['label']==expected==observation['label'] and observation['coord']==q,'final label '+rid)
        final_id=result['final_id']
        ack=commits[final_id]
        check(ack['id']==final_id and ack['coord']==q and ack['label']==expected and ack['status']=='COMMITTED'
              and chronology[('/origin',result['paid_id'])]<chronology[('/commit',final_id)],'common final publication')
        remote.add(final_id)
        for e in result['effects']:
            total_effects+=1
            bad=e['historical_label']!=expected
            check(e['matches_verification']==(not bad) and e['committed'] and not e['compensated'],'history '+rid)
            if bad:
                wrong.append([rid,e['kind'],e['historical_label'],expected])
            if e['kind']=='YCHILD':
                k=e['effect_id'];ack=commits[k]
                check(ack['coord']==q and ack['label']==e['historical_label'] and ack['status']=='COMMITTED','physical ACK')
                remote.add(k)
                if rid!='training' and chronology[('/commit',k)]<first_origin[canonical(q)]:
                    early+=1
        if arm=='INDEX':
            check(observation.get('replay',{}).get('stage')==2,'direct used latest valid checkpoint')
    check(remote==set(commits),'all remote effects counted')
    digest_labels=digest(canonical([[x['id'],x['q'],x['label']] for x in responses]).encode())
    machine=work/'MACHINE.sqlite'
    mode=json.loads(sql(machine,"SELECT value FROM l_state WHERE key='mode'")[0][0])
    repairs=[]
    for stage,data in sql(machine,'SELECT stage,data FROM l_repairs ORDER BY rowid'):
        r=json.loads(data)
        repairs.append({'stage':stage,'reason':r.get('off_reason'),'remaining_models':len(r.get('models',[]))})
    families=[]
    for rev,status,models in sql(machine,"SELECT revision,status,models FROM family WHERE domain='JOINT' ORDER BY revision"):
        families.append({'revision':rev,'status':status,'models':json.loads(models)})
    replays={stage:sum(x.get('replay',{}).get('stage')==stage for x in targets.values()) for stage in (1,2)}
    semantic=dict(verified=len(responses),positive=sum(r['label']=='ALLOW' for r in responses),early_after_training=early,
                  wrong_effects=wrong,internal_committed_effects=total_effects,verified_remote_publications=len(responses),remote_effects=len(remote),origins=origins,wire=wire,target_modes=modes,
                  replay_stage_counts={str(k):v for k,v in replays.items()},final_mode=mode,repairs=repairs,final_families=families,
                  formula_exact=sum(r['direct_formula']==r['label'] for r in responses),
                  full_csv_builds=1,full_index_builds=1,labels_digest=digest_labels,
                  trace_sha256=digest(canonical(raw_trace).encode()),results=responses)
    return semantic,build_times,raw_trace

def summarize(runs):
    check(len(runs)==8,'four completed pairs')
    per_arm={}
    deltas=[]
    for ix,(first,second) in enumerate(ORDER):
        pair=runs[2*ix:2*ix+2]
        check([r['arm'] for r in pair]==[first,second] and all(r['pair']==ix+1 for r in pair),'balanced execution order')
        times={}
        for r in pair:
            m=r['timing_ns'];total=m['total'];train=m['through_training'];warm=m['after_training']
            check(type(total) is int and total==train+warm and 0<m['unpack']<train and 0<m['index']<train
                  and m['unpack']+m['index']<train and warm>0,'clock layout')
            times[r['arm']]=total
        deltas.append(1-times['P1']/times['INDEX'])
    for arm in ('P1','INDEX'):
        subset=[r['timing_ns'] for r in runs if r['arm']==arm]
        per_arm[arm]={k:statistics.median(v[k] for v in subset)/1e9 for k in subset[0]}
    m=statistics.median(deltas)
    if min(deltas)>0 and m>=MIN_TIME_FRACTION:
        winner='P1'
    elif max(deltas)<0 and statistics.median([1-1/(1-x) for x in deltas])>=MIN_TIME_FRACTION:
        winner='INDEX'
    else:
        winner='NIEROZSTRZYGNIETY'
    return dict(median_seconds=per_arm,p1_fraction_saved_by_pair=deltas,median_p1_fraction_saved=m,time_winner=winner)
