"""Trusted worker adapter for a frozen public GTFS feed. No policy rules."""
import csv
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import zipfile
from time import perf_counter_ns

FEED = 'ce5a7492dc343501cd559419ad085bfb4eee84a9c0bc66872f7cbd925c97d287'
RAW = 'a46770f526758b2f1c16f460aa160d136befdc36ff60dc930730eb4f07dc08e9'
INDEX = 'stop_times/sequence-pickup/v1/' + RAW
SALT = b'R006-public-trips-by-raw-row-count-v1/'

def build_csv(source, target):
    temporary = target.with_suffix('.part')
    hasher = hashlib.sha256()
    with zipfile.ZipFile(source) as z, z.open('stop_times.txt') as src, temporary.open('wb') as dest:
        for block in iter(lambda:src.read(1048576),b''):
            hasher.update(block)
            dest.write(block)
        dest.flush()
        os.fsync(dest.fileno())
    if hasher.hexdigest() != RAW:
        raise ValueError('stop_times identity')
    os.replace(temporary,target)

def build_index(source,target):
    temporary = target.with_suffix('.building')
    with sqlite3.connect(temporary) as db, source.open(encoding='utf-8-sig',newline='') as stream:
        db.execute('CREATE TABLE times(trip TEXT NOT NULL,seq INTEGER NOT NULL,stop TEXT NOT NULL,departure TEXT NOT NULL,pickup TEXT NOT NULL)')
        reader = csv.reader(stream)
        header = next(reader)
        idx = tuple(header.index(k) for k in ('trip_id','stop_sequence','stop_id','departure_time','pickup_type'))
        trip,seq,stop,dep,pick=idx
        db.executemany('INSERT INTO times VALUES(?,?,?,?,?)',
                       ((r[trip],int(r[seq]),r[stop],r[dep],r[pick]) for r in reader))
        db.execute('CREATE UNIQUE INDEX trip_seq ON times(trip,seq)')
        db.execute('CREATE TABLE catalog(size INTEGER,member INTEGER,trip TEXT UNIQUE,PRIMARY KEY(size,member))')
        candidates={k:[] for k in (12,13,14)}
        for trip,size in db.execute('SELECT trip,count(*) FROM times GROUP BY trip HAVING count(*) IN (12,13,14)'):
            candidates[size].append((hashlib.sha256(SALT+trip.encode()).digest(),trip))
        for size, ids in candidates.items():
            if len(ids)<3:
                raise ValueError('insufficient trips')
            db.executemany('INSERT INTO catalog VALUES(?,?,?)',((size,i,trip) for i,(_,trip) in enumerate(sorted(ids)[:3])))
        count=db.execute('SELECT count(*) FROM times').fetchone()[0]
        db.execute('CREATE TABLE metadata(identity TEXT,rows INTEGER)')
        db.execute('INSERT INTO metadata VALUES(?,?)',(INDEX,count))
        db.commit()
    db.close()
    os.replace(temporary,target)
    return count

class ScheduleStages:
    def __init__(self,job):
        self.folder=Path(job['folder'])
        self.feed=Path(job['feed'])
        self.index=self.folder/'index.sqlite'
        self.raw=self.folder/'stop_times.txt'
        self.db=None
        version=job['question']
        if version not in ('pickup','all_stops'):
            raise ValueError('unknown schedule question')
        predicate=" AND pickup='0'" if version=='pickup' else ''
        self.window_sql='SELECT seq,stop,departure FROM times WHERE trip=?'+predicate+' ORDER BY seq LIMIT ? OFFSET ?'

    def upstream(self,role,request):
        t=perf_counter_ns()
        raw={'csv_sha256':RAW,'feed_sha256':FEED}
        count=None
        if role=='A':
            created=not self.raw.is_file()
            if created:
                build_csv(self.feed,self.raw)
            artifact=raw
        else:
            created=not self.index.is_file()
            if created:
                count=build_index(self.raw,self.index)
            artifact={'source':raw,'index':INDEX}
        return {'artifact':artifact,'created':created,'build_rows':count,'stage_ns':perf_counter_ns()-t}

    def target(self,point,version,artifact):
        if artifact.get('index')!=INDEX:
            raise ValueError('index identity')
        if self.db is None:
            self.db=sqlite3.connect(self.index.resolve().as_uri()+'?mode=ro',uri=True)
            if self.db.execute('SELECT identity FROM metadata').fetchone()!=(INDEX,):
                raise ValueError('index metadata')
        t=perf_counter_ns()
        size,member=point['trip']['size'],point['trip']['member']
        trip=self.db.execute('SELECT trip FROM catalog WHERE size=? AND member=?',(size,member)).fetchone()[0] if point['input']['present'] else None
        offset,length=point['range']['offset'],point['range']['length']
        found=self.db.execute(self.window_sql,(trip,length,offset)).fetchall()
        payload=json.dumps(found,ensure_ascii=False,separators=(',',':')).encode()
        return {'label':'ALLOW' if len(found)==length else 'DENY','window':{'trip':trip,'rows':len(found),'sha256':hashlib.sha256(payload).hexdigest()},'query_ns':perf_counter_ns()-t}
