"""A durable scoped cache with normalization, local invalidation and independently paid physical samples."""
import argparse
from contextlib import closing,contextmanager
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

class Client:
    def __init__(self,work,method):
        self.work=work;self.method=method
        self.cfg=json.loads((work/'PUBLIC_CONTRACT.json').read_text())
        self.catalog=Catalog(Schema(self.cfg['schema']))
        self.ready={r:json.loads((work/('LIVE_'+r)/'READY.json').read_text()) for r in ('A','B','TARGET')}
        self.base=work/'klasy_cache';self.base.mkdir(exist_ok=True)
        self.header=dg(dict(config=self.cfg,method=method,target_epoch=self.ready['TARGET']['epoch']))
        with closing(sqlite3.connect(self.base/'requests.sqlite')) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS route(id TEXT PRIMARY KEY,scope TEXT,coord TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY,digest TEXT)')
            db.execute('INSERT OR IGNORE INTO binding VALUES(1,?)',(self.header,))
            require(db.execute('SELECT digest FROM binding WHERE id=1').fetchone()[0]==self.header,'R015_CACHE_BINDING')

    @contextmanager
    def store(self,scope):
        here=self.base/scope;here.mkdir(exist_ok=True)
        with (here/'owner.lock').open('a+b') as handle:
            fcntl.flock(handle,fcntl.LOCK_EX)
            with closing(sqlite3.connect(here/'cache.sqlite',timeout=30)) as db:
                db.row_factory=sqlite3.Row
                db.executescript('''
                    CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY, mode TEXT, ordinal INTEGER, revision INTEGER);
                    CREATE TABLE IF NOT EXISTS entry(key TEXT PRIMARY KEY, paid_id TEXT NOT NULL);
                    CREATE TABLE IF NOT EXISTS observed(id TEXT PRIMARY KEY, coord TEXT, receipt TEXT);
                    CREATE TABLE IF NOT EXISTS result(id TEXT PRIMARY KEY, coord TEXT, body TEXT);
                    CREATE TABLE IF NOT EXISTS changes(id TEXT PRIMARY KEY, old_revision INTEGER, changed_to INTEGER);
                    INSERT OR IGNORE INTO state VALUES(1,'normalized',0,1);
                ''')
                with db:
                    yield db

    def paid(self,db,ident,q,mode):
        row=db.execute('SELECT coord,receipt FROM observed WHERE id=?',(ident,)).fetchone()
        if row:
            require(row['coord']==js(q),'R015_PAID_ID');return json.loads(row['receipt'])
        body=dict(id=ident,coord=q,mode=mode)
        a=call(self.ready['A'],'/origin',dict(body,id=ident+'/A'))
        b=call(self.ready['B'],'/origin',dict(body,id=ident+'/B',prior_prepared=a['prepared']))
        req=dict(body,upstream={'A':a,'B':b},prepared={**a['prepared'],**b['prepared']})
        rec=call(self.ready['TARGET'],'/origin',req)
        require(rec['coord']==q and rec['class_id']==self.catalog.owner(q) and rec['id']==ident and
                rec['epoch']==self.ready['TARGET']['epoch'],'R015_CLASSIC_OBSERVATION')
        receipt_value(rec)
        db.execute('INSERT INTO observed VALUES(?,?,?)',(ident,js(q),js(rec)))
        return rec

    @staticmethod
    def key(q,mode):
        if mode=='exact':
            return js(q)
        number=dict(q['number']);number.pop('zeros')
        return js(dict(q,number=number))

    def put(self,db,q,mode,rec):
        db.execute('INSERT OR REPLACE INTO entry VALUES(?,?)',(self.key(q,mode),rec['id']))

    def init(self):
        for scope,points in self.cfg['sources'].items():
            with self.store(scope) as db:
                for name,mode,suffix in [('e1','ORIGINAL_E1',''),('seed_negative','INITIAL_NEGATIVE','/NEGATIVE')]:
                    key=self.catalog.rule['source_id']+suffix
                    already=db.execute('SELECT 1 FROM observed WHERE id=?',(key,)).fetchone()
                    r=self.paid(db,key,points[name],mode)
                    if not already and name=='e1' and self.method!='DIRECT':
                        self.put(db,points[name],'normalized',r)

    def deliver(self,ident,q,rec):
        v=receipt_value(rec)
        body=dict(id='cache/'+ident,coord=q,lease=rec['lease'],value_source=rec['id'],source_digest=dg(rec),
                  client_value=v,value_sha256=dg(v))
        ack=call(self.ready['TARGET'],'/cache-commit',body)
        require(all(ack[k]==body[k] for k in ('id','coord','client_value','value_sha256','value_source','source_digest')) and
                ack['class_id']==self.catalog.owner(q) and ack['status']=='COMMITTED','R015_CACHE_ACK')
        return dict(kind='CACHE',id=ack['id'],delivered=v,source=rec['id'])

    def submit(self,ident,q,pause=False):
        scope=self.catalog.owner(q)
        with closing(sqlite3.connect(self.base/'requests.sqlite',timeout=30)) as mailbox,mailbox:
            mailbox.execute('INSERT OR IGNORE INTO route VALUES(?,?,?)',(ident,scope,js(q)))
            require(mailbox.execute('SELECT scope,coord FROM route WHERE id=?',(ident,)).fetchone()==(scope,js(q)),'R015_CACHE_ROUTE')
        with self.store(scope) as db:
            previous=db.execute('SELECT coord,body FROM result WHERE id=?',(ident,)).fetchone()
            if previous:
                require(previous['coord']==js(q),'R015_CLASSIC_RETRY')
                return json.loads(previous['body'])
            mode,n,rev=db.execute('SELECT mode,ordinal,revision FROM state').fetchone()
            eligible=g1_ok(q,self.catalog.schema.g1) and self.method!='DIRECT'
            entry=db.execute('SELECT o.receipt FROM entry e JOIN observed o ON e.paid_id=o.id WHERE e.key=?',
                             (self.key(q,mode),)).fetchone() if eligible else None
            effects=[];observed=None;selected=None;changed=False
            if not entry:
                observed=self.paid(db,ident+'/READ',q,'R015_CLASSIC_READ')
                value=receipt_value(observed)
                if eligible:
                    self.put(db,q,mode,observed)
            else:
                anchor=json.loads(entry[0]);value=receipt_value(anchor)
                known=self.method=='CACHE_fresh_seen' and db.execute('SELECT 1 FROM observed WHERE coord=? LIMIT 1',(js(q),)).fetchone() is not None
                if not known:
                    n+=1
                    db.execute('UPDATE state SET ordinal=? WHERE id=1',(n,))
                selected=known or self.method=='CACHE_before' or (n-1)%self.catalog.rule['audit_every']==0
                if self.method!='CACHE_before' and not known:
                    effects.append(self.deliver(ident,q,anchor))
                if selected:
                    observed=self.paid(db,ident+'/CHECK',q,'R015_CLASSIC_CHECK')
                    if receipt_value(observed)!=value:
                        changed=True
                        db.execute('DELETE FROM entry')
                        db.execute("UPDATE state SET mode='exact',ordinal=0,revision=? WHERE id=1",(rev+1,))
                        db.execute('INSERT INTO changes VALUES(?,?,?)',(ident,rev,rev+1))
                        self.put(db,q,'exact',observed)
                    value=receipt_value(observed)
            reply=dict(request_id=ident,class_id=scope,coord=q,client_value=value,effects=effects,changed=changed,
                       selected=selected,paid_id=observed['id'] if observed else None,cache_mode=mode,revision=rev,
                       candidate_source=json.loads(entry[0])['id'] if entry else None,cache_hit=bool(entry))
            db.execute('INSERT INTO result VALUES(?,?,?)',(ident,js(q),js(reply)))
            db.commit()
            if pause and changed:
                path=self.base/scope/'PAUSED.json';tmp=path.with_suffix('.tmp')
                tmp.write_text(js({'pid':os.getpid(),'id':ident,'revoked':rev}));tmp.replace(path)
                while True:
                    time.sleep(.1)
            return reply

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',type=Path,required=True);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--method',choices=['CACHE_post3','CACHE_before','CACHE_fresh_seen','DIRECT'],required=True)
    p.add_argument('--submit');p.add_argument('--coord');p.add_argument('--pause',action='store_true')
    a=p.parse_args()
    sys.path.insert(0,str(a.code))
    from KERNEL_C6D import dg,js,require
    from SCHEMA_C70 import Schema
    from RELATIONS_C6Z import g1_ok
    from LOCAL_CLASSES_R014 import Catalog
    from RUNTIME_C71 import call
    from VALUE_R013 import receipt_value
    client=Client(a.work,a.method)
    if a.submit:
        print('R015_RESULT='+js(client.submit(a.submit,json.loads(a.coord),a.pause)),flush=True)
    else:
        client.init()
