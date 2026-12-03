"""Transactional invalidation for the dependencies read by OUTCOMES_C81.stored.

Readers still reconstruct the requested result from its original evidence. SQL triggers
leave review items in the same transaction as a ledger edit, including external writers.
A restart independently reconstructs every stored result.
"""
import json
from KERNEL_C6D import dg, event, js, require, txn

PARENT_CONTROLLER='08286d60ff76710d2e186533574ab7c629af90e82f5fb6d18f15904fc160287b'
TABLE="CREATE TABLE r007_review(kind TEXT NOT NULL, item TEXT NOT NULL, PRIMARY KEY(kind,item)) WITHOUT ROWID"

def enqueue(kind, expr, condition='1'):
    return ("INSERT INTO r007_review(kind,item) SELECT '%s',%s WHERE %s "
            "ON CONFLICT(kind,item) DO NOTHING;" % (kind,expr,condition))

def historical(expr):
    return "EXISTS(SELECT 1 FROM c76_results WHERE request_id="+expr+")"

def schema_objects():
    items={'r007_review':TABLE}
    full=enqueue('full',"'*'")
    # Result sources with optional or list-valued relationships need invalidation even on INSERT.
    def affected(table,r):
        if table=='l_inbox':
            rid=r+'.id'
            return enqueue('request',rid,r+".state='DONE' OR "+historical(rid))
        if table=='c76_results':
            return enqueue('request',r+'.request_id')
        if table in ('l_outbox','c70_initial'):
            rid=r+('.request_id' if table=='l_outbox' else '.id')
            return enqueue('request',rid,historical(rid))
        if table=='l_decisions':
            return enqueue('post',r+'.body',r+".kind='POST_RESULT'")
        # OUTCOMES_C81.refusal reads both present and absent acknowledgments.
        rid='(SELECT request_id FROM l_outbox WHERE id='+r+'.id)'
        return enqueue('request',rid,historical(rid))

    def trigger(table,op,body,when=''):
        name='r007_'+table+'_'+op.lower()
        clause=(' WHEN '+when) if when else ''
        items[name]='CREATE TRIGGER '+name+' AFTER '+op+' ON '+table+clause+' BEGIN '+body+' END'

    keys={'l_inbox':'id','c76_results':'request_id','l_outbox':'id','c70_initial':'id',
          'l_decisions':'seq','receiver':'id','issues':'id','u_dispatch':'id','u_cancelled':'id',
          'c81_refusals':'id','events':'seq','paid':'id','c70_calls':'id'}
    for table,key in keys.items():
        if table in ('paid','c70_calls','events'):
            # A new unique receipt cannot have been referenced by a previously valid result.
            # Updating/deleting one is uncommon and calls for a conservative full audit.
            trigger(table,'UPDATE',full)
            trigger(table,'DELETE',full)
            if table=='events':
                trigger(table,'INSERT',enqueue('commit','CAST(NEW.seq AS TEXT)'),"NEW.op='76_RESULT_COMMITTED'")
        else:
            trigger(table,'INSERT',affected(table,'NEW'))
            trigger(table,'UPDATE',affected(table,'OLD')+affected(table,'NEW'))
            trigger(table,'DELETE',affected(table,'OLD')+(full if table=='c76_results' else ''))
        # REPLACE may delete the displaced row without a DELETE trigger on some SQLite settings.
        # A primary-key move may displace another row, too.
        unique=[key,'rowid']
        if table in ('c76_results','c81_refusals'):
            unique.append('event_seq')
        matches=' OR '.join(field+'=NEW.'+field for field in unique)
        collision='EXISTS(SELECT 1 FROM '+table+' WHERE '+matches+')'
        moved='OLD.'+key+' IS NOT NEW.'+key+' OR OLD.rowid IS NOT NEW.rowid'
        if 'event_seq' in unique:
            moved+=' OR OLD.event_seq IS NOT NEW.event_seq'
        for operation,condition in [('INSERT',collision),('UPDATE',moved)]:
            name='r007_'+table+('_collision' if operation=='INSERT' else '_move')
            items[name]='CREATE TRIGGER '+name+' BEFORE '+operation+' ON '+table+' WHEN '+condition+' BEGIN '+full+' END'
    return items

OBJECTS=schema_objects()

class ResultReview:
    def __init__(self,db,stored):
        self.db=db
        self.stored=stored
        self.schema_version=None

    def check_schema(self):
        actual=dict(self.db.execute("SELECT name,sql FROM sqlite_master WHERE name GLOB 'r007_*'"))
        require(actual==OBJECTS,'R007_REVIEW_SCHEMA')
        return self.db.execute('PRAGMA schema_version').fetchone()[0]

    def open(self,binding,pause):
        def boot():
            previous=self.db.execute('SELECT body,digest FROM c81_binding WHERE id=1').fetchone()
            upgraded=dict(binding)
            del upgraded['RESULT_REVIEW_R007.py']
            upgraded['CONTROLLER_C81.py']=PARENT_CONTROLLER
            legacy=previous is not None and previous['body']==js(upgraded) and previous['digest']==dg(upgraded)
            if previous and not legacy:
                require(previous['body']==js(binding) and previous['digest']==dg(binding),'81_RESTART_CODE')
            if not previous or legacy:
                for statement in OBJECTS.values():
                    self.db.execute(statement)
            version=self.check_schema()
            self.full_audit()
            if not previous:
                self.db.execute('INSERT INTO c81_binding VALUES(1,?,?)',(js(binding),dg(binding)))
                event(self.db,'JOINT','81_RECOVERY_BOUND',binding)
            elif legacy:
                event(self.db,'JOINT','R007_VERIFIED_UPGRADE',{'previous':upgraded,'current':binding})
                self.db.execute('UPDATE c81_binding SET body=?,digest=? WHERE id=1',(js(binding),dg(binding)))
                pause('R007_UPGRADE_BEFORE_COMMIT',{'results':self.db.execute('SELECT count(*) FROM c76_results').fetchone()[0]})
            return version
        self.schema_version=txn(self.db,boot)

    def full_audit(self):
        db=self.db
        bad=db.execute("""SELECT 1 FROM c76_results r LEFT JOIN l_inbox i ON i.id=r.request_id
                          WHERE i.id IS NULL OR i.state!='DONE' LIMIT 1""").fetchone()
        require(not bad,'R007_ORPHAN_OR_UNFINISHED_RESULT')
        bad=db.execute("""SELECT 1 FROM events e LEFT JOIN c76_results r ON r.event_seq=e.seq
                          WHERE e.op='76_RESULT_COMMITTED' AND r.request_id IS NULL LIMIT 1""").fetchone()
        require(not bad,'R007_ORPHAN_RESULT_EVENT')
        for row in db.execute('SELECT i.* FROM l_inbox i JOIN c76_results r ON r.request_id=i.id ORDER BY i.rowid'):
            self.stored(db,row)
        db.execute('DELETE FROM r007_review')
        db.execute("""INSERT INTO r007_review SELECT 'request',i.id FROM l_inbox i
                      WHERE i.state='DONE' AND NOT EXISTS(SELECT 1 FROM c76_results r WHERE r.request_id=i.id)""")

    def clear(self,kind,item):
        self.db.execute('DELETE FROM r007_review WHERE kind=? AND item=?',(kind,item))

    def ready(self):
        def review():
            db=self.db
            version=db.execute('PRAGMA schema_version').fetchone()[0]
            if version!=self.schema_version or db.execute("SELECT 1 FROM r007_review WHERE kind='full'").fetchone():
                self.check_schema()
                self.full_audit()
            else:
                # Deferred parsing keeps external SQLite writers independent of the JSON1 extension.
                for kind,item in db.execute("SELECT kind,item FROM r007_review WHERE kind IN ('post','commit')").fetchall():
                    if kind=='post':
                        try:
                            rid=json.loads(item)['id']
                        except (ValueError,TypeError,KeyError):
                            self.full_audit()
                            break
                        if isinstance(rid,str):
                            db.execute("INSERT INTO r007_review SELECT 'request',request_id FROM c76_results WHERE request_id=? ON CONFLICT DO NOTHING",(rid,))
                    else:
                        bound=db.execute("SELECT request_id FROM c76_results WHERE event_seq=?",(int(item),)).fetchone()
                        require(bound,'R007_ORPHAN_RESULT_EVENT')
                        db.execute("INSERT INTO r007_review VALUES('request',?) ON CONFLICT DO NOTHING",(bound[0],))
                    self.clear(kind,item)
            pending=[]
            # Use indexed lookups of changed keys. Order by original submission for a multi-request drain.
            rows=db.execute("""SELECT q.item,i.rowid AS arrival,i.state,r.event_seq
                               FROM r007_review q LEFT JOIN l_inbox i ON i.id=q.item
                               LEFT JOIN c76_results r ON r.request_id=q.item
                               WHERE q.kind='request' ORDER BY i.rowid""").fetchall()
            for rid,arrival,state,seq in rows:
                if seq is not None:
                    require(state=='DONE','R007_ORPHAN_OR_UNFINISHED_RESULT')
                    row=db.execute('SELECT * FROM l_inbox WHERE id=?',(rid,)).fetchone()
                    self.stored(db,row)
                elif state=='DONE':
                    pending.append(rid)
                    continue
                self.clear('request',rid)
            return version,pending
        version,pending=txn(self.db,review)
        self.schema_version=version
        return pending
