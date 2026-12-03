"""Online, domain-aware threshold comparator, restricted to already returned binary labels."""
from contextlib import closing
import json
import sqlite3
from protokol import canonical, check


class AvailableStops:
    def __init__(self):
        self.trips = {}

    def bounds(self, q):
        key = (q['trip']['size'],q['trip']['member'])
        return self.trips.setdefault(key,set(range(key[0]+1)))

    @staticmethod
    def label(n,q):
        return 'ALLOW' if q['input']['present'] and q['range']['offset']+q['range']['length']<=n else 'DENY'

    def observe(self,q,label):
        possible = self.bounds(q)
        possible.intersection_update([n for n in possible if self.label(n,q)==label])

    def predict(self,q):
        possible = self.bounds(q)
        votes = {self.label(n,q) for n in possible}
        return (next(iter(votes)) if len(votes)==1 else None),sorted(possible)


def requests(work,items):
    model = AvailableStops()
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        original = json.loads(db.execute('SELECT body FROM c70_original').fetchone()[0])
        model.observe(original['coord'],original['label'])
    with closing(sqlite3.connect(work/'client.sqlite')) as sink, closing(sqlite3.connect(work/'PROG.sqlite')) as db:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE forecasts(id TEXT PRIMARY KEY,prior_count INTEGER,forecast TEXT,capacities TEXT)')
        for i,(rid,q) in enumerate(items):
            check(sink.execute('SELECT count(*) FROM delivered').fetchone()[0]==i,'forecast chronology')
            forecast, capacities = model.predict(q)
            with db:
                db.execute('INSERT INTO forecasts VALUES(?,?,?,?)',(rid,i,forecast,canonical(capacities)))
            yield rid,q
            row = json.loads(sink.execute('SELECT body FROM delivered WHERE id=?',(rid,)).fetchone()[0])
            check(row['q']==q,'previous public observation')
            model.observe(q,row['label'])
