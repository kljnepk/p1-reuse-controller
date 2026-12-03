"""The text of this class is embedded in the physical service and covered by its pin."""
class TransferRouter:
    def __init__(self, snapshot):
        self.db = sqlite3.connect(':memory:')
        self.db.execute('CREATE TABLE rides(day INTEGER, leg INTEGER, dep INTEGER, arr INTEGER)')
        for version, day in enumerate(snapshot['dates'], 1):
            for leg, name in enumerate(('first', 'second'), 1):
                self.db.executemany('INSERT INTO rides VALUES(?,?,?,?)',
                                    [(version, leg, dep, arr) for dep, arr in day[name]])
        self.clock = snapshot['clock_anchor']
        self.deadline = snapshot['deadline']

    def decide(self, q, version):
        if q['journey']['changes'] < 1:
            return 'DENY'
        ready = self.clock + q['passenger']['ready'] + q['access']['minutes']
        row = self.db.execute("""
            SELECT 1 FROM rides AS a JOIN rides AS b ON a.day=b.day
             WHERE a.day=? AND a.leg=1 AND b.leg=2 AND a.dep>=?
               AND b.dep >= a.arr+? AND b.arr<=?
             LIMIT 1
        """, (version, ready, q['transfer']['minutes'], self.deadline)).fetchone()
        return 'ALLOW' if row else 'DENY'
