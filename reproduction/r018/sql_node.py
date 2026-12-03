"""Private query generator for the SQL integration test. No rule is sent to the controller."""
import sqlite3

class SqlStages:
    def __init__(self, config):
        self.layout=config['layout']
        self.db=sqlite3.connect(':memory:')
        option,=[s for (s,) in self.db.execute('PRAGMA compile_options') if s.startswith('MAX_COMPOUND_SELECT=')]
        self.maximum=int(option.split('=')[1])
        if not 10<=self.maximum<=2000:
            raise ValueError('Unsupported SQLite build')
    def upstream(self,role,request):
        shared={'fixture':'sqlite-union'}
        return {'artifact': shared if role=='A' else {'source':shared}}
    def target(self,p,version,artifact):
        if artifact!={'source':{'fixture':'sqlite-union'}}:raise ValueError('wrong input')
        g=p['generator']; power=p['session']['quota']
        if p['client']['enabled']:
            terms=['SELECT 0']*(self.maximum-power)
            terms+=['SELECT 1']*g['left']
            for _ in range(g['right']):
                terms += ['SELECT 2'] if self.layout=='simple' else ['SELECT 2','SELECT 3']
            query=(' UNION ALL ' if g['format']!=2 else '\nUNION ALL\n').join(terms)
        else:
            query='SELECT'
        try:
            self.db.execute(query).fetchall()
        except sqlite3.OperationalError as err:
            allowed={'too many terms in compound SELECT','incomplete input'}
            if str(err) not in allowed:raise
            return {'label':'DENY'}
        return {'label':'ALLOW'}
