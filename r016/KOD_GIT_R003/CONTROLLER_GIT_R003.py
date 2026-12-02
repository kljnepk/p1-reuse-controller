"""C81 with an explicit exact-tag publication contract for acknowledged Git work."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C81 import Controller as C81
from GIT_RESULT_R003 import candidates, stored_result
from KERNEL_C6D import dg, event, js, require, sha, txn
from OUTCOMES_C81 import build, stored
from RUNTIME_C71 import call


class Controller(C81):
    def __init__(self,code,work,fault=None):
        super().__init__(code,work,fault)
        try:
            self.c.executescript('''
                CREATE INDEX IF NOT EXISTS r003_event_lookup ON events(domain,op,payload);
                CREATE INDEX IF NOT EXISTS r003_paid_point ON paid(domain,coord);
                CREATE TABLE IF NOT EXISTS r003_profile(id INTEGER PRIMARY KEY, binding TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS r003_options(request_id TEXT PRIMARY KEY,coord TEXT NOT NULL,
                    accept_exact_tag INTEGER NOT NULL CHECK(accept_exact_tag IN (0,1)));
                CREATE TRIGGER IF NOT EXISTS r003_option_no_update BEFORE UPDATE ON r003_options
                    BEGIN SELECT RAISE(ABORT,'R003_IMMUTABLE_REQUEST'); END;
                CREATE TRIGGER IF NOT EXISTS r003_option_no_delete BEFORE DELETE ON r003_options
                    BEGIN SELECT RAISE(ABORT,'R003_IMMUTABLE_REQUEST'); END;
                CREATE TABLE IF NOT EXISTS r003_named_results(request_id TEXT PRIMARY KEY,body TEXT NOT NULL,
                    digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
                CREATE TRIGGER IF NOT EXISTS r003_no_update BEFORE UPDATE ON r003_named_results
                    BEGIN SELECT RAISE(ABORT,'R003_IMMUTABLE'); END;
                CREATE TRIGGER IF NOT EXISTS r003_no_delete BEFORE DELETE ON r003_named_results
                    BEGIN SELECT RAISE(ABORT,'R003_IMMUTABLE'); END;''')
            binding=js({n:sha((self.code/n).read_bytes()) for n in
                        ('CONTROLLER_GIT_R003.py','GIT_RESULT_R003.py','CI_GIT_STAGES.py','SERVICE_C71.py')})
            self.c.execute('INSERT OR IGNORE INTO r003_profile VALUES(1,?)',(binding,))
            require(self.c.execute('select binding from r003_profile where id=1').fetchone()[0]==binding,
                    'R003_RESTART_BINDING')
        except BaseException:
            self.close()
            raise

    def request_step(self,row):
        if row['state']!='POST':
            return super().request_step(row)
        # A resumed ordinary POST always finishes in its original physical protocol.
        pid=row['id']+':POST'
        if self.c.execute('select 1 from blind_monitor where ticket=?',(row['id']+':POST_MONITOR',)).fetchone():
            return super().request_step(row)
        proposal=candidates(self.c,row)
        if proposal is None:
            return super().request_step(row)
        cert=self.c.execute('select status from certificates where id=?',(proposal['certificate'],)).fetchone()
        if cert[0]!='ACTIVE':
            return super().request_step(row)
        self.pause('R003_BEFORE_STATUS',{'id':row['id']})
        live={r:call(self.j.ready[r],'/status',{}) for r in ('A','B','TARGET')}
        if live!=proposal['context']:
            return super().request_step(row)
        def commit():
            require(not self.c.execute('select 1 from paid where id=?',(pid,)).fetchone(),'R003_POST_EXISTS')
            seq=event(self.c,'JOINT','R003_NAMED_RESULT',{'id':row['id'],'sha256':dg(proposal),'context_checked':live})
            self.c.execute('insert into r003_named_results values(?,?,?,?)',(row['id'],js(proposal),dg(proposal),seq))
            self.pause('R003_UNCOMMITTED',{'id':row['id']})
            self.c.execute("update l_inbox set state='DONE',result=? where id=? and state='POST'",
                           (js({'mode':'R003_EXACT_TAG_REUSE','label':'ALLOW','effect_id':proposal['effect_id']}),row['id']))
        txn(self.c,commit)
        self.pause('R003_DURABLE',{'id':row['id']})

    def result(self,ident):
        row=self.c.execute('select * from l_inbox where id=?',(ident,)).fetchone()
        require(row is not None,'R003_UNKNOWN_REQUEST')
        body=stored_result(self.c,row)
        return body if body is not None else stored(self.c,row)

    def finalize_results(self):
        for row in self.c.execute("select * from l_inbox where state='DONE' order by rowid").fetchall():
            if stored_result(self.c,row) is not None:
                require(not self.c.execute('select 1 from c76_results where request_id=?',(row['id'],)).fetchone(),
                        'R003_TWO_RESULTS')
                continue
            if self.c.execute('select 1 from c76_results where request_id=?',(row['id'],)).fetchone():
                stored(self.c,row)
                continue
            body=build(self.c,row)
            self.pause('RESULT_BEFORE_DURABLE',{'request_id':row['id'],'result_status':body['status']})
            def commit():
                seq=event(self.c,'JOINT','76_RESULT_COMMITTED',
                          {'request_id':row['id'],'result_sha':dg(body),'status':body['status']})
                self.c.execute('insert into c76_results values(?,?,?,?)',(row['id'],js(body),dg(body),seq))
            txn(self.c,commit)
            self.pause('RESULT_DURABLE',{'request_id':row['id'],'result_status':body['status']})
        count=self.c.execute('select (select count(*) from c76_results)+(select count(*) from r003_named_results)').fetchone()[0]
        require(count==self.c.execute("select count(*) from l_inbox where state='DONE'").fetchone()[0],'R003_COMPLETION')


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--code',required=True)
    cli.add_argument('--work',required=True)
    cli.add_argument('--result')
    cli.add_argument('--fault')
    args=cli.parse_args()
    controller=Controller(args.code,args.work,args.fault)
    try:
        controller.drain()
        if args.result:
            print(js(controller.result(args.result)))
    finally:
        controller.close()
