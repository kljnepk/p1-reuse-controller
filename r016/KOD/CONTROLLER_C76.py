"""C74 causal behavior plus an explicit, durable result contract.
No compensation, prevention of historical errors or cost reduction is claimed.
"""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C74 import Controller as Parent
from OUTCOMES_C76 import schema,build,stored
from KERNEL_C6D import require,js,dg,sha,event,txn
from RUNTIME_C6L import get
from RUNTIME_C71 import clarify

class Controller(Parent):
    def __init__(self,code,work,fault=None):
        super().__init__(code,work,fault)
        try:
            schema(self.c);binding={n:sha((self.code/n).read_bytes()) for n in ('CONTROLLER_C76.py','OUTCOMES_C76.py')}
            old=self.c.execute('SELECT * FROM c76_binding WHERE id=1').fetchone()
            if old:require(old['body']==js(binding) and old['digest']==dg(binding),'76_RESTART_CODE')
            else:
                txn(self.c,lambda:(self.c.execute('INSERT INTO c76_binding VALUES(1,?,?)',(js(binding),dg(binding))),event(self.c,'JOINT','76_RESULT_CONTRACT_BOUND',binding)))
            self.c.execute('INSERT INTO c76_boots VALUES(?,?,?)',(os.getpid(),'OPEN',binding['CONTROLLER_C76.py']))
        except BaseException:
            self.guard_active=False;sys.setprofile(None);self.k.close();self.owner.close();raise
    def close(self):
        self.c.execute("UPDATE c76_boots SET state='CLOSED' WHERE pid=?",(os.getpid(),));super().close()
    def finalize_results(self):
        for row in self.c.execute("SELECT * FROM l_inbox WHERE state='DONE' ORDER BY rowid").fetchall():
            if self.c.execute('SELECT 1 FROM c76_results WHERE request_id=?',(row['id'],)).fetchone():stored(self.c,row);continue
            body=build(self.c,row)
            self.pause('RESULT_BEFORE_DURABLE',{'request_id':row['id'],'result_status':body['status']})
            def commit():
                seq=event(self.c,'JOINT','76_RESULT_COMMITTED',{'request_id':row['id'],'result_sha':dg(body),'status':body['status']})
                self.c.execute('INSERT INTO c76_results VALUES(?,?,?,?)',(row['id'],js(body),dg(body),seq))
            txn(self.c,commit)
            self.pause('RESULT_DURABLE',{'request_id':row['id'],'result_status':body['status']})
        require(self.c.execute('SELECT count(*) FROM c76_results').fetchone()[0]==self.c.execute("SELECT count(*) FROM l_inbox WHERE state='DONE'").fetchone()[0],'76_EXACT_COMPLETION_SET')
    def result(self,ident):
        row=self.c.execute('SELECT * FROM l_inbox WHERE id=?',(ident,)).fetchone();require(row is not None,'76_UNKNOWN_REQUEST')
        return stored(self.c,row)
    def drain(self,max_steps=2000):
        # The C71/C74 scheduling order is retained verbatim until the idle gate.
        self.init()
        for _ in range(max_steps):
            sending=self.c.execute("SELECT * FROM l_outbox WHERE state='SENDING' ORDER BY rowid LIMIT 1").fetchone()
            if sending:self.send_outbox(sending);continue
            observed=self.c.execute("SELECT v.* FROM v_disputes v JOIN l_inbox i ON i.id=v.request_id WHERE v.state='PLANNED' AND i.state='DONE' ORDER BY v.rowid LIMIT 1").fetchone()
            if observed:
                job=clarify(self.c,observed['request_id'],observed['paid_id'],self.sc);self.pause('CLARIFICATION_DURABLE',{'job':job});continue
            if get(self.c,'mode')=='REPAIR':self.repair_step();continue
            for states in [('POST',),('NEW','READY'),('FALLBACK',)]:
                row=self.c.execute('SELECT * FROM l_inbox WHERE state IN ('+','.join('?' for _ in states)+') ORDER BY rowid LIMIT 1',states).fetchone()
                if row:self.request_step(row);break
            else:
                out=self.c.execute("SELECT * FROM l_outbox WHERE state='INTENT' ORDER BY rowid LIMIT 1").fetchone()
                if out:self.pause('BATCH_READY',{'pending':self.c.execute("SELECT count(*) FROM l_outbox WHERE state='INTENT'").fetchone()[0]});self.send_outbox(out);continue
                require(not self.c.execute("SELECT 1 FROM l_inbox WHERE state NOT IN ('DONE','REJECTED')").fetchone(),'76_UNFINISHED_REQUEST')
                self.finalize_results()
                print(js({'status':'C76_IDLE_RESULTS_DURABLE','revision':get(self.c,'revision'),'mode':get(self.c,'mode')}),flush=True);return
        require(False,'76_STEP_BUDGET')

def main():
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');p.add_argument('--result');a=p.parse_args();c=Controller(a.code,a.work,a.fault)
    try:
        c.drain()
        if a.result:print('C76_RESULT='+js(c.result(a.result)),flush=True)
    finally:c.close()
if __name__=='__main__':main()
