"""Negative, durability and concurrency checks for R002 grants."""
import concurrent.futures
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
CODE = Path(os.environ['P1_BUDGET_TEST_CODE']).resolve()
sys.path.insert(0, str(CODE))
from P1_BUDGET_LEDGER import initialize,grant,reserve,report,BudgetExhausted,ROLES
from P1_BUDGET_SESSION import budget_error,validate_plan

def fail(fn,kind):
    try:fn()
    except kind:return
    raise AssertionError('Expected refusal '+kind.__name__)

def admit(args):
    p,run,i=args
    try:reserve(p,run,ROLES[i%3],'scope',str(i),'a'*64)
    except BudgetExhausted:return False
    return True

def extend(args):
    p,run,i=args
    try:grant(p,run,'competitor-'+str(i),8,12+i)
    except ValueError as exc:
        if str(exc)!='P1_BUDGET_STALE_GRANT':raise
        return False
    return True

def main():
    with tempfile.TemporaryDirectory() as td:
        d=Path(td);run=d/'run';p=d/'finite.sqlite'
        initialize(p,run,0)
        fail(lambda:reserve(p,run,'A','s','x','a'*64),BudgetExhausted)
        g=grant(p,run,'first',0,3)
        assert grant(p,run,'first',0,3)==g
        fail(lambda:grant(p,run,'first',0,4),ValueError)
        fail(lambda:grant(p,run,'stale',0,4),ValueError)
        fail(lambda:grant(p,run,'decrease',3,2),ValueError)
        fail(lambda:grant(p,run,'same',3,3),ValueError)
        fail(lambda:grant(p,run,'bool',3,True),ValueError)
        fail(lambda:grant(p,d/'wrong','foreign',3,4),ValueError)
        for i in range(3):reserve(p,run,'A','s',str(i),'a'*64)
        fail(lambda:reserve(p,run,'B','s','x','a'*64),BudgetExhausted)
        # Separate process commits a grant then exits abruptly.
        script="import os,sys;sys.path.insert(0,sys.argv[1]);from P1_BUDGET_LEDGER import grant;grant(sys.argv[2],sys.argv[3],'durable',3,8);os._exit(79)"
        proc=subprocess.run([sys.executable,'-I','-B','-S','-c',script,str(CODE),str(p),str(run)])
        assert proc.returncode==79 and report(p,run)['cap']==8 and report(p,run)['charged']==3
        assert grant(p,run,'first',0,3)==g
        with concurrent.futures.ProcessPoolExecutor(max_workers=4,mp_context=multiprocessing.get_context('spawn')) as pool:
            outcomes=list(pool.map(admit,[(str(p),str(run),i+10) for i in range(20)]))
            assert sum(outcomes)==5 and report(p,run)['charged']==8
            grants=list(pool.map(extend,[(str(p),str(run),i) for i in range(4)]))
            assert sum(grants)==1
            ceiling=report(p,run)['cap']
            outcomes2=list(pool.map(admit,[(str(p),str(run),i+100) for i in range(20)]))
            assert sum(outcomes2)==ceiling-8 and report(p,run)['charged']==ceiling
        with sqlite3.connect(p) as db:
            fail(lambda:db.execute("UPDATE grants SET new_cap=100 WHERE grant_id='first'"),sqlite3.IntegrityError)
            fail(lambda:db.execute("DELETE FROM grants WHERE grant_id='first'"),sqlite3.IntegrityError)
            assert db.execute('SELECT count(*) FROM grants').fetchone()[0]==3
        u=d/'unlimited.sqlite';initialize(u,run,None)
        fail(lambda:grant(u,run,'not-finite',0,1),ValueError)
        for plan in ([],[0,0],[4,2],[True],[0,None],[-1],[2**63]):
            fail(lambda:validate_plan(plan),ValueError)
        assert validate_plan([0,4,12])==[0,4,12]
        from P1_BUDGET_PROTOCOL import PhysicalBudgetStop
        assert budget_error(PhysicalBudgetStop())
        assert not budget_error(RuntimeError("P1_PHYSICAL_BUDGET_EXHAUSTED"))
        assert not budget_error(RuntimeError("unrelated failure"))
        assert not budget_error(ValueError("P1_PHYSICAL_BUDGET_EXHAUSTED"))
        print(json.dumps({'status':'PASS','first_grant_idempotent':True,'conflicting_grant_refused':True,'stale_decreasing_equal_invalid_foreign_refused':True,
           'durable_grant_after_exit_79':True,'prior_charges_preserved':3,'concurrent_new_admissions_first':5,
           'concurrent_competing_grants_admitted':1,'concurrent_competing_grants_refused':3,
           'final_cap':ceiling,'final_charges':report(p,run)['charged'],'grant_update_delete_refused':True,
           'unlimited_change_refused':True,'invalid_plans_refused':7,'diagnostic_normalization_checks':4},sort_keys=True,indent=2))
if __name__=='__main__':main()
