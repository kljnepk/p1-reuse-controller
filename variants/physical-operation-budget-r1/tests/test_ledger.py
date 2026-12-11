"""Checks of the admission ledger, including concurrent processes and abrupt exit."""
import concurrent.futures
import multiprocessing
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
CODE = Path(os.environ['P1_BUDGET_TEST_CODE']).resolve()
sys.path.insert(0, str(CODE))
from P1_BUDGET_LEDGER import initialize, reserve, report, BudgetExhausted, ROLES

def admit(args):
    p,run,i=args
    try:
        reserve(p,run,ROLES[i%3],'scope',str(i),'a'*64)
    except BudgetExhausted:
        return False
    return True

def expect_error(fn,kind):
    try:fn()
    except kind:return
    raise AssertionError('Expected refusal')

def main():
    with tempfile.TemporaryDirectory() as d:
        d=Path(d);run=d/'run';p=d/'concurrent.sqlite';initialize(p,run,7)
        with concurrent.futures.ProcessPoolExecutor(max_workers=6,mp_context=multiprocessing.get_context("spawn")) as pool:
            r=list(pool.map(admit,[(str(p),str(run),i) for i in range(24)]))
        assert sum(r)==7 and report(p,run)['charged']==7
        expect_error(lambda:initialize(p,run,100),FileExistsError)
        expect_error(lambda:reserve(p,d/'wrong','A','scope','id','a'*64),ValueError)
        q=d/'crash.sqlite';initialize(q,run,2)
        code="import os,sys;sys.path.insert(0,sys.argv[1]);from P1_BUDGET_LEDGER import reserve;reserve(sys.argv[2],sys.argv[3],'A','s','repeat','b'*64);os._exit(79)"
        proc=subprocess.run([sys.executable,'-I','-B','-c',code,str(CODE),str(q),str(run)])
        assert proc.returncode==79 and report(q,run)['charged']==1
        reserve(q,run,'A','s','repeat','b'*64)
        expect_error(lambda:reserve(q,run,'A','s','repeat','b'*64),BudgetExhausted)
        assert report(q,run)['charged']==2 and report(q,run)['integrity']=='ok'
        z=d/'zero.sqlite';initialize(z,run,0)
        expect_error(lambda:reserve(z,run,'B','s','id','c'*64),BudgetExhausted)
        assert report(z,run)['charged']==0
        print(json.dumps({'concurrency':{'attempts':24,'admitted':7,'refused':17},'crash_after_reservation':{'exit':79,'charge_persisted':True,'retry_charged':True,'limit_enforced':True},'zero_cap':'PASS','wrong_binding':'PASS','reset_refused':'PASS'},sort_keys=True,indent=2))
if __name__=='__main__':main()
