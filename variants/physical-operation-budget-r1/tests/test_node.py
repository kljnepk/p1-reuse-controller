"""Direct test of actual R014 Node.origin, separate from HTTP integration tests."""
import argparse,copy,json,sqlite3,sys,tempfile
from contextlib import closing
from pathlib import Path

def main():
    p=argparse.ArgumentParser();p.add_argument('engine',type=Path);p.add_argument('reference_run',type=Path);a=p.parse_args()
    sys.path.insert(0,str((a.engine/'runtime/r016/KOD').resolve()))
    from SERVICE_R014 import Node
    from P1_BUDGET_LEDGER import initialize,report,BudgetExhausted
    def source(role):
        cfg=json.loads((a.reference_run/'PRIVATE'/f'{role}.json').read_text())
        with closing(sqlite3.connect(a.reference_run/f'LIVE_{role}/PHYSICAL.sqlite')) as db:
            scope,raw=db.execute('SELECT scope,request FROM origins ORDER BY seq LIMIT 1').fetchone()
        return cfg,scope,json.loads(raw)
    def transact(node,scope,request):
        node.c.execute('BEGIN IMMEDIATE')
        try:
            out=node.origin(scope,request);node.c.commit();return out
        except BaseException:
            node.c.rollback();raise
    def expect(fn,kind):
        try:fn()
        except kind:return
        raise AssertionError('Expected refusal')
    with tempfile.TemporaryDirectory() as d:
        d=Path(d);(d/'PRIVATE').mkdir();ledger=d/'PRIVATE/P1-BUDGET.sqlite';initialize(ledger,d,2)
        (d/'LIVE_A').mkdir();(d/'LIVE_B').mkdir()
        ca,sa,ra=source('A');cb,sb,rb=source('B');na=Node(d/'LIVE_A',ca);nb=Node(d/'LIVE_B',cb)
        try:
            receipt=transact(na,sa,ra);assert report(ledger,d)['charged']==1
            assert transact(na,sa,ra)==receipt and report(ledger,d)['charged']==1
            changed=copy.deepcopy(ra);changed['mode']='CONFLICT';expect(lambda:transact(na,sa,changed),AssertionError)
            assert report(ledger,d)['charged']==1
            broken=copy.deepcopy(rb);broken['prior_prepared']={}
            expect(lambda:transact(nb,sb,broken),AssertionError)
            assert report(ledger,d)['charged']==2 and nb.c.execute('SELECT count(*) FROM origins').fetchone()[0]==0
            assert transact(na,sa,ra)==receipt and report(ledger,d)['charged']==2
            expect(lambda:transact(nb,sb,rb),BudgetExhausted)
            assert report(ledger,d)['charged']==2 and report(ledger,d)['integrity']=='ok'
            print(json.dumps({'identical_receipt_replay':'PASS','changed_request_same_identifier_refused':'PASS','charge_survives_service_rollback':'PASS','replay_at_cap':'PASS','new_request_at_cap_refused':'PASS','charges':2,'committed_origins':1},indent=2,sort_keys=True))
        finally:na.c.close();nb.c.close()
if __name__=='__main__':main()
