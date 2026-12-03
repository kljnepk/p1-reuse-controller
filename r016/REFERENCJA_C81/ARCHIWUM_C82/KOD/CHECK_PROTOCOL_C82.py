"""Untimed negative controls for the new measurement adapter, not C81 retests."""
import copy,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from EXPERIMENT_C82 import Episode,read,write,corpus,http,js

def count(ep,role,table):
    with sqlite3.connect(ep.folder/role/'SERVICE.sqlite') as c:
        return c.execute('SELECT COUNT(*) FROM '+table).fetchone()[0]

def main(work):
    code=Path(__file__).resolve().parent;work=Path(work).resolve();work.mkdir(parents=True,exist_ok=False)
    fixture=read(code/'FIXTURE_C82.json');inputs=corpus(work/'INPUTS',128,112233);checks=[]
    ep=Episode(work/'CP2',code,fixture,inputs)
    def item(i,name):
        q=copy.deepcopy(fixture['queries'][i]);q['id']=name;return q
    try:
        ep.observe(item(0,'reference'),'CP2',0)
        ep.observe(item(1,'counterexample'),'CP2',1)
        before=count(ep,'TARGET','origins')
        for name,mutate,expected in [
            ('BAD_PREPARED',lambda b:b['prepared'].update({next(iter(b['prepared'])):999999}), '82_DUAL_STATE_COHERENCE'),
            ('BAD_CHECKPOINT_DIGEST',lambda b:b['checkpoint'].update(digest='0'*64),'82_CHECKPOINT_IDENTITY'),
            ('BAD_PATCH',lambda b:b.update(patch={}), '82_REPLAY_PATCH')]:
            try:ep.observe(item(2,name),'CP2',2,mutate)
            except AssertionError as err:assert expected in str(err),str(err)
            else:raise AssertionError(name+' accepted')
            assert count(ep,'TARGET','origins')==before
            checks.append(name+'_REFUSED_NO_EFFECT')
        ep.observe(item(2,'GOOD_RETRY'),'CP2',2)
        request=json.loads(ep.c.execute('SELECT request FROM observations WHERE id=?',('GOOD_RETRY',)).fetchone()[0]);request['id']='STALE_DIRECT'
        http(ep.ready['A'],'/advance',{'token':ep.tokens['A']})
        status,body=http(ep.ready['TARGET'],'/target',request,accepted=(409,))
        assert '82_CHECKPOINT_STALE' in body['error'] and count(ep,'TARGET','origins')==before+1
        checks.append('STALE_SERVER_CHECKPOINT_REFUSED_NO_EFFECT')
        try:ep.observe(item(3,'STALE_CLIENT'),'CP2',3)
        except RuntimeError as err:assert '70_NO_LEGAL_ORIGINAL_CHECKPOINT' in str(err)
        else:raise AssertionError('stale client accepted')
        assert count(ep,'TARGET','origins')==before+1
        checks.append('UNCHANGED_C81_SELECTOR_REFUSES_STALE_CHECKPOINT')
    finally:ep.close()
    ep=Episode(work/'MEMO',code,fixture,inputs)
    try:
        ep.observe(item(0,'MEMO_0'),'MEMO',0);ep.observe(item(1,'MEMO_1'),'MEMO',1)
        assert count(ep,'A','aggregate_runs')==count(ep,'B','aggregate_runs')==1
        http(ep.ready['A'],'/advance',{'token':ep.tokens['A']})
        ep.observe(item(2,'MEMO_AFTER_VERSION'),'MEMO',2)
        assert count(ep,'A','aggregate_runs')==2 and count(ep,'B','aggregate_runs')==1
        checks.append('MEMO_INVALIDATES_CHANGED_STAGE_ONLY')
        before=count(ep,'TARGET','origins')
        def corrupt(b):b['upstream']['A']['signature']='0'*64
        try:ep.observe(item(3,'BAD_SIGNATURE'),'MEMO',3,corrupt)
        except AssertionError as err:assert '82_UPSTREAM_SIGNATURE_BIND' in str(err)
        else:raise AssertionError('signature accepted')
        assert count(ep,'TARGET','origins')==before
        checks.append('FORGED_UPSTREAM_RECEIPT_REFUSED_NO_TARGET_EFFECT')
    finally:ep.close()
    result={'status':'PASS_MEASUREMENT_ADAPTER_CONTROLS','count':len(checks),'checks':checks,
            'scope':'new C82 adapter; no implication of production C81 arbitrary-failure safety'}
    write(work/'PROTOCOL_C82.json',result);print(js(result))

if __name__=='__main__':main(sys.argv[1])
