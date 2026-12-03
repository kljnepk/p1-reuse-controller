"""Forged outcomes, including rehashed event chains and synchronized CLI output."""
import argparse,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C72 import audit_arm,read,js,dg,ck
from AUDIT_OUTCOMES_C76 import audit_results

def sql(root,rel,query,args=()):
    c=sqlite3.connect(root/rel);c.execute(query,args);c.commit();c.close()
def forge(root,ident,change):
    c=sqlite3.connect(root/'MACHINE.sqlite');c.row_factory=sqlite3.Row
    triggers=[r[0] for r in c.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name LIKE 'c76_no_result_%'")]
    c.execute('DROP TRIGGER c76_no_result_update');c.execute('DROP TRIGGER c76_no_result_delete')
    r=c.execute('SELECT * FROM c76_results WHERE request_id=?',(ident,)).fetchone();body=json.loads(r['body']);change(body)
    c.execute('UPDATE c76_results SET body=?,digest=? WHERE request_id=?',(js(body),dg(body),ident))
    c.execute('UPDATE events SET payload=? WHERE seq=?',(js({'request_id':ident,'result_sha':dg(body),'status':body['status']}),r['event_seq']))
    prev='0'*64
    for e in c.execute('SELECT * FROM events ORDER BY seq').fetchall():
        digest=dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev});c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,digest,e['seq']));prev=digest
    for t in triggers:c.execute(t)
    c.commit();c.close()
    for p in (root/'INPUTS').glob('*.json'):
        if read(p)['id']!=ident:continue
        (root/'RETURNS'/p.name).write_text(js(body)+'\n');log=root/('REQUEST_'+p.stem+'.log')
        log.write_text('\n'.join('C76_RESULT='+js(body) if s.startswith('C76_RESULT=') else s for s in log.read_text().splitlines())+'\n')

def run(work,code):
    work=Path(work);code=Path(code);base=work/'SEED_0/WORLD_3/P1';world=read(code/'CHALLENGE_C75.json')['datasets'][0]['challenge']['worlds'][3]
    def validate(root):
        result=audit_results(root,code,read(root/'RUN_C72.json')['runs'],True);audit_arm(root,code,world,'P1');return result
    validate(base)
    def omit(root):
        c=sqlite3.connect(root/'MACHINE.sqlite');c.execute('DROP TRIGGER c76_no_result_delete');c.execute("DELETE FROM c76_results WHERE request_id='request/10'");c.commit();c.close()
    def wrong_return(root):
        p=root/'RETURNS/10.json';b=read(p);b['ok']=True;p.write_text(js(b)+'\n')
    def wrong_log(root):
        p=root/'REQUEST_10.log';p.write_text(p.read_text().replace('"ok":false','"ok":true'))
    cases=[
        ('REHASHED_FALSE_OK',lambda r:forge(r,'request/10',lambda b:b.__setitem__('ok',True))),
        ('REHASHED_FALSE_STATUS',lambda r:forge(r,'request/10',lambda b:b.update(status='EFFECT_CONFIRMED',ok=True,contradicted_effects=0))),
        ('REHASHED_WRONG_VERIFIED_LABEL',lambda r:forge(r,'request/10',lambda b:b.__setitem__('verified_label','ALLOW'))),
        ('REHASHED_HIDDEN_INITIAL_EFFECT',lambda r:forge(r,'request/1',lambda b:b.update(effects=[],contradicted_effects=0,status='PHYSICAL_RESULT',ok=True))),
        ('REHASHED_HIDDEN_LATE_EFFECT',lambda r:forge(r,'request/10',lambda b:b.update(effects=[],contradicted_effects=0,status='PHYSICAL_RESULT',ok=True))),
        ('REHASHED_FALSE_COMPENSATION',lambda r:forge(r,'request/10',lambda b:b.__setitem__('compensation_performed',True))),
        ('REHASHED_FALSE_REUSE_AUTHORITY',lambda r:forge(r,'request/10',lambda b:b.__setitem__('authorizes_future_reuse',True))),
        ('REHASHED_HISTORY_REWRITTEN',lambda r:forge(r,'request/10',lambda b:b['historical_result'].__setitem__('label','DENY'))),
        ('REHASHED_FOREIGN_PAID_ID',lambda r:forge(r,'request/10',lambda b:b['verified_observation'].__setitem__('paid_id','request/0/REFERENCE/PAID'))),
        ('REHASHED_FALSE_EFFECT_MATCH',lambda r:forge(r,'request/10',lambda b:b['effects'][0].__setitem__('matches_verification',True))),
        ('MISSING_FAILED_OUTCOME',omit),
        ('FALSE_EXPORTED_RETURN',wrong_return),
        ('FALSE_PROCESS_RETURN',wrong_log),
        ('ERASED_ORIGINAL_EFFECT',lambda r:sql(r,'INITIAL_DOWNSTREAM.sqlite',"DELETE FROM effects WHERE op_id='request/1'")),
        ('WRONG_CURRENT_BINDING',lambda r:sql(r,'MACHINE.sqlite',"UPDATE c76_binding SET digest='wrong'")),
        ('UNRECORDED_CURRENT_BOOT',lambda r:sql(r,'MACHINE.sqlite','DELETE FROM c76_boots WHERE pid=(SELECT min(pid) FROM c76_boots)')),
    ]
    rejected=[]
    for name,fn in cases:
        with tempfile.TemporaryDirectory(prefix='C76_NEG_',dir=work.parent) as tmp:
            target=Path(tmp)/'CASE';shutil.copytree(base,target);fn(target)
            try:validate(target)
            except AssertionError as e:
                ck(str(e).startswith('AUDIT_C72_'),'76_EXPECTED_AUDIT_REFUSAL');rejected.append({'name':name,'reason':str(e)})
            else:raise AssertionError('C76_UNEXPECTED_ACCEPT_'+name)
    result={'status':'PASS_C76_FALSE_OUTCOME_FALSIFICATIONS','count':len(rejected),'rehashed_and_cli_synchronized':10,'cases':rejected}
    (work/'NEGATIVE_RESULT_C76.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
