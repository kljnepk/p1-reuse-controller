"""Mutations of fresh evidence and the new protocol, never mocked measurements."""
import argparse, json, shutil, sqlite3, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from PROTOCOL_C75 import read,write,ck,js,sha,source_check,challenge_check
from AUDIT_C75 import audit,verify

def edit(path,fn):
    v=read(path);fn(v);Path(path).write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
def sql(path,query,args=()):
    c=sqlite3.connect(path);c.execute(query,args);c.commit();c.close()
def run(work,code):
    work=Path(work);code=Path(code);verify(work,code);passed=[]
    base='SEED_0/C74/WORLD_0/P1/'
    def mode_mutation(root):
        path=root/base/'MACHINE.sqlite';c=sqlite3.connect(path)
        row=c.execute("SELECT id,result FROM l_inbox WHERE result LIKE '%PHYSICAL_FALLBACK%' LIMIT 1").fetchone()
        ck(row is not None,'NEGATIVE_REAL_FALLBACK_REQUIRED')
        result=json.loads(row[1]);result['mode']='ORIGINAL_Y1_MATCHED'
        c.execute('UPDATE l_inbox SET result=? WHERE id=?',(js(result),row[0]));c.commit();c.close()
    cases=[
        ('OMITTED_SEED',lambda r:edit(r/'CHALLENGE_C75.json',lambda v:v['datasets'].pop())),
        ('ALTERED_FROZEN_DATASET',lambda r:edit(r/'FROZEN_INPUTS/SEED_0.json',lambda v:v.__setitem__('seed','0'*48))),
        ('FALSE_CONTROLLER',lambda r:edit(r/base/'RUN_C72.json',lambda v:v.__setitem__('controller_entrypoint','CONTROLLER_C73.py'))),
        ('RELAXED_TIMEOUT',lambda r:edit(r/base/'RUN_C72.json',lambda v:v.__setitem__('client_timeout_seconds',360))),
        ('INCOMPLETE_AS_PASS',lambda r:edit(r/base/'RUN_C72.json',lambda v:v['runs'][-1].__setitem__('returncode',1))),
        ('OMITTED_ORIGIN_COST',lambda r:sql(r/base/'LIVE_TARGET/PHYSICAL.sqlite','DELETE FROM origins WHERE seq=(SELECT min(seq) FROM origins)')),
        ('OMITTED_WIRE_COST',lambda r:sql(r/base/'LIVE_TARGET/PHYSICAL.sqlite',"DELETE FROM wire WHERE seq=(SELECT min(seq) FROM wire WHERE path='/origin')")),
        ('OMITTED_GUARD_BOOT',lambda r:sql(r/base/'MACHINE.sqlite','DELETE FROM c73_boots WHERE pid=(SELECT min(pid) FROM c73_boots)')),
        ('FALSE_NON_GRID_RESULT_MODE',mode_mutation),
        ('FABRICATED_SAVING',lambda r:edit(r/'AUDIT_RESULT_C75.json',lambda v:v.__setitem__('target_saved',999999))),
        ('HIDDEN_INITIAL_ERROR',lambda r:edit(r/'AUDIT_RESULT_C75.json',lambda v:v['totals']['C74_P1'].__setitem__('initial_wrong_effects',0))),
        ('FALSE_COST_ADVANTAGE',lambda r:edit(r/'AUDIT_RESULT_C75.json',lambda v:v.__setitem__('cost_advantage_over_full',not v['cost_advantage_over_full']))),
    ]
    for name,fn in cases:
        with tempfile.TemporaryDirectory(prefix='C75_NEG_',dir=work.parent) as tmp:
            target=Path(tmp)/'MEASUREMENT';shutil.copytree(work,target);fn(target)
            try:verify(target,code)
            except AssertionError as e:
                ck(str(e).startswith(('C75_','AUDIT_C72_','AUDIT_C71_')),'EXPECTED_REFUSAL_PREFIX')
                passed.append({'case':name,'rejection':str(e)})
            else:raise AssertionError('C75_UNEXPECTED_ACCEPT_'+name)
    def resealed_task(root):
        path=root/'CHALLENGE_C75.json';c=read(path);d=c['datasets'][0]
        d['challenge']['worlds'][0]['private_policy']['threshold']=-999999
        d['sha256']=sha(js(d['challenge']).encode())
        path.write_text(json.dumps(c,sort_keys=True,indent=2)+'\n')
    source_cases=[
        ('ALTERED_ENGINE',lambda r:(r/'CONTROLLER_C74.py').write_bytes((r/'CONTROLLER_C74.py').read_bytes()+b'\n# changed\n')),
        ('ALTERED_PROTOCOL',lambda r:edit(r/'PREREG_C75.json',lambda v:v.__setitem__('seed_count',1))),
        ('DUPLICATE_SEED',lambda r:edit(r/'CHALLENGE_C75.json',lambda v:v['datasets'][1].__setitem__('challenge',v['datasets'][0]['challenge']))),
        ('RESEALED_CHANGED_TASK',resealed_task),
    ]
    for name,fn in source_cases:
        with tempfile.TemporaryDirectory(prefix='C75_SRC_NEG_',dir=work.parent) as tmp:
            target=Path(tmp)/'KOD';shutil.copytree(code,target);fn(target)
            try:challenge_check(target)
            except AssertionError as e:passed.append({'case':name,'rejection':str(e)})
            else:raise AssertionError('C75_UNEXPECTED_ACCEPT_'+name)
    result={'status':'PASS_C75_PROTOCOL_AND_MEASUREMENT_FALSIFICATIONS','count':len(passed),'cases':passed}
    write(work/'NEGATIVE_RESULT_C75.json',result);print(js({k:v for k,v in result.items() if k!='cases'}))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
