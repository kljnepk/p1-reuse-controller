"""Reproduce a real Git versioning failure using the C81 controller and three workers."""
import argparse
from collections import Counter
from contextlib import closing, ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from git_stages import GitStages, digest, encode, git, must, read
from client_gate import publish
from checks import cache_tests, schema_test, ledger_test, shallow_cache_tests
from trace_ci import verify as verify_trace
from monitor_audit import copy_counts, git_counts, monitor_audit, trace_to

ROLES = ('A', 'B', 'TARGET')
SOURCE = 'original/CI/E1'


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def coord(depth, revision, width=7, channel=1):
    return {'checkout': {'depth':depth}, 'source': {'revision':revision},
            'display': {'width':width}, 'release': {'channel':channel}}


def contract():
    entries = []
    for key, values, role, fixed in [
        ('checkout.depth', [1,2,4], 'A', False), ('source.revision', [0,1,2,3], 'B', False),
        ('display.width', [7,12], 'B', True), ('release.channel', [0,1], 'A', True)
    ]:
        entries.append(dict(path=key, values=values, role=role, representative_fixed=fixed,
                            multiplier=2 if role=='A' else 3, offset=1 if role=='A' else -1))
    schema = dict(schema_id='CI_GIT_DESCRIBE', context=digest(b'git-describe-CI-profile-1'),
                  fields=entries, point_budget=1000,
                  g1={'terms':[{'field':'release.channel', 'coefficient':1}], 'value':1})
    return dict(profile='SCHEMA_LIFECYCLE_C71', hypothesis_mode='ACTIVE', schema=schema,
                source_id=SOURCE, e1=coord(4,0), seed_negative=coord(4,0,7,0),
                max_subset_budget=15, max_linear_terms=4, linear_coefficients=[-4,-3,-2,-1,1,2,3,4],
                linear_search_budget=20000000, candidate_budget=2048, max_adaptive_queries=64)


def inputs():
    grid = [coord(d, r, 12) for d in (4,1,2) for r in range(4)]
    return [(f'q{v}-{idx:03d}', v, q) for v in (1,2)
            for idx,q in enumerate(([coord(1,1)] if v==1 else []) + grid, 1)]


def once(s, old, new):
    must(s.count(old)==1, 'unexpected parent module')
    return s.replace(old, new)


def prepare(parent, dest, example):
    for name, sha in example.PINS.items():
        must(digest((parent/name).read_bytes())==sha, 'parent '+name)
    shutil.copytree(parent, dest, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    worker = dest/'CI_GIT_STAGES.py'
    shutil.copyfile(HERE/'git_stages.py', worker)
    original = (dest/'SERVICE_C71.py').read_text()
    begin = original.index('def target_truth(')
    service = original[:begin] + original[original.index('def fetch(', begin):]
    mark = " c=sqlite3.connect(work/'PHYSICAL.sqlite'"
    service = once(service, mark,
        " require(hashlib.sha256(Path(__file__).with_name('CI_GIT_STAGES.py').read_bytes()).hexdigest()=="
        +repr(digest(worker.read_bytes()))+",'CI_WORKER_PIN')\n"
        +" from CI_GIT_STAGES import GitStages,in_service\n stages=GitStages(cfg['git_spec'])\n"+mark)
    mark = "   base.update(label='ALLOW',prepared=sc.prepared(q,(role,)))"
    service = once(service, mark, mark+"\n   base.update(stages.upstream(role,b))")
    service = once(service, "base.update(label=target_truth(decoded,cfg['policy']),prepared_sha=dg(b['prepared']),phase=version)",
                   "base.update(prepared_sha=dg(b['prepared']),phase=version)\n   base.update(in_service(stages,decoded,version,b,cp if b.get('checkpoint') else None))")
    for block in ('commit','handler'):
        must(example.source_block(original,block)==example.source_block(service,block),'unexpected protocol change')
    (dest/'SERVICE_C71.py').write_text(service)
    rt=dest/'RUNTIME_C81.py'
    rt.write_text(once(rt.read_text(), example.PINS['SERVICE_C71.py'], digest((dest/'SERVICE_C71.py').read_bytes())))
    limited={'SCHEMA_C70.py':('245f13e2641ced02b23329562d278ae2c6e9cfd0158103709f5d211b5c5296e8',
                              '308f8d8dd454a3a3075f4e09a6e9c5025077ded62af6bcdaea6a78b517e37cf4'),
             'RUNTIME_C74.py':('30aef0ace356f924bbe6fc3921428b826951d602f5d955708c4da8f861ea66ac',
                               '4d3a7909a7e77091404ed1cda35421ede8c4cae73fb3fa4f28a3871d9e2fb8b6')}
    for name,(old,new) in limited.items():
        revised=HERE/'scope'/name
        must(digest((parent/name).read_bytes())==old and digest(revised.read_bytes())==new,'validation scope binding')
        shutil.copyfile(revised,dest/name)
    for name, expected in read(HERE/'R003_MODULES.json').items():
        module=HERE.parent/'KOD_GIT_R003'/name
        must(digest(module.read_bytes())==expected,'R003 extension '+name)
        shutil.copyfile(module,dest/name)
    return {k:digest((dest/k).read_bytes()) for k in [*example.PINS,worker.name,*limited]}


@contextmanager
def workers(code, work, schema, job):
    private=work/'PRIVATE'
    private.mkdir(mode=0o700)
    keys={r:secrets.token_hex(32) for r in ROLES}
    tokens={r:secrets.token_hex(24) for r in ROLES}
    ready={}
    with ExitStack() as stack:
        for r in ROLES:
            live=work/('LIVE_'+r)
            live.mkdir()
            cfg=dict(role=r,schema=schema,key=keys[r],admin_token=tokens[r],git_spec=job)
            if r=='TARGET':
                cfg.update(upstream_keys={s:keys[s] for s in ROLES[:2]},
                           peer_ready={s:str(work/('LIVE_'+s)/'READY.json') for s in ROLES[:2]})
            conf=private/(r+'.json')
            save(conf,cfg)
            sink=stack.enter_context((live/'worker.log').open('xb'))
            env={**os.environ,'P1_CI_GIT_TRACE_FILE':str(live/'GIT_TRACE.jsonl')}
            p=subprocess.Popen([sys.executable,'-I','-B','-S',str(code/'SERVICE_C71.py'),'--work',str(live),
                                '--config',str(conf)],stdout=sink,stderr=subprocess.STDOUT,env=env)
            def stop(proc=p):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(stop)
            limit=time.monotonic()+30
            while not (live/'READY.json').exists():
                must(p.poll() is None and time.monotonic()<limit,'worker '+r+' '+(live/'worker.log').read_text()[-900:])
                time.sleep(.03)
            ready[r]=read(live/'READY.json')
        yield ready,tokens


def history_oracle(q,v):
    r=q['source']['revision']
    tag=2 if v==2 and r>=2 else 0
    return 'ALLOW' if q['release']['channel']==1 and r-tag<q['checkout']['depth'] else 'DENY'


def sqlrows(dbfile, query):
    with closing(sqlite3.connect(dbfile)) as db:
        return list(db.execute(query))


def gate_attempt(work,rid,q,v):
    try:
        publish(work,rid,q,v)
    except ValueError as e:
        must(str(e)=='CI request or generation mismatch','unrelated refusal')
        return
    raise AssertionError('wrong coordinate or generation accepted')


def stats(work):
    results={}
    for role in ROLES:
        dbfile=work/('LIVE_'+role)/'PHYSICAL.sqlite'
        receipts=[json.loads(r[0]) for r in sqlrows(dbfile,'select receipt from origins order by seq')]
        paths=dict(sqlrows(dbfile,'select path,count(*) from wire group by path'))
        result=dict(origins=len(receipts), wire=paths, stage_ms=round(sum(r['stage_ns'] for r in receipts)/1e6,2),
                    by_mode=dict(Counter(r['mode'] for r in receipts)))
        commands=git_counts(work/('LIVE_'+role)/'GIT_TRACE.jsonl')
        result['git_commands']=commands
        if role=='TARGET':
            result['checkout']=copy_counts(receipts)
            result['canary_checkout']=copy_counts([r for r in receipts if r['mode']=='GUARD_CANARY'])
            must(commands.get('clone',0)==result['checkout']['clones'] and commands.get('describe',0)==len(receipts)
                 and commands.get('describe_deny',0)==sum(r['label']=='DENY' for r in receipts),'Git process versus receipts')
            for r in receipts:
                must(r['label']==history_oracle(r['coord'],r['version']), 'physical Git vs independent tag topology')
            result['replays']=[dict(mode=r['mode'],patch=r['replay']['patch'],stage=r['replay']['stage'],label=r['label'])
                               for r in receipts if r.get('replay')]
        else:
            result['executions']=sum(not r.get('stage_cache_hit',False) for r in receipts)
            result['cache_hits']=len(receipts)-result['executions']
            must(commands.get('clone' if role=='A' else 'fsck',0)==result['executions'],'upstream Git process count')
        results[role]=result
    return results


def run_arm(code,work,example,conf,rows,optimized,cache_checkout=False):
    from SCHEMA_C70 import Schema
    work.mkdir()
    spec=contract()
    save(work/'PUBLIC_CONTRACT.json',spec)
    job={**conf,'objects':str(work/'PRIVATE'/'artifacts'),'stage_cache':optimized,'checkout_cache':cache_checkout}
    dbfile=work/'MACHINE.sqlite'
    start=time.monotonic()
    outputs=[]
    effects=[]
    frozen={}
    schema=Schema(spec['schema'])
    with workers(code,work,spec['schema'],job) as (ready,tokens):
        example.run_controller(code,work,'initialize')
        v=1
        for rid,new,q in rows:
            if v!=new:
                families=sqlrows(dbfile,"select revision,models from family where domain='JOINT' order by revision desc")
                rev,raw=families[0]
                models=json.loads(raw)
                must(rev>=2 and models,'no repaired family to evaluate')
                frozen={'revision':rev,'count':len(models),'model_sha256':digest(encode(models).encode()),
                        'model_fields':sorted({t['field'] for m in models for t in m.get('terms',[])}),
                        'predictions':{i:schema.consensus(models,point) for i,gen,point in rows if gen==new}}
                save(work/'FROZEN_BEFORE_ADVANCE.json',frozen)
                must(example.rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})=={'old':v,'new':new},'advance')
                v=new
            with closing(sqlite3.connect(dbfile)) as db, db:
                db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,encode(q)))
            must(publish(work,rid,q,v) is None,'publication before completed job')
            example.run_controller(code,work,rid)
            pub=publish(work,rid,q,v)
            must(pub and pub==publish(work,rid,q,v),'durable repeat')
            gate_attempt(work,rid,q,v+1)
            gate_attempt(work,rid,coord(4,0,7,0),v)
            must(pub['head']==conf['refs']['ci-%d-%d'%(v,q['source']['revision'])], 'Git commit at boundary')
            row=sqlrows(dbfile,"select body from c76_results order by rowid desc limit 1")[0]
            out=json.loads(row[0])
            must(out['request_id']==rid,'misordered durable decision')
            effects += [dict(request=rid,kind=e['kind'],assumed=e['historical_label'],actual=out['verified_label'])
                        for e in out['effects'] if not e['matches_verification']]
            outputs.append({**pub,'mode':out['historical_result']['mode']})
        # Independently count what the public client actually persisted.
        saved=[json.loads(r[0]) for r in sqlrows(work/'DECYZJE_KLIENTA.sqlite','select body from releases order by id')]
        must(saved==[{k:v for k,v in x.items() if k!='mode'} for x in outputs],'external CI ledger versus returns')
    measured=stats(work)
    probes={tuple(sorted(x['patch'])):(x['label'],x['stage']) for x in measured['TARGET']['replays']
            if x['mode']=='DELTA_SUBSET'}
    must(probes=={('checkout.depth',):('ALLOW',2),('source.revision',):('ALLOW',2),
                  ('checkout.depth','source.revision'):('DENY',2)},'missing causal checkpoint experiments')
    must(not any(role.get('by_mode',{}).get('DELTA_SUBSET',0) for role in (measured['A'],measured['B'])),
         'unexpected new upstream origin for checkpoint')
    repair=json.loads(sqlrows(dbfile,"select data from l_repairs where id='REPAIR:1' and stage='DONE'")[0][0])
    counts=Counter('abstain' if frozen['predictions'][x['request']] is None else
                   ('correct' if frozen['predictions'][x['request']]==x['git_label'] else 'wrong') for x in outputs if x['generation']==2)
    # Actual controller and worker activity, independent from returned labels.
    fences=len(sqlrows(dbfile,"select 1 from events where domain='JOINT' and op='X_CONTEXT_FENCED'"))
    certs=sqlrows(dbfile,"select revision,label from certificates where domain='JOINT' order by revision,label")
    return dict(outputs=outputs,wrong_internal_effects=effects,frozen=frozen,frozen_scores=dict(counts),
                measured=measured,seconds=round(time.monotonic()-start,3),certificates=certs,context_fences=fences,
                model_counts=repair['model_counts'],diagnosed_fields=repair['delta_fields'],trace=verify_trace(work),
                monitor_audit=monitor_audit(work),
                ledger_checks=ledger_test(work/'DECYZJE_KLIENTA.sqlite'),
                committed_modes=dict(Counter(x['mode'] for x in outputs)),
                outcomes=dict(Counter(x['internal_status'] for x in outputs)),
                calls=sum(sum(r['wire'].values()) for r in measured.values()))


def cached_baseline(conf,work,rows,cache_checkout=False):
    work.mkdir()
    trace=work/'GIT_TRACE.jsonl'
    with trace_to(trace):
        result=baseline_measure(conf,work,rows,cache_checkout)
    counts=git_counts(trace)
    must(counts['clone']==1+result['checkout']['clones'] and counts['describe']==result['checkout']['describes']
         and counts['fsck']==1,'baseline Git processes')
    result['git_commands']=counts
    return result


def baseline_measure(conf,work,rows,cache_checkout):
    stages=GitStages({**conf,'objects':str(work/'assets'),'stage_cache':True,'checkout_cache':cache_checkout})
    a,at=stages.mirror('conventional/A')
    b,bt=stages.verify(a)
    def check(q,v):
        x=stages.target(q,v,b)
        must(x['label']==history_oracle(q,v),'independent version topology')
        return x
    # The joint failure is already the first real external request.
    prefix=[check(coord(d,r),1) for d,r in [(4,0),(1,0),(4,1)]]
    results=[check(q,v) for _,v,q in rows]
    must(rows[0][1:]==(1,coord(1,1)),'joint input binding')
    matrix=prefix+[results[0]]
    must([x['label'] for x in matrix]==['ALLOW','ALLOW','ALLOW','DENY'],'four physical corners')
    return dict(matrix=matrix, rows=results, A_ms=round(at/1e6,2), B_ms=round(bt/1e6,2),
                T_ms=round(sum(x['stage_ns'] for x in results)/1e6,2),
                checkout=copy_counts(prefix+results),
                origin_requests_only=len(rows),origin_requests_and_diagnosis=len(rows)+len(prefix),
                diagnostic_singletons=2,diagnostic_ms=round(sum(x['stage_ns'] for x in prefix)/1e6,2))


def run(parent,output,keep=None):
    must(not output.exists(),'wynik już istnieje')
    output.mkdir(parents=True)
    sys.path.insert(0,str(parent.parent/'PRZYKLAD_ZTM'))
    import experiment
    h=read(HERE/'HISTORIA.json')
    conf={'bundle':str(HERE/'historia.bundle'),'refs':h['refs'],'bundle_sha256':h['bundle_sha256'],'source_id':SOURCE}
    rows=inputs()
    with ExitStack() as stack:
        if keep:
            temp=keep.resolve();temp.mkdir(parents=True,exist_ok=False)
        else:
            temp=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='p1-git-')))
        code=temp/'KOD'
        binding=prepare(parent,code,experiment)
        distributed=HERE.parent/'KOD_GIT_R003'
        if distributed.is_dir() and distributed.resolve()!=parent:
            def inventory(folder):
                return {p.relative_to(folder).as_posix():digest(p.read_bytes()) for p in folder.rglob('*')
                        if p.is_file() and '__pycache__' not in p.parts}
            must(inventory(distributed)==inventory(code),'prepared code differs from distributed KOD')
            code=distributed
        sys.path.insert(0,str(code))
        controls=schema_test(contract()['schema'],coord(4,0))+cache_tests(conf,temp/'cache-check',coord(4,0))
        controls+=shallow_cache_tests(conf,temp/'shallow-check',coord(4,0))
        arms={}
        for key,opt,checkout in [('C81',False,False),('C81_CACHE',True,False),('C81_CACHE_CHECKOUT',True,True)]:
            print('CI_GIT pomiar',key,flush=True)
            arms[key]=run_arm(code,temp/key,experiment,conf,rows,opt,checkout)
        base=cached_baseline(conf,temp/'plain',rows)
        fast_base=cached_baseline(conf,temp/'plain-checkout',rows,True)
        def answers(b):
            return [(x['head'],x['git_name'],x['label']) for x in b['matrix']+b['rows']]
        must(answers(base)==answers(fast_base),'baseline diverged')
        stable=[]
        for kind,arm in arms.items():
            agrees=unsafe=held=0
            for x,ref,(rid,v,q) in zip(arm['outputs'],base['rows'],rows):
                eq=(x['request'],x['generation'],x['head'],x['git_label'],x['version_name'])==(rid,v,ref['head'],ref['label'],ref['git_name'])
                agrees+=eq
                unsafe+=x['decision']=='RELEASE' and ref['label']!='ALLOW'
                held+=x['decision']=='HOLD' and ref['label']=='ALLOW'
            must(agrees==len(rows) and not unsafe,'release gate divergence')
            arm['verified']=agrees;arm['unsafe_releases']=unsafe;arm['valid_held']=held
            stable.append([(x['mode'],x['decision'],x['internal_status'],x['git_label']) for x in arm['outputs']])
        must(stable[0]==stable[1]==stable[2], 'cache changed release or machine behaviour')
        must(all(arms[k]['trace']==arms['C81']['trace'] and arms[k]['monitor_audit']==arms['C81']['monitor_audit']
                 for k in arms),'different controller trace or monitor')
        hist=read(HERE.parent/'POMIARY'/'R001'/'ODBIOR.json')['profiles']['C81_CACHE']
        for arm in arms.values():
            decisions=[[x[k] for k in ('request','generation','head','git_label','version_name','decision','mode')]
                       for x in arm['outputs']]
            must(decisions==hist['decisions'] and arm['trace']==hist['trace'] and
                 arm['wrong_internal_effects']==hist['wrong_internal_effects'],'different history from R001')
        raw=arms['C81']['measured'];cached=arms['C81_CACHE']['measured']
        must(all(raw[r]['executions']>1 and cached[r]['executions']==1 and cached[r]['origins']==raw[r]['origins']
                 for r in ('A','B')),'preparation reuse not observed')
        print('CI_GIT kontrproba pominięcia kontroli',flush=True)
        from proba_monitorow import measure
        counterfactual=measure(code,temp,experiment,conf,arms['C81_CACHE_CHECKOUT'])
        result=dict(format=2,host=platform.system(),git=git('--version')[0],requests=len(rows),counterfactual=counterfactual,
                    source_bundle_sha256=conf['bundle_sha256'],binding=binding,baseline=base,baseline_checkout=fast_base,arms=arms,
                    regression_checks=controls)
        save(output/'WYNIK.json',result)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--parent',type=Path,default=HERE.parent/'REFERENCJA_C81'/'KOD')
    parser.add_argument('--wynik',type=Path,required=True)
    parser.add_argument('--zachowaj-przebieg',type=Path)
    opts=parser.parse_args()
    run(opts.parent.expanduser().resolve(),opts.wynik.expanduser().resolve(),opts.zachowaj_przebieg)
