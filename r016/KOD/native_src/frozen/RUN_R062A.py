#!/usr/bin/env python3
"""One supervised process per cold method arm; no historical experiment reruns."""
from __future__ import annotations
import argparse,collections,hashlib,json,os,platform,resource,signal,subprocess,sys,time,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from WORKLOAD_R062A import ID,ARMS,RAW,make,protocol,arm_protocol,canon,sha


def save(path,obj):
    with path.open('x',encoding='utf-8') as f:json.dump(obj,f,ensure_ascii=False,indent=2);f.write('\n')
def load(path):return json.loads(path.read_text(encoding='utf-8'))
def audit_choice(ident,index):return index<8 or int(hashlib.sha256(('R062A_AUDIT:'+ident).encode()).hexdigest()[:8],16)%100<20

def selftest():
    for n,r in load(HERE/'FROZEN_CODE.json').items():
        raw=(HERE/n).read_bytes();assert len(raw)==r['bytes'] and hashlib.sha256(raw).hexdigest()==r['sha256'],'FROZEN_FILE:'+n
    from RUNTIME_R062A import Controller,c
    for n in ('handle','route','diagnose','update_family','validate','bootstrap'):
        assert getattr(Controller,n) is getattr(c.Controller,n),'UNDECLARED_CONTROLLER_CHANGE:'+n
    assert make()==load(HERE/'WORKLOAD.json') and protocol()==load(HERE/'PROTOCOL_R062A.json')
    from SOLVER_R062A import solve
    from REFERENCE_R062A import graph,verify,maxflow
    from FLOW_SOLVER_R060A import materialize
    import random
    checks=0
    for n in range(3,15):
        rng=random.Random(620210+n)
        edges=[[u,v,rng.randrange(20)] for u in range(n-1) for v in range(u+1,n) if rng.randrange(3)==0]
        g={'n':n,'source':0,'sink':n-1,'edges':edges};cert=solve(g)
        assert verify(g,cert)==maxflow(g);checks+=1
    for task in make()['tasks']:
        for x in task['source_states']+task['requests'][:8]+[[200,100,200,True],[0,0,0,False]]:
            g=graph(task['spec'],x);assert g==materialize(task['spec'],dict(zip(RAW,x)))
            cert=solve(g);assert verify(g,cert)==maxflow(g);checks+=1
    # Code-only negative controls: fake cut, fake delivered result are not tested by timing.
    g={'n':2,'source':0,'sink':1,'edges':[[0,1,7]]};cert=solve(g);cert['max_flow']=8
    try:verify(g,cert)
    except AssertionError:pass
    else:raise AssertionError('CORRUPT_CERT_ACCEPTED')
    print('R062A_SELFTEST=PASS; FROZEN_CORE; COLD_START; SOLVER_REFERENCES='+str(checks)+'; HTTP=0',flush=True)


def arm_run(out,task_index,arm):
    start=time.perf_counter_ns();cpu_start=time.process_time_ns()
    import RUNTIME_R062A as rt
    import BASELINES_R062A as base
    work=load(HERE/'WORKLOAD.json');task=work['tasks'][task_index];p=arm_protocol(task,load(HERE/'PROTOCOL_R062A.json'))
    out.mkdir(parents=True,exist_ok=False);save(out/'ARM_PROTOCOL.json',p)
    save(out/'ARM_START.json',{'task':task['id'],'arm':arm,'pid':os.getpid(),'python':sys.version,
          'platform':platform.platform(),'workload_sha256':sha(work),'started_ns':time.time_ns(),
          'getloadavg':list(os.getloadavg()) if hasattr(os,'getloadavg') else None,'cold_caches':True,'historical_state_loaded':False})
    active=[];client=store=server=cache_db=None;rows=[];status='NEEDS_REVIEW_PARTIAL';native={}
    response_file=(out/'RESPONSES.jsonl').open('x',encoding='utf-8')
    try:
        cfg=rt.Configuration(p);server=rt.Services(cfg,out/'ORIGIN_CERTIFICATES.jsonl')
        active=[rt.b.start_service(n,fn) for n,fn in [('normalize',server.normalize),('context',server.context),('prepare',server.prepare),('opaque_origin',server.origin)]]
        ep=rt.b.WorkflowEndpoints(*(v.url for v in active))
        client=rt.c.WireClient(out/'RAW_HTTP.jsonl',p['resources']['http_per_arm'])
        is_p1=arm.startswith('P1_')
        if is_p1:store=rt.c.Store(out/'authority.sqlite')
        adapter=rt.Adapter(cfg=cfg,endpoints=ep,client=client,store=store)
        if is_p1:
            engine=rt.Controller(store,adapter,p,replay='FULL' if arm=='P1_SINGLE_FULL' else 'CHECKPOINT')
        else:
            cache_db=base.Database(out/'baseline.sqlite')
            engine={'ORIGIN':base.Origin,'EXACT_CACHE':base.Exact,'PREPARED_CERT_CACHE':base.Certified,
                    'VERSION_SPACE':base.VersionSpace}[arm](adapter,cache_db)
        setup_ns=time.perf_counter_ns()-start
        source_start=time.perf_counter_ns()
        if is_p1:
            engine.bootstrap(task['id'],'unanimous' if arm=='P1_BQC' else 'adaptive_single',task['id'])
            source_rows=[]
            for suffix in ('-E1','-EA'):
                ex=store.get('executions',task['id']+suffix)
                source_rows.append({'request':ex['prepared']['request'],'result':ex['result'],'origin_http_seq':ex['origin_http_seq']})
        else:
            source_rows=[]
            for suffix,coords in zip(('-E1','-EA'),task['source_states']):
                r=cfg.request(task['id'],task['id']+suffix,coords);res=engine.query(r,-1,audit=True,source=True)
                source_rows.append({'request':r,'result':res['delivered'],'origin_http_seq':res.get('evidence_http')})
        source_ns=time.perf_counter_ns()-source_start
        for i,coords in enumerate(task['requests']):
            r=cfg.request(task['id'],task['id']+'-R'+str(i),coords)
            before=len(client.wire);t=time.perf_counter_ns();ct=time.process_time_ns()
            audit=audit_choice(r['request_id'],i)
            if is_p1:
                bid=task['id']+('/ALLOW_FAMILY' if r['balance']>=r['amount'] else '')
                initial=store.get('branches',bid)['state']=='INITIAL'
                audit=audit or initial
                raw=engine.handle(r,audit=audit,learn=True)
                delivered=raw['audit_result'] if raw['audit_result'] is not None else raw['primary_result']
                if raw.get('repair') and raw['repair'].get('status')=='OFF_REFERENCE_CONTEXT':delivered=None
                result={'primary':raw['primary_result'],'delivered':delivered,'reused':raw['bypassed'],
                        'audited':raw['audit_result'] is not None,'reference':raw['audit_result'],
                        'basis':raw['route']['route'],'route':raw['route'],'repair':raw['repair']}
            else:result=engine.query(r,i,audit=audit)
            duration=time.perf_counter_ns()-t;cpu=time.process_time_ns()-ct
            row={'index':i,'request':r,'result':result,'wall_ns':duration,'cpu_ns':cpu,
                 'cumulative_work_ns':time.perf_counter_ns()-start,'http_first':before+1,'http_last':len(client.wire)}
            response_file.write(canon(row)+'\n');response_file.flush();rows.append(row)
        # All normal persistence and instrumentation above are inside this timer.
        if store:store.conn.execute('PRAGMA wal_checkpoint(FULL)')
        if cache_db:cache_db.conn.commit()
        response_file.flush();os.fsync(response_file.fileno());client.file.flush();os.fsync(client.file.fileno())
        task_wall=time.perf_counter_ns()-start;task_cpu=time.process_time_ns()-cpu_start
        status='COMPLETE_MEASUREMENTS_AUDIT_PENDING'
        native.update(task=task['id'],arm=arm,requests=len(rows),source_executions=source_rows,
                      setup_ns=setup_ns,source_and_initialization_ns=source_ns,task_wall_ns=task_wall,task_cpu_ns=task_cpu,
                      cumulative_checkpoints={str(n):rows[n-1]['cumulative_work_ns'] for n in p['checkpoints_at']},
                      instrumentation='raw HTTP writing and SQLite state inside timer; final exports and offline audit outside',
                      peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if sys.platform=='darwin' else 1024))
        if store:
            save(out/'FINAL_CLASSES.json',store.snapshot());save(out/'FINAL_BRANCHES.json',store.all('branches'))
            store.export_events(out/'EVENTS.jsonl')
        if arm=='VERSION_SPACE':save(out/'FINAL_VS.json',engine.h)
        print('R062A_ARM='+task['id']+'/'+arm+'; FULL_TASK_MS='+format(task_wall/1e6,'.3f')+'; HTTP='+str(len(client.wire)),flush=True)
    except BaseException as exc:
        native['error']=type(exc).__name__+': '+str(exc);native['traceback']=traceback.format_exc()
        print('R062A_ARM_EXCEPTION='+str(native['error']),flush=True)
    finally:
        teardown=time.perf_counter_ns()
        response_file.close()
        if store:
            try:store.conn.execute('PRAGMA wal_checkpoint(TRUNCATE)');store.close()
            except Exception:pass
        if cache_db:cache_db.close()
        if client:client.close()
        for svc in reversed(active):
            try:svc.close()
            except Exception:pass
        if server:server.close()
        native.update(status=status,http_calls=len(client.wire) if client else 0,origin_calls=server.calls if server else 0,
                      teardown_ns=time.perf_counter_ns()-teardown,rows_saved=len(rows))
        save(out/'ARM_RESULT.json',native)
    return 0 if status=='COMPLETE_MEASUREMENTS_AUDIT_PENDING' else 2


def supervised(command,timeout,log):
    before=time.monotonic();p=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=False)
    timed=False
    try:output=p.communicate(timeout=timeout)[0]
    except subprocess.TimeoutExpired:
        timed=True
        try:p.terminate()
        except ProcessLookupError:pass
        try:output=p.communicate(timeout=2)[0]
        except subprocess.TimeoutExpired:
            try:p.kill()
            except ProcessLookupError:pass
            output=p.communicate(timeout=5)[0]
    log.write_bytes(output);print(output.decode(errors='replace'),end='',flush=True)
    return {'returncode':p.returncode,'timeout':timed,'process_wall_seconds':time.monotonic()-before}


def run(out):
    selftest();out.mkdir(parents=True,exist_ok=False);work=load(HERE/'WORKLOAD.json');p=load(HERE/'PROTOCOL_R062A.json')
    save(out/'WORKLOAD.json',work);save(out/'PROTOCOL_R062A.json',p);steps=[]
    for task_index,order in enumerate(work['arm_orders']):
        for arm in order:
            armout=out/(work['tasks'][task_index]['id']+'__'+arm)
            step=supervised([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker','--out',str(armout),
                             '--task',str(task_index),'--arm',arm],p['resources']['arm_seconds'],out/(armout.name+'.log'))
            step.update(task=work['tasks'][task_index]['id'],arm=arm);steps.append(step)
            if step['returncode'] or step['timeout']:
                save(out/'RUN_INDEX.json',{'status':'NEEDS_REVIEW_PARTIAL','steps':steps});return 2
    save(out/'RUN_INDEX.json',{'status':'COMPLETE_ALL_COLD_ARMS_AUDIT_PENDING','steps':steps})
    print('R062A_ALL_14_COLD_ARMS_COMPLETE; ADVANTAGE_NOT_ASSUMED',flush=True);return 0

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path);ap.add_argument('--selftest',action='store_true')
    ap.add_argument('--worker',action='store_true');ap.add_argument('--task',type=int);ap.add_argument('--arm',choices=ARMS);a=ap.parse_args()
    if a.selftest:selftest()
    elif a.worker:raise SystemExit(arm_run(a.out,a.task,a.arm))
    elif a.out:raise SystemExit(run(a.out))
    else:ap.error('arguments required')
