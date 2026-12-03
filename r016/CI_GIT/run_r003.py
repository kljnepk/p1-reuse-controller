"""Full Git publication profile with selectively checked C81 reuse."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import platform
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
CODE=ROOT/'KOD_GIT_R003'
sys.path[:0]=[str(HERE),str(CODE),str(ROOT/'REFERENCJA_C81'/'PRZYKLAD_ZTM')]
import experiment
import run_ci as ci
from git_stages import GitStages, digest, encode, exact_tag_evidence, git, must, read
from monitor_audit import git_counts,trace_to
from GIT_RESULT_R003 import full_tag,width_only
from client_r003 import publish, submit
from proby_r003 import challenges

KEYS=('request','generation','head','git_label','version_name','decision')


def rowvals(o):
    return [o[k] for k in KEYS]


def controller(work, rid, fault=None):
    cmd=[sys.executable,'-I','-B','-S',str(CODE/'CONTROLLER_GIT_R003.py'),'--code',str(CODE),'--work',str(work)]
    if fault:
        cmd+=['--fault',fault]
    log=work/'controller.log'
    with log.open('ab') as f:
        f.write((rid+'\n').encode())
        f.flush()
        p=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT)
    try:
        if fault:
            marker=work/('FAULT_'+fault+'.json')
            end=time.monotonic()+90
            while not marker.is_file():
                must(p.poll() is None and time.monotonic()<end,'fault '+fault+' '+log.read_text()[-1400:])
                time.sleep(.025)
            must(read(marker)['id']==rid,'fault in wrong request')
            return p
        must(p.wait(timeout=150)==0,'controller '+rid+' '+log.read_text()[-2000:])
    except BaseException:
        if p.poll() is None:
            p.kill()
            p.wait()
        raise


def enqueue(work,rid,point):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c,c:
        c.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,encode(point)))


def sql(work,query,args=()):
    with closing(sqlite3.connect((work/'MACHINE.sqlite').resolve().as_uri()+'?mode=ro',uri=True)) as c:
        return list(c.execute(query,args))


def refused(work,rid,q,g):
    try:
        publish(work,rid,q,g)
    except ValueError as err:
        must(str(err)=='CI request or generation mismatch','wrong boundary check')
    else:
        raise ValueError('wrong generation or request accepted')


def arm(work, conf, rows, fault_case=None):
    work.mkdir()
    ci.save(work/'PUBLIC_CONTRACT.json',ci.contract())
    job={**conf,'objects':str(work/'PRIVATE'/'artifacts'),'stage_cache':True,'checkout_cache':True}
    outputs=[]
    cuts=[]
    gen=1
    with ci.workers(CODE,work,ci.contract()['schema'],job) as (ready,tokens):
        controller(work,'init')
        for rid,version,q in rows:
            if gen!=version:
                must(experiment.rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})=={'old':gen,'new':version},'advance')
                gen=version
            if fault_case=='legacy' and rid==rows[-1][0]:
                enqueue(work,rid,q)
                submit(work,rid,q)
            else:
                submit(work,rid,q,accept_exact_tag=True)
                submit(work,rid,q,accept_exact_tag=True)
                try:
                    submit(work,rid,q,accept_exact_tag=False)
                except ValueError as e:
                    must(str(e)=='conflicting request or result contract','wrong request conflict')
                else:
                    raise ValueError('mutable publication contract')
            must(publish(work,rid,q,gen) is None,'early publication')
            if fault_case in ('recovery','change') and rid==rows[-1][0]:
                barriers=('R003_UNCOMMITTED','R003_DURABLE') if fault_case=='recovery' else ('R003_BEFORE_STATUS',)
                for cut in barriers:
                    p=controller(work,rid,cut)
                    try:
                        public=publish(work,rid,q,gen)
                        must((public is not None)==(cut=='R003_DURABLE'),'wrong visibility at '+cut)
                        if fault_case=='change':
                            must(experiment.rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})=={'old':gen,'new':gen+1},'fault advance')
                            gen+=1
                    finally:
                        p.kill()
                        must(p.wait(timeout=15)==-signal.SIGKILL,'missing SIGKILL')
                    cuts.append(cut)
            controller(work,rid)
            out=publish(work,rid,q,gen)
            must(out and out==publish(work,rid,q,gen),'inconsistent publication')
            if out['internal_status']=='CLASS_RESULT_EXACT_TAG':
                must(ci.publish(work,rid,q,gen) is None,'strict reader accepted proof as fresh')
            refused(work,rid,q,gen+1)
            refused(work,rid,ci.coord(4,0,7,0),gen)
            if fault_case=='change' and rid==rows[-1][0]:
                refused(work,rid,q,gen-1)
            outputs.append(out)
    data=ci.stats(work)
    proofs=[json.loads(b) for (b,) in sql(work,'select body from r003_named_results order by rowid')]
    physical=[json.loads(b) for (b,) in sql(work,'select body from c76_results order by rowid')]
    saved=[json.loads(b) for (b,) in ci.sqlrows(work/'DECYZJE_KLIENTA.sqlite','select body from releases order by rowid')]
    must(outputs==saved and len(proofs)+len(physical)==len(rows),'result partition')
    events=[(s,n,json.loads(b)) for s,n,b in sql(work,"select seq,op,payload from events where domain='JOINT' order by seq")]
    def seq(op,rid):
        items=[s for s,n,b in events if n==op and (b.get('id')==rid or b.get('request_id')==rid)]
        must(len(items)<=1,'duplicate '+op+'/'+rid)
        return next(iter(items),None)
    trace={}
    for out in outputs:
        rid=out['request']
        ack=seq('DURABLE_ACK',rid)
        if ack is None:
            continue
        post=seq('PAID',rid+':POST')
        final=seq('R003_NAMED_RESULT',rid) if post is None else seq('76_RESULT_COMMITTED',rid)
        pend=seq('CROSS_PENDING',rid)
        must(pend<ack<final and (post is None or ack<post<final),'ack or verification out of order')
        trace[rid]=dict(selected=pend,acknowledged=ack,current_input_physical=post,final=final,kind=out['internal_status'])
    errs=[{'request':o['request_id'],'kind':e['kind'],'assumed':e['historical_label'],'actual':o['verified_label']}
          for o in physical for e in o['effects'] if not e['matches_verification']]
    return dict(outputs=outputs,proofs=proofs,physical_results=len(physical),trace=trace,errors=errs,measured=data,
                ledger_checks=ci.ledger_test(work/'DECYZJE_KLIENTA.sqlite'),cuts=cuts,
                context_fences=sum(n=='X_CONTEXT_FENCED' for _,n,_ in events),
                repairs=[(s,json.loads(d)['model_counts']) for s,d in sql(work,'select stage,data from l_repairs')],
                physical_post_ids=[b['id'] for _,n,b in events if n=='PAID' and b['id'].endswith(':POST')])


def conventional(work, conf, rows):
    work.mkdir()
    trace=work/'GIT_TRACE.jsonl'
    saved=[]
    hits=[]
    checks=[]
    with trace_to(trace):
        stages=GitStages({**conf,'objects':str(work/'objects'),'stage_cache':True,'checkout_cache':True})
        a,_=stages.mirror('plain/A')
        b,_=stages.verify(a)
        def request(q,gen,rid):
            for old,ov,r in saved:
                if gen==ov and full_tag(r) and (q==old or width_only(old,q)):
                    current,_=stages.verify(a)
                    must(current==b and r['refs_sha']==current['refs_sha'] and r['input']==current['input'],'plain input drift')
                    hits.append(rid)
                    return r
            r=stages.target(q,gen,b)
            saved.append((q,gen,r))
            return r
        for d,r in [(4,0),(1,0),(4,1)]:
            request(ci.coord(d,r),1,'diagnosis')
        for rid,g,q in rows:
            r=request(q,g,rid)
            checks.append([rid,g,r['head'],r['label'],r['git_name'],'RELEASE' if r['label']=='ALLOW' else 'HOLD'])
    counts=git_counts(trace)
    must(counts['describe']==len(saved),'plain trace reconciliation')
    return dict(outputs=checks,reused=hits,git_commands=counts)


def semantic(x):
    strict=x['strict']
    fresh=x['profile']
    def costs(a):
        return {r:{'origins':v['origins'],'wire':v['wire'],'git':v['git_commands'],'by_mode':v['by_mode']} for r,v in a['measured'].items()}
    def proof(p):
        return {k:p[k] for k in ('request_id','head','version_name','child_number','certificate','previous_checked_effect',
                                   'anchor_id','monitor_id','witness_id','fresh_physical_for_request')}
    return dict(rows=len(fresh['outputs']),strict=costs(strict),current=costs(fresh),
                baseline=x['plain']['git_commands'],baseline_with_proof=x['plain_proof'],
                outputs=[rowvals(o) for o in fresh['outputs']],proofs=[proof(p) for p in fresh['proofs']],
                first_errors=fresh['errors'],strict_trace=strict['trace'],
                trace={k:[v['kind'],v['current_input_physical'] is not None] for k,v in fresh['trace'].items()},
                cases=x['cases'],fences=fresh['context_fences'],parent=x['parent_native_sha256'])


def run(temp, destination):
    hist=read(HERE/'HISTORIA.json')
    conf={'bundle':str(HERE/'historia.bundle'),'refs':hist['refs'],'bundle_sha256':hist['bundle_sha256'],'source_id':ci.SOURCE}
    native=ROOT/'POMIARY'/'R002'/'IMAC_R002.zip'
    with zipfile.ZipFile(native) as z:
        receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
        must(z.testzip() is None and digest(z.read('WYNIK_NATYWNY.json'))==receipt['native_sha256'],'R002 native')
        ref=json.loads(z.read('WYNIK_NATYWNY.json'))['arms']['C81_CACHE_CHECKOUT']
    rows=ci.inputs()
    print('R003 pełny pomiar ze świeżym wynikiem każdego żądania',flush=True)
    strict=ci.run_arm(CODE,temp/'strict',experiment,conf,rows,True,True)
    must([rowvals(o) for o in strict['outputs']]==[rowvals(o) for o in ref['outputs']] and
         strict['trace']==ref['trace'] and strict['monitor_audit']==ref['monitor_audit'] and
         strict['wrong_internal_effects']==ref['wrong_internal_effects'],'reference iMac divergence')
    rid,g,q=rows[1]
    must(rowvals(publish(temp/'strict',rid,q,g))==rowvals(strict['outputs'][1]),'legacy strict read')
    print('R003 pełny pomiar z dowodem nazwy',flush=True)
    fresh=arm(temp/'named',conf,rows)
    base=ci.cached_baseline(conf,temp/'plain',rows,True)
    plain_proof=conventional(temp/'plain_proof',conf,rows)
    expected=[[rid,v,r['head'],r['label'],r['git_name'],'RELEASE' if r['label']=='ALLOW' else 'HOLD']
              for (rid,v,_),r in zip(rows,base['rows'])]
    must(expected==[rowvals(o) for o in fresh['outputs']]==[rowvals(o) for o in strict['outputs']]==plain_proof['outputs'],
         'independent physical Git full output')
    examples=[r for r in base['matrix']+base['rows'] if r['label']=='ALLOW' and not r['exact_tag']]
    must(any(p['head']==q['head'] and p['git_name']!=q['git_name'] for p in examples for q in examples),
         'missing nonexact head with different physical names')
    must(fresh['errors']==strict['wrong_internal_effects'] and fresh['context_fences']==strict['context_fences'] and
         all(fresh['measured']['TARGET']['by_mode'].get(k,0)==v for k,v in strict['measured']['TARGET']['by_mode'].items()
             if k!='AFTER_DURABLE_EFFECT'),'core mechanism divergence')
    must(fresh['proofs'] and fresh['measured']['TARGET']['git_commands']['describe']+len(fresh['proofs'])==
         strict['measured']['TARGET']['git_commands']['describe'],'missing process savings')
    rid=fresh['proofs'][0]['request_id']
    prefix=rows[:next(i+1 for i,row in enumerate(rows) if row[0]==rid)]
    print('R003 ponowny start i zmiana generacji między użyciem a publikacją',flush=True)
    rec=arm(temp/'recovery',conf,prefix,'recovery')
    stale=arm(temp/'generation',conf,prefix,'change')
    legacy=arm(temp/'legacy',conf,prefix,'legacy')
    must(not legacy['proofs'] and legacy['physical_post_ids'][-1]==rid+':POST' and
         [rowvals(o) for o in legacy['outputs']]==expected[:len(prefix)],'legacy caller lost a fresh physical result')
    must([rowvals(o) for o in rec['outputs']]==expected[:len(prefix)] and len(rec['proofs'])==1
         and rec['measured']['TARGET']['git_commands']['describe']==sum(rec['measured']['TARGET']['by_mode'].values()),
         'recovery duplicated output')
    actual=stale['outputs'][-1]
    ref_change=next(r for r in base['rows'] if r['head']==conf['refs']['ci-2-0'] and r['git_name']=='release-2-0')
    must(not stale['proofs'] and actual['generation']==2 and (actual['head'],actual['version_name'])==
         (ref_change['head'],ref_change['git_name']) and actual['version_name']!=rec['outputs'][-1]['version_name'],
         'old proof escaped generation change')
    tag=fresh['proofs'][0]['exact_tag']
    must(exact_tag_evidence('',tag['head'],tag['ref'][10:],0) is None and
         exact_tag_evidence(tag['head']+' refs/tags/trick-1-gabc',tag['head'],'trick-1-gabc',0) is None,'invalid tag')
    parts=ci.coord(1,0,7)
    must(width_only(parts,ci.coord(1,0,12)) and not width_only(parts,ci.coord(2,0,12)) and not width_only(parts,ci.coord(1,1,12))
         and not width_only(parts,ci.coord(1,0,12,0)) and not width_only(parts,ci.coord(1,0,0)), 'width scope')
    cases=dict(recovery=rec['cuts'],generation=stale['cuts'],forbidden_old_generation=rid,
               actual_name_after_advance=actual['version_name'],suffix_width_different=True,
               wrong_channel_revision_depth_width_rejected=True,old_reader_refused_attested=True,
               old_caller_has_fresh_result=True,duplicate_submit_idempotent=True,
               rejected_falsifications=challenges(temp/'named'/'MACHINE.sqlite',rid))
    result=dict(format=3,host=platform.system(),git=git('--version')[0],requests=len(rows),
                parent_native_sha256=digest(native.read_bytes()),strict=strict,profile=fresh,plain=base,
                plain_proof=plain_proof,cases=cases)
    ci.save(destination,result)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--wynik',type=Path,required=True)
    p.add_argument('--zachowaj-przebieg',type=Path)
    args=p.parse_args()
    out=args.wynik.resolve()
    must(not out.exists(),'wynik już istnieje')
    out.parent.mkdir(parents=True,exist_ok=True)
    if args.zachowaj_przebieg:
        w=args.zachowaj_przebieg.resolve()
        w.mkdir(parents=True,exist_ok=False)
        run(w,out)
    else:
        with tempfile.TemporaryDirectory(prefix='p1-r003-') as w:
            run(Path(w),out)
