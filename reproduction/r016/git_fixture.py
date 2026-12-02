"""Generate eight public Git commits and run the original release-gate experiment."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
REPO=HERE.parents[1]
ROOT=REPO/'r016'
sys.path.insert(0,str(HERE.parent))
from verify import materialize


def fixture(work):
    bare=work/'fixture.git'
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0',
               GIT_AUTHOR_NAME='P1 public fixture',GIT_COMMITTER_NAME='P1 public fixture',
               GIT_AUTHOR_EMAIL='fixture@example.invalid',GIT_COMMITTER_EMAIL='fixture@example.invalid',
               GIT_AUTHOR_DATE='2000-01-01T00:00:00+00:00',GIT_COMMITTER_DATE='2000-01-01T00:00:00+00:00',
               LC_ALL='C')
    def git(args,data=None):
        out=subprocess.run(['git','-c','core.hooksPath='+os.devnull,'-c','gc.auto=0','-c','pack.threads=1',*map(str,args)],
                           input=data,env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        return out.stdout.decode().strip()
    git(['init','--bare','--object-format=sha1','--initial-branch=fixture',bare])
    def command(*args,data=None):
        return git(['--git-dir',bare,*args],data)
    refs={}
    for generation in (1,2):
        parent=[]
        for revision in range(4):
            name=f'ci-{generation}-{revision}'
            blob=command('hash-object','-w','--stdin',data=(name+'\n').encode())
            tree=command('mktree',data=f'100644 blob {blob}\trevision.txt\n'.encode())
            oid=command('commit-tree',tree,*parent,'-m',name)
            command('update-ref','refs/heads/'+name,oid)
            refs[name]=oid
            if revision==0 or (generation,revision)==(2,2):
                command('update-ref',f'refs/tags/release-{generation}-{revision}',oid)
            parent=['-p',oid]
    bundle=work/'public.bundle'
    command('bundle','create',bundle,'--branches','--tags')
    return bundle,refs


def verify_profile(work):
    sys.path.insert(0,str(ROOT/'CI_GIT'))
    import run_ci as ci
    from checks import cache_tests, schema_test, shallow_cache_tests
    from proba_monitorow import measure
    from git_stages import must
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        bundle,refs=fixture(tmp)
        expected=json.loads((HERE/'git-refs.json').read_bytes())
        must(refs==expected,'public Git fixture object IDs')
        conf={'refs':refs,'bundle':str(bundle),'source_id':ci.SOURCE,
              'bundle_sha256':hashlib.sha256(bundle.read_bytes()).hexdigest()}
        code=tmp/'code'
        n=materialize('KOD_GIT_R003',code)
        sys.path[:0]=[str(code),str(ROOT/'REFERENCJA_C81/PRZYKLAD_ZTM')]
        import experiment
        controls=schema_test(ci.contract()['schema'],ci.coord(4,0))
        controls+=cache_tests(conf,tmp/'cache-controls',ci.coord(4,0))
        controls+=shallow_cache_tests(conf,tmp/'shallow',ci.coord(4,0))
        rows=ci.inputs()
        baseline=ci.cached_baseline(conf,tmp/'baseline',rows)
        cached=ci.cached_baseline(conf,tmp/'baseline-cached',rows,True)
        keys=('head','git_name','label')
        physical=[[row[k] for k in keys] for row in baseline['rows']]
        must(physical==[[row[k] for k in keys] for row in cached['rows']],'direct Git replay')
        hist=json.loads((ROOT/'POMIARY/R001/ODBIOR.json').read_bytes())['profiles']['C81_CACHE']['decisions']
        historical=[[row[i] for i in (0,1,3,5,6)] for row in hist]
        arms={}
        for name,opt,checkout in [('plain',False,False),('cache',True,False),('checkout',True,True)]:
            print('Git controller',name,flush=True)
            data=ci.run_arm(code,tmp/name,experiment,conf,rows,opt,checkout)
            answers=data['outputs']
            must(len(answers)==len(physical) and [[v['head'],v['version_name'],v['git_label']] for v in answers]==physical,
                 'controller disagrees with direct Git')
            must([[v[k] for k in ('request','generation','git_label','decision','mode')] for v in answers]==historical,
                 'behaviour differs from the original history')
            must(all(v['decision']!='RELEASE' or v['git_label']=='ALLOW' for v in answers),'unverified release')
            arms[name]=data
        must(all(arm['trace']==arms['plain']['trace'] and arm['monitor_audit']==arms['plain']['monitor_audit']
                 for arm in arms.values()),'caches changed controller observations')
        counter=measure(code,tmp,experiment,conf,arms['checkout'])
        return dict(fixture='p1-public-linear-history-v1',materialized_files=n,refs=refs,
                    clients_per_arm=len(rows),arms=list(arms),checks=controls,
                    false_releases=0,stages_skipped_in_control=len(counter['confirmed_imac_r001_stream']['skipped']),
                    changed_ref=counter['other_git_history']['changed_ref'])

