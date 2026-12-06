"""Run a scientific profile in its own interpreter to isolate original module names."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
ROOT = REPO/'r016'
sys.path.insert(0, str(HERE))
from verify import member, sha
from r006_ready import run_measure_with_atomic_ready


def read(path):
    return json.loads(path.read_bytes())


def same(actual, expected, what):
    # JSON round-trip canonicalises tuples returned by the laboratory code.
    if json.loads(json.dumps(actual)) != expected:
        raise ValueError(f'{what} differs from its reference')


def expected(version):
    return read(REPO/'evidence/reference'/f'{version}.json')['expected']


def run_script(script, *args):
    subprocess.run([sys.executable,'-I','-B','-S',str(script),*map(str,args)], check=True)


def profile_tree(version, dest):
    files = read(REPO/'provenance'/f'{version}-profile.json')['files']
    dest.mkdir()
    for name, row in files.items():
        src = member(REPO, row['from'])
        if sha(src) != row['sha256']:
            raise ValueError(f'Changed {version} dependency: {name}')
        out = dest/name
        if not out.resolve().is_relative_to(dest.resolve()):
            raise ValueError(name)
        out.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src,out)


def service_profile(profile, work):
    name, directory, script, ref = {
        'classes':('ordinary','KLASY_R014','scope_trial.py','KLASY_R014/LINUX/ordinary.json'),
        'values':('blad','WARTOSC_R013','measure.py','WARTOSC_R013/LINUX/blad.json'),
        'files':('pliki','RDZEN_R010','regresja_r010.py','RDZEN_R010/LINUX/pliki.json'),
    }[profile]
    out = work/'trace.json'
    run_script(ROOT/directory/script, '--profil',name,'--wynik',out)
    actual, reference = read(out), read(ROOT/'POMIARY'/ref)
    if profile=='classes':
        same(actual['portable'],reference['portable'],name)
        return actual['portable']
    same(actual,reference,name)
    if profile=='values':
        return dict(requests=len(actual['rows']), target_calls=actual['total_reads'])
    return actual


def r016(work):
    sys.path.insert(0,str(ROOT/'POMIAR_R016'))
    import run as acceptance
    from plan_r015 import laboratory, check
    from study import CASES, FIXTURE_SHA, measure
    from recovery import run as migrate
    from next_request import run as next_client
    with tempfile.TemporaryDirectory() as td:
        tmp=Path(td)
        new,old=tmp/'r016',tmp/'r015'
        check(laboratory(new)==FIXTURE_SHA,'experimental service pin')
        shutil.copytree(new,old)
        for file in ('LOCAL_UPGRADE_R014.py','VALUE_CONTROLLER_R013.py'):
            shutil.copyfile(ROOT/'POMIARY/R016/R015/KOD'/file,old/file)
        baseline=expected('r016')
        results={}
        for name in acceptance.PHASES:
            print('R016',name,flush=True)
            test=tmp/name
            test.mkdir()
            if name in CASES:
                trace=measure(name,new,test)
            elif name in ('wznowienie','inna_wersja'):
                trace=migrate(old,new,test,context=name=='inna_wersja')
            elif name=='kolejny_klient':
                trace=next_client(old,new,test)
            else:
                script,profile=(('WARTOSC_R013/measure.py','blad') if name=='typ_bledu' else ('KLASY_R014/scope_trial.py','ordinary'))
                run_script(ROOT/script,'--profil',profile,'--wynik',test/'source.json')
                trace=read(test/'source.json')
            result=acceptance.verify(name,trace)
            # parent_* is recorded historical context added by the native summarizer.
            standard={k:v for k,v in baseline[name].items() if not k.startswith('parent_')}
            same(result,standard,name)
            (work/(name+'.json')).write_text(json.dumps(trace))
            results[name]=result
        return results


def r017(work):
    sources = HERE/'r017'
    sys.path.insert(0,str(sources))
    import audyt
    rows={}
    for name in audyt.PHASES:
        print('R017',name,flush=True)
        rows[name]=audyt.phase(ROOT,sources,work,name)
    result=audyt.assess(ROOT,rows)
    same(result,expected('r017'),'six R017 phases')
    return result


def r018(work,sql):
    sources=HERE/'r018'
    sys.path.insert(0,str(sources))
    import sql_trial
    import polityka
    ref=expected('r018')
    values={}
    if sql:
        for layout in ('simple','expanded'):
            out=work/(layout+'.json')
            run_script(sources/'sql_trial.py',ROOT,out,layout)
            row=read(out)
            measured=dict(summary=sql_trial.result_metrics(row['data']),classic_active=sql_trial.autonomous(layout))
            same(measured,ref['sql'][layout],layout)
            same(measured,{'summary':row['summary'],'classic_active':row['classic_active']},'raw SQL evidence')
            values[layout]=measured
        return values
    for name,script in [('polityka','polityka.py'),('dostep','niedostepnosc.py')]:
        out=work/(name+'.json')
        run_script(sources/script,ROOT,out)
        raw=read(out)
        result=polityka.verify(raw['rows']) if name=='polityka' else raw
        same(result,ref[name],name)
        if name=='polityka':
            same(result,raw['summary'],'policy receipts')
        values[name]=result
    return values


def parser(work):
    with tempfile.TemporaryDirectory() as td:
        tree=Path(td)/'r012'
        profile_tree('r012',tree)
        sys.path.insert(0,str(tree/'PARSER_R012'))
        import run
        refs=read(tree/'POMIARY/PARSER_R012/ODBIOR.json')
        phases={}
        for name in run.PANELS:
            out=work/(name+'.json')
            run_script(tree/'PARSER_R012/experiment.py','--profil',name,'--wynik',out)
            data=read(out)
            run.phase_check(name,data,refs)
            phases[name]=data
        return run.summary(phases)


def gtfs(work):
    with tempfile.TemporaryDirectory() as td:
        tree=Path(td)/'r006'
        profile_tree('r006',tree)
        out=work/'trace.json'
        overlay=run_measure_with_atomic_ready(REPO,tree,tree/'POMIAR_R006/measure.py',out)
        print('R006_READY_ATOMIC_RUNTIME='+json.dumps(overlay,sort_keys=True),flush=True)
        run_script(tree/'POMIAR_R006/accept.py',out,tree/'POMIARY/POMIAR_R006/ODBIOR.json')
        data=read(out)
        return {question:{arm:{'verified':value['verified'],'wrong_effects':len(value['wrong_effects']),
                               'labels_digest':value['labels_digest']}
                          for arm,value in panel['semantics'].items()} for question,panel in data['questions'].items()}


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=['classes','values','files','r016','r017','sql','policy','parser','gtfs','git','quickstart'])
    p.add_argument('--work',type=Path,required=True)
    args=p.parse_args()
    work=args.work.resolve()
    if work.is_relative_to(REPO) or work.exists():
        p.error('Choose a new work directory outside this checkout')
    work.mkdir(parents=True,mode=0o700)
    name=args.profile
    if name in ('classes','values','files'):
        result=service_profile(name,work)
    elif name in ('sql','policy'):
        result=r018(work,sql=name=='sql')
    elif name=='git':
        sys.path.insert(0,str(HERE/'r016'))
        from git_fixture import verify_profile
        result=verify_profile(work)
    elif name=='quickstart':
        run_script(HERE/'r016/quickstart.py','--example','--work',work/'client')
        result=read(work/'client/example.json')
    else:
        result={'r016':r016,'r017':r017,'parser':parser,'gtfs':gtfs}[name](work)
    (work/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=False)+'\n')
    print(f'PASS {name}: {work / "summary.json"}',flush=True)
