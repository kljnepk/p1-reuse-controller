"""Run the complete native controller, physical parser, matched baseline and scope challenge."""
import argparse
from collections import Counter
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CODE = ROOT/'KOD'
sys.path[:0] = [str(HERE), str(CODE), str(ROOT/'CI_GIT')]
from study_design import FIELDS, PROFILES, cases, contract, digest, encoded, protocol
from ARGPARSE_DOMAIN import SOURCE_SHA, ParserStages, arguments, check
from SCHEMA_C70 import Schema
from run_ci import workers
from delta_debug import reduce_case, projection
from PROBY import check_publication
from wznowienie import compare
import kolejnosc

SOURCE = HERE/'vendor'/'argparse_cpython.py'


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True)+'\n', encoding='utf-8')


def sql(path, query, args=()):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        return list(db.execute(query, args))


def invoke(code, work, tag):
    log = work/'controller.log'
    with log.open('ab') as stream:
        stream.write((tag+'\n').encode())
        stream.flush()
        proc = subprocess.run([sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),
                               '--work',str(work)],stdout=stream,stderr=subprocess.STDOUT,timeout=300)
    check(proc.returncode==0, 'controller '+tag+' '+log.read_text()[-2400:])

def published(work, rid, point):
    from OUTCOMES_C81 import stored
    path = work/'MACHINE.sqlite'
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as core:
        core.row_factory = sqlite3.Row
        core.execute('BEGIN')
        row = core.execute('select * from l_inbox where id=?',(rid,)).fetchone()
        if row is None or row['state']!='DONE':
            return None
        result = stored(core,row)
        ver = result['verified_observation']
        raw, = core.execute("select receipt from paid where id=? and domain='JOINT'",(ver['paid_id'],)).fetchone()
        check(digest(raw.encode()) == ver['receipt_sha'], 'uncertified receipt')
        physical = json.loads(raw)['join_receipt']
        check(result['request_id']==rid and result['coord']==point==physical['coord'] and
              physical['id']==ver['paid_id'] and result['verified_label']==physical['label'] and
              physical['version']==ver['generation']['version']==1 and physical['epoch']==ver['generation']['epoch'] and
              physical['parser_sha256']==SOURCE_SHA and physical['argv']==arguments(point)[0], 'binding mismatch')
    return {'id':rid,'point':point,'verified':physical['label'],'argv':physical['argv'],'parsed':physical['parsed'],
            'error':physical['parser_error'],'paid_id':physical['id'],'mode':result['historical_result']['mode'],
            'status':result['status'],'ok':result['ok'],'effects':[{k:e[k] for k in
            ('kind','historical_label','matches_verification','committed','compensated')} for e in result['effects']]}


def target_receipts(work):
    return [json.loads(row[0]) for row in sql(work/'LIVE_TARGET'/'PHYSICAL.sqlite','select receipt from origins order by seq')]


def family(db, schema):
    rev, raw, state = sql(db,"select revision,models,status from family where domain='JOINT' order by revision desc limit 1")[0]
    models = json.loads(raw)
    certificates = {lab:json.loads(box) for lab,box in sql(db,"select label,box from certificates where domain='JOINT' and revision=? and status='ACTIVE'",(rev,))}
    prediction = {}
    for rid, group, q in cases()[1:]:
        applicable = [lab for lab,box in certificates.items() if schema.contains(q,box)]
        check(len(applicable)<=1,'overlapping child classes')
        prediction[rid] = {'hypotheses':schema.consensus(models,q) if state=='ACTIVE' else None,
                           'certificate':next(iter(applicable),None)}
    return dict(revision=rev,state=state,models=models,model_sha256=digest(raw.encode()),
                certificates=certificates,prediction=prediction)


def execute(profile, code, work):
    spec = contract(profile)
    schema = Schema(spec['schema'])
    work.mkdir()
    save(work/'PUBLIC_CONTRACT.json',spec)
    db = work/'MACHINE.sqlite'
    def request(rid, group, q):
        with closing(sqlite3.connect(db)) as con, con:
            con.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,encoded(q)))
        check(published(work,rid,q) is None,'premature publication')
        invoke(code,work,rid)
        out = published(work,rid,q)
        check(out is not None and published(work,rid,q)==out,'missing or unstable outcome')
        return {**out, 'group':group}
    with workers(code, work, spec['schema'], {'source':str(SOURCE)}):
        invoke(code,work,'init')
        rows = cases()
        outputs = [request(*rows[0])]
        freeze = family(db,schema)
        check(freeze['state']=='ACTIVE' and freeze['revision']==2 and len(freeze['models'])>=2,'expected learned family')
        original = target_receipts(work)
        checks = check_publication(code,work,spec) if profile=='relation' else []
        before = digest(encoded(freeze).encode())
        save(work/'PRZED_NOWYMI_DANYMI.json',freeze)
        for row in rows[1:]:
            outputs.append(request(*row))
        check(digest(encoded(json.loads((work/'PRZED_NOWYMI_DANYMI.json').read_text())).encode())==before,'freeze changed')
        all_calls = target_receipts(work)
        physical = {r['id']:r for r in all_calls}
        check(len(physical)==len(all_calls) and len({o['paid_id'] for o in outputs})==len(rows),'non-unique target evidence')
        for out in outputs:
            rec = physical[out['paid_id']]
            check((rec['coord'],rec['label'],rec['parsed'],rec['argv'],rec['parser_sha256'])==
                  (out['point'],out['verified'],out['parsed'],out['argv'],SOURCE_SHA),'worker/publication mismatch')
        histories = {r:dict(sql(work/('LIVE_'+r)/'PHYSICAL.sqlite','select path,count(*) from wire group by path'))
                     for r in ('A','B','TARGET')}
        external = [json.loads(v) for v, in sql(work/'LIVE_TARGET'/'PHYSICAL.sqlite','select payload from effects order by rowid')]
        all_child = [o for o in outputs if any(e['kind']=='YCHILD' for e in o['effects'])]
        check(len(external)==len(all_child) and
              [(v['coord'],v['label']) for v in external]==[(o['point'],next(e['historical_label'] for e in o['effects'] if e['kind']=='YCHILD')) for o in all_child],
              'committed child without physical effect or duplicate')
        acks, = sql(db,"select count(*) from events where domain='JOINT' and op='DURABLE_ACK'")[0]
        check(acks==len(external),'ACK/worker mismatch')
        initial = [e for o in outputs for e in o['effects'] if e['kind']=='INITIAL_Y1']
        check(len(initial)==1 and initial[0]['committed'] and not initial[0]['matches_verification'],'lost original error')
        final_family = sql(db,"select revision,status from family where domain='JOINT' order by revision")
        final_certs = sql(db,"select revision,label,status from certificates where domain='JOINT' order by revision,label")
        parents = sql(db,"select domain,revision,status from certificates where domain like 'PREP_%' order by domain")
        replay = [dict(id=r['id'],mode=r['mode'],stage=r['replay']['stage'],patch=r['replay']['patch'],
                       label=r['label']) for r in original if r['mode']=='DELTA_SUBSET']
        check(len(replay)==15 and len({tuple(sorted(r['patch'])) for r in replay})==15 and
              {r['stage'] for r in replay}<={1,2} and len(parents)==2 and all(r[1:]==(1,'ACTIVE') for r in parents),'repair/parents')
    training = [(r['mode'],r['coord'],r['label']) for r in original]
    def counts(items):
        return dict(sorted(Counter(r['mode'] for r in items).items()))
    return dict(frozen=freeze, challenges=checks, training=training, training_by_mode=counts(original),
                target_calls=len(all_calls), target_by_mode=counts(all_calls), wire=histories,
                outputs=outputs,replay=replay,acks=acks,final_families=final_family,final_certificates=final_certs,parents=parents,
                external_effects=[(e['id'],e['coord'],e['label']) for e in external],
                target_ledger=[(r['id'],r['coord'],r['mode'],r['label']) for r in all_calls])


def direct(rows):
    # Independent construction of the held-out command lines and direct invocation of CPython.
    modspec = importlib.util.spec_from_file_location('control_argparse',str(SOURCE))
    module = importlib.util.module_from_spec(modspec)
    modspec.loader.exec_module(module)
    result = []
    for rid,_,q in rows:
        magnitude = (100000,42,73)[q['data']['sample']]
        spelling, exponent = q['number']['spelling'], q['number']['exponent']
        if spelling==0:
            if exponent:
                text = {100000:'1e5',42:'4.2e1',73:'7.3e1'}[magnitude]
            else:
                text = str(magnitude) + ('.0' if magnitude!=100000 else '')
        elif spelling==1:
            glyphs = {100000:'100_000',42:'4_2',73:'7_3'}[magnitude]
            text = ('10_0e3' if magnitude==100000 else glyphs+'e0') if exponent else glyphs+('' if magnitude==100000 else '.0')
        else:
            text = str(magnitude) + ('.e0' if exponent else '.')
        if q['number']['negative']:
            text = '-'+text
            magnitude = -magnitude
        flag = ('--Value','-a')[q['cli']['alias']]
        argv = [flag,text] if q['cli']['separate'] else [flag+'='+text]
        parser=module.ArgumentParser(prog='control',add_help=False,allow_abbrev=False,exit_on_error=False)
        parser.add_argument('-a','--Value',dest='number',type=float,required=True)
        try:
            number = parser.parse_args(argv).number
        except module.ArgumentError as exc:
            check(exc.message=='expected one argument','control diagnostic')
            number = None
        check(number is None or number==magnitude,'control value')
        result.append(dict(id=rid,argv=argv,parsed=number,label='DENY' if number is None else 'ALLOW'))
    return result


def semantics(result):
    summary = {}
    truth = {r['id']:r['label'] for r in result['direct']}
    for name, a in result['arms'].items():
        parts = {}
        for group in ('initial','decimal','other_spelling'):
            rows = [o for o in a['outputs'] if o['group']==group]
            effects = [e for o in rows for e in o['effects']]
            parts[group] = dict(requests=len(rows),children=sum(e['kind']=='YCHILD' for e in effects),
                                wrong_effects=sum(not e['matches_verification'] for e in effects),
                                fallback=sum(o['mode']=='PHYSICAL_FALLBACK' for o in rows),
                                verified_correct=sum(o['verified']==truth[o['id']] for o in rows))
        summary[name] = dict(groups=parts,training=sum(a['training_by_mode'].values()),total=a['target_calls'],
                             by_mode=a['target_by_mode'],wire=a['wire'],family=a['frozen']['model_sha256'],
                             models=len(a['frozen']['models']),checks=a['challenges'],final_family=a['final_families'],
                             used_before_first_target=a['used_before_target'],coverage=a['coverage'],
                             final_certificates=a['final_certificates'],parents=a['parents'],
                             published=[(o['id'],o['mode'],o['verified'],o['status'],o['ok']) for o in a['outputs']])
    return json.loads(json.dumps(dict(arms=summary,ddmin=result['ddmin'],direct=result['direct'],
                                     checkpoint_control=result['checkpoint_control'],protocol=result['protocol_sha256'],parser=SOURCE_SHA)))


def measure(work):
    os.environ['LC_ALL'] = os.environ['LANGUAGE'] = 'C'
    p = HERE/'PROTOKOL.json'
    check(encoded(json.loads(p.read_text()))==encoded(protocol()),'protocol mismatch')
    check(digest(SOURCE.read_bytes())==SOURCE_SHA,'CPython source')
    # Previous authority and region constructor, unchanged from the installed R003 package.
    legacy = work/'kod_prostokat'
    shutil.copytree(CODE,legacy,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    for n,h in {'SCHEMA_C70.py':'308f8d8dd454a3a3075f4e09a6e9c5025077ded62af6bcdaea6a78b517e37cf4',
                'RUNTIME_C74.py':'4d3a7909a7e77091404ed1cda35421ede8c4cae73fb3fa4f28a3871d9e2fb8b6'}.items():
        old = ROOT/'KOD_GIT_R003'/n
        check(digest(old.read_bytes())==h,'R003 '+n)
        shutil.copyfile(old,legacy/n)
    rows = cases()
    baseline = reduce_case(FIELDS,SOURCE)
    dd_initial = len(baseline['queries'])
    frozen_dd = {rid:projection(baseline['minimal'],q) if q['number']['spelling']==0 else None for rid,_,q in rows[1:]}
    save(work/'DDMIN_ZAMROZONY.json',frozen_dd)
    arms = {}
    for name in PROFILES:
        print('R004 pomiar '+name,flush=True)
        arms[name] = execute(name,legacy if name=='rectangle' else CODE,work/name)
        arms[name]['used_before_target'] = kolejnosc.verify(work/name, arms[name])
        arms[name]['coverage'] = kolejnosc.coverage(contract(name), arms[name])
    check(all(v['training']==arms['rectangle']['training'] and v['frozen']['models']==arms['rectangle']['frozen']['models'] for v in arms.values()),'different training or model family')
    print('R004 porównanie kosztu tych samych 15 prób',flush=True)
    replay_control = compare(work,arms['relation']['training'],contract('relation'),SOURCE)
    ref = direct(rows)
    for arm in arms.values():
        check([(x['id'],x['argv'],x['verified'],x['parsed']) for x in arm['outputs']]==[(x['id'],x['argv'],x['label'],x['parsed']) for x in ref],'independent physical mismatch')
    # Execute every post-check for ddmin plus the same eight fallback parses with its own counter.
    stages = ParserStages({'source':SOURCE})
    asset = stages.prepare()
    baseline_results = [stages.target(q,1,asset) for _,_,q in rows[1:]]
    check([b['label'] for b in baseline_results]==[r['label'] for r in ref[1:]],'baseline physical')
    def scheduled_monitors(profile):
        return [(rid,q,label) for rid,q,mode,label in arms[profile]['target_ledger'] if mode=='GUARD_CANARY']
    same_monitors = scheduled_monitors('relation')
    check(same_monitors==scheduled_monitors('rectangle') and len(same_monitors)==len(rows),'canary schedule')
    monitor_outputs = [stages.target(q,1,asset)['label'] for _,q,_ in same_monitors]
    check(monitor_outputs==[label for _,_,label in same_monitors],'baseline monitor mismatch')
    estimates = [frozen_dd[r['id']] for r in ref[1:]]
    dd = {'fields':baseline['minimal'],'training_calls':dd_initial,'physical_with_checks':dd_initial+len(baseline_results),
          'same_monitor_calls':len(same_monitors),'physical_with_checks_and_same_monitors':dd_initial+len(baseline_results)+len(monitor_outputs),
          'without_postcheck_calls_calculated':dd_initial+estimates.count(None),'predicted':sum(v is not None for v in estimates),
          'wrong_predictions':sum(v is not None and v!=r['label'] for v,r in zip(estimates,ref[1:])), 'fallback':estimates.count(None),
          'baseline_trace':baseline['queries']}
    return dict(host=platform.system(),python=platform.python_version(),arch=platform.machine(),protocol_sha256=digest(p.read_bytes()),
                parser_sha256=SOURCE_SHA,arms=arms,ddmin=dd,direct=ref,checkpoint_control=replay_control)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--wynik',type=Path,required=True)
    ap.add_argument('--roboczy',type=Path)
    args=ap.parse_args()
    if args.roboczy:
        args.roboczy.mkdir(exist_ok=False,parents=True)
        output=measure(args.roboczy.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='p1-r004-') as tmp:
            output=measure(Path(tmp))
    output['summary']=semantics(output)
    save(args.wynik,output)
    print('R004_POMIAR=ZAKONCZONY',flush=True)

if __name__=='__main__':
    main()
