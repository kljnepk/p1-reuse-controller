"""Run current R010 on prior file and CPython parser workloads and independently check their answers."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]


def check(ok,reason):
    if not ok:
        raise ValueError('R010 '+reason)


def files(base):
    sys.path[:0]=[str(ROOT/'RDZEN_R005'),str(ROOT/'RDZEN_R009')]
    import uruchom as task
    import regresja as recent
    from audyt import direct_read, rows
    from odbior import canonical_sha
    ref=json.loads((ROOT/'POMIARY/RDZEN_R005/ODBIOR.json').read_text())['cases']
    comparison={}
    for name in task.SCENARIOS:
        work=base/name
        if name=='replacement':
            summary=recent.replacement(work)
            with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
                families=[len(json.loads(v)) for (v,) in db.execute("SELECT models FROM family WHERE domain='JOINT' ORDER BY revision")]
                split=db.execute('SELECT before_h,after_h,paid_id FROM v_clarifications').fetchone()
                before,after=(len(json.loads(v)) for v in split[:2])
                mark=db.execute("SELECT seq FROM events WHERE op='V_FAMILY_REVOKED'").fetchone()[0]
                switched=db.execute("SELECT seq FROM events WHERE op='FAMILY_PUBLISHED' ORDER BY seq DESC LIMIT 1").fetchone()[0]
                check((before,after)==(8,4) and mark<switched and split[2]=='dispute:FALLBACK','physical dispute and replacement')
            comparison[name]=dict(summary=summary,families=families,old_revoked_before_new=True)
            continue
        run=task.run_case(work,name)
        for item in run['outputs']:
            check(direct_read(work/'PRIVATE/pliki',item['point'])==(item['label'],item['read']),'file output')
        for row in rows(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT receipt FROM origins ORDER BY seq'):
            item=json.loads(row['receipt'])
            check(direct_read(work/'PRIVATE/pliki',item['coord'])==(item['label'],item['read_evidence']),'actual bytes')
        if name!='active':
            run['audit']=task.audit(work,name,run)
            check(canonical_sha(run)==ref[name]['evidence_sha256'],'prior R005 trace '+name)
            comparison[name]=dict(matched_raw_evidence=canonical_sha(run),requests=len(run['outputs']),interruptions=len(run['faults']))
        else:
            q=rows(work/'MACHINE.sqlite','SELECT data FROM l_repairs')
            data=json.loads(q[0]['data'])
            frozen={f['field']:f['coefficient'] for f in data['models'][0]['terms']}
            check(data['model_counts']==[8,4,2,1] and frozen=={'file.extent':1,'range.offset':-1,'range.length':-1},
                  'active three-field rule')
            check(len(run['outputs'])==28 and all(x['ok'] for x in run['outputs'][1:]),'28 confirmed byte reads')
            comparison[name]=dict(verified=28,model_counts=data['model_counts'],relation=frozen,
                 children=sum(x['mode']=='YCHILD_REUSE' for x in run['outputs']),preserved=run['parents_and_E1_preserved'])
    return comparison


def parser(base):
    sys.path.insert(0,str(ROOT/'RDZEN_R004'))
    import uruchom as task
    cases=task.cases()
    check(task.digest(task.SOURCE.read_bytes())==task.SOURCE_SHA,'CPython source file')
    oracle=task.direct(cases)
    result={}
    for profile in task.PROFILES:
        work=base/profile;work.mkdir()
        spec=task.contract(profile)
        task.save(work/'PUBLIC_CONTRACT.json',spec)
        observed=[]
        with task.workers(task.CODE,work,spec['schema'],{'source':str(task.SOURCE)}):
            task.invoke(task.CODE,work,'init')
            for (rid,_,q),reference in zip(cases,oracle):
                with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
                    db.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,task.encoded(q)))
                check(task.published(work,rid,q) is None,'publication before processed')
                task.invoke(task.CODE,work,rid)
                record=task.published(work,rid,q)
                check((record['id'],record['argv'],record['verified'],record['parsed'])==
                      (reference['id'],reference['argv'],reference['label'],reference['parsed']),'direct parse')
                observed.append(record)
            subset=[r for r in task.target_receipts(work) if r['mode']=='DELTA_SUBSET']
            check(len(subset)==len({tuple(sorted(r['replay']['patch'])) for r in subset})==15,'actual subset executions')
        result[profile]=dict(verified=len(observed),subsets=len(subset),
                initial=sum(e['kind']=='INITIAL_Y1' and not e['matches_verification'] for r in observed for e in r['effects']),
                wrong_after=sum(e['kind']=='YCHILD' and not e['matches_verification'] for r in observed for e in r['effects']),
                children=sum(r['mode']=='YCHILD_REUSE' for r in observed))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--profil',required=True,choices=['pliki','parser']);p.add_argument('--wynik',type=Path,required=True)
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r010-regresja-') as temp:
        data=(files if args.profil=='pliki' else parser)(Path(temp))
    args.wynik.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    print('R010_REGRESJA='+args.profil,flush=True)
