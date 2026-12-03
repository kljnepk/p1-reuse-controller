"""Acceptance of bracket proofs, migration and an interrupted real delivery."""
import argparse
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protokol import ROOT, contract, sources, gtfs, check, canonical
from wznowienie import command, enqueue, invoke, kill_at, receipt_count, records, state
from odtworz import input_case


def setup(work, cfg, question, code):
    work.mkdir()
    (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
    job=dict(profile='gtfs_R006',question=question,feed=str(ROOT/'POMIAR_R006/GTFS.zip'),folder=str(work/'PRIVATE'))
    return gtfs.workers(code,work,cfg['schema'],job)


def inspect(code,work):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    from KERNEL_C6D import dg
    c=Controller(code,work)
    try:
        cert=c.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND label='ALLOW' AND status='ACTIVE'").fetchone()
        check(cert,'live certificate exists')
        box=json.loads(cert['box'])
        proof=json.loads(cert['proof'])
        model=json.loads(c.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(cert['revision'],)).fetchone()[0])
        src=c.c.execute('SELECT receipt_sha FROM paid WHERE id=?',(cert['source'],)).fetchone()[0]
        args=('ALLOW',cert['epoch'],cert['revision'],dg(model),src)
        def accepted(p,b):
            return c.j.verify_proof(p,b,*args)
        check(accepted(proof,box),'positive live proof')
        p=deepcopy(proof); del p['r010_scope']['sampling']
        check(not accepted(p,box),'missing bracket record')
        p=deepcopy(proof);p['r010_scope']['context']='inne'
        check(not accepted(p,box),'wrong context')
        witnesses=proof['r010_scope']['sampling']['cell_witnesses']
        line=next(i for i,(_,a,b) in enumerate(witnesses) if a!=b)
        p=deepcopy(proof);p['r010_scope']['sampling']['cell_witnesses'][line][2]=witnesses[line][1]
        check(not accepted(p,box),'two distinct physical neighbours required')
        outsider=next(q for q in c.sc.points() if q['trip']['member']==1 and c.sc.consensus(model,q)=='ALLOW')
        border=next(q for q in c.sc.points() if q['trip']['member']==2 and c.sc.consensus(model,q)=='ALLOW'
                    and c.sc._cell_number(q) not in box['cells'])
        for q in (outsider,border):
            extended={'kind':box['kind'],'cells':sorted(box['cells']+[c.sc._cell_number(q)])}
            p=deepcopy(proof);p.update(box=extended,points=len(extended['cells']))
            check(not accepted(p,extended),'foreign trip or boundary added beyond its anchors')
        right=witnesses[line][2]
        q=c.sc._point_for_cell(right)
        c.c.execute('BEGIN IMMEDIATE')
        try:
            deleted=c.c.execute('DELETE FROM u_checks WHERE coord=?',(canonical(q),)).rowcount
            check(deleted==1 and not accepted(proof,box),'missing physical endpoint invalidates actual proof')
        finally:
            c.c.rollback()
        check(accepted(proof,box),'restored endpoint')
    finally:
        c.close()


def geometry():
    sys.path.insert(0,str(ROOT/'KOD'))
    from SCHEMA_C70 import Schema
    import VALIDATION_R011 as gate
    cfg,_=contract('wszystkie_postoje')
    base=cfg['schema']
    def invalid(s):
        try: gate.validate(s)
        except AssertionError: return
        raise ValueError('invalid sampling contract accepted')
    for rule in [None,{'kind':'x','axis':'range.offset','calibration':[4,12]},
                 {'kind':gate.KIND,'axis':'trip.size','calibration':[4,12]},
                 {'kind':gate.KIND,'axis':'range.offset','calibration':[12,4]},
                 {'kind':gate.KIND,'axis':'range.offset','calibration':[4,4,12]},
                 {'kind':gate.KIND,'axis':'range.offset','calibration':[4,99]}]:
        s=deepcopy(base);s[gate.KEY]=rule;invalid(s)
    # Non-sorted numeric values and a non-leading axis test the mixed-radix cell storage.
    s=deepcopy(base); es=s['fields'];es[0],es[1]=es[1],es[0]
    axis=next(f for f in es if f['path']=='range.offset')
    axis['values']=[11,6,10,12,9,7,8,4,5]
    s[gate.KEY]['calibration']=[6,8,10]
    gate.validate(s);sc=Schema(s)
    q=lambda x,n:gtfs.point(x,n,14,2)
    ids=sorted(sc._cell_number(q(x,n)) for n in (2,3) for x in axis['values'] if (n,x)!=(3,8))
    mapped=gate.brackets(sc,ids)
    accepted={(sc._point_for_cell(i)['range']['length'],sc._point_for_cell(i)['range']['offset']) for i in mapped}
    check(accepted=={(2,i) for i in range(6,11)}|{(3,6),(3,10)},'no extrapolation, no crossing a hole or another row')
    return True


def migration(base,old,new):
    question,cfg,items=input_case(gtfs,'dwa_pola')
    work=base/'migration';db=work/'MACHINE.sqlite'
    with setup(work,cfg,question,old):
        invoke(old,work);enqueue(work,*items[0]);invoke(old,work)
        before=state(work);wire=receipt_count(work)
        kill_at(new,work,'R011_UPGRADE_BEFORE_COMMIT',lambda:check(state(work)==before,'open transaction visible'))
        check(state(work)==before and wire==receipt_count(work),'interrupted migration rolled back')
        body,stamp=records(db,'SELECT body,digest FROM c77_binding')[0]
        damaged=json.loads(body);damaged['RUNTIME_C71.py']='a'*64
        broken=canonical(damaged)
        def set_binding(raw,hashcode):
            with closing(sqlite3.connect(db)) as conn,conn:
                conn.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',(raw,hashcode))
        set_binding(broken,gtfs.digest(broken.encode()));untouched=state(work)
        failure=subprocess.run(command(new,work),capture_output=True,text=True)
        check(failure.returncode!=0 and 'R011_PREDECESSOR_c77_binding' in failure.stderr and state(work)==untouched,'foreign source pin')
        set_binding(body,stamp)
        invoke(new,work);invoke(new,work)
        after=state(work)
        check(all(after[k]==v for k,v in before.items() if k!='events' and not k.endswith('_binding')) and
              after['events'][:len(before['events'])]==before['events'] and wire==receipt_count(work),'unchanged history')
        check(records(db,"SELECT count(*) FROM events WHERE op='R011_VALIDATION_UPGRADE'")==[(1,)],'one upgrade')
        rid,q=items[2];enqueue(work,rid,q);invoke(new,work)
        record=json.loads(records(db,'SELECT body FROM c76_results WHERE request_id=?',(rid,))[0][0])
        check(record['status']=='PHYSICAL_RESULT' and record['verified_label']=='DENY' and not record['effects'],'default R010 scope on restart')
        changed=deepcopy(cfg)
        changed['schema']['validation_sampling']={'kind':'bracketed_axis_v1','axis':'range.offset','calibration':[8,10]}
        path=work/'PUBLIC_CONTRACT.json';path.write_text(canonical(changed))
        bad=subprocess.run(command(new,work),capture_output=True,text=True)
        check(bad.returncode!=0 and '70_RESTART_CONTRACT_OR_CODE_CHANGED' in bad.stderr,'refuse changed contract')
        path.write_text(canonical(cfg))
        invoke(new,work)


def run(old_root):
    with tempfile.TemporaryDirectory(prefix='p1-r011-bramy-') as tmp:
        base=Path(tmp);old=base/'old';current=base/'current'
        gtfs.cohort_code(old_root,old,0);gtfs.cohort_code(ROOT/'KOD',current,0)
        migration(base,old,current)
        name='wszystkie_postoje';new=base/'sampled';sources(ROOT/'KOD',new,name)
        cfg,items=contract(name);work=base/'praca'
        with setup(work,cfg,'all_stops',new):
            invoke(new,work);enqueue(work,*items[0])
            kill_at(new,work,'ACTIVE_OBSERVATION_DURABLE',lambda:None)
            invoke(new,work)
            subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_proof',str(new),str(work)],check=True)
            rid,q=items[1];enqueue(work,rid,q)
            kill_at(new,work,'REMOTE_COMMIT',lambda:None)
            invoke(new,work);before=receipt_count(work);invoke(new,work)
            ext=work/'LIVE_TARGET/PHYSICAL.sqlite'
            check(before==receipt_count(work) and records(ext,'SELECT count(*) FROM effects WHERE id LIKE ?',(rid+'%',))==[(1,)],
                  'once only across real interrupted delivery')
            got=json.loads(records(work/'MACHINE.sqlite','SELECT body FROM c76_results WHERE request_id=?',(rid,))[0][0])
            check(got['status']=='EFFECT_CONFIRMED' and got['verified_label']=='ALLOW','correct recovered answer')
            singular=records(ext,"SELECT count(*),count(DISTINCT id) FROM origins WHERE id LIKE '%/ACTIVE/%'")[0]
            check(singular[0]==singular[1]>0,'no repeated physical learning read')
        check(geometry(),'geometry and contract')
        return dict(real_sigkills=3,unchanged_migration_history=True,foreign_binding_refused=True,
                    old_default_results_retained=True,changed_contract_refused=True,
                    foreign_trip_and_boundary_refused=True,unobserved_endpoint_refused=True,changed_witness_refused=True,
                    verified_once_after_crash=True,geometry='fixed-other-fields, interior holes and no extrapolation')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_proof':
        inspect(Path(sys.argv[2]),Path(sys.argv[3]))
    else:
        p=argparse.ArgumentParser();p.add_argument('--rodzic',type=Path,required=True);p.add_argument('--wynik',type=Path,required=True)
        a=p.parse_args();gtfs.save(a.wynik,run(a.rodzic.resolve()));print('R011_BRAMY=OK',flush=True)
