"""Verify proof shape, historic recovery and transitions using the ordinary controller."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pomiar import ROOT, check, gtfs, inputs
from wznowienie import records, command, invoke, enqueue, kill_at, receipt_count, state
from protocol import canonical


def setup(folder,code,name):
    folder.mkdir()
    question,config,items=inputs(name)
    (folder/'PUBLIC_CONTRACT.json').write_text(canonical(config))
    job=dict(profile='gtfs_R006',question=question,feed=str(ROOT/'POMIAR_R006/GTFS.zip'),folder=str(folder/'PRIVATE'))
    return items, gtfs.workers(code,folder,config['schema'],job)


def result(work,rid):
    data=json.loads(records(work/'MACHINE.sqlite','SELECT body FROM c76_results WHERE request_id=?',(rid,))[0][0])
    return [data['status'],data['verified_label'],[[e['kind'],e['historical_label']] for e in data['effects']]]


def proof_check(code,work,paired):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    from KERNEL_C6D import dg, js
    import AUTHORITY_R010 as gate
    c=Controller(code,work)
    try:
        label = 'DENY' if paired else 'ALLOW'
        cert=c.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND label=? AND status='ACTIVE'",(label,)).fetchone()
        check(cert,'one active certificate')
        proof=json.loads(cert['proof'])
        box=json.loads(cert['box'])
        models=json.loads(c.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(cert['revision'],)).fetchone()[0])
        stamp=c.c.execute('SELECT receipt_sha FROM paid WHERE id=?',(cert['source'],)).fetchone()[0]
        rest=(cert['label'],cert['epoch'],cert['revision'],dg(models),stamp)
        check(c.j.verify_proof(proof,box,*rest),'recorded proof')
        from REPAIR_SCOPE_R009 import key
        fields=proof['r010_scope']['fields']
        admitted={tuple(v) for v in proof['r010_scope']['representatives']}
        target=next(q for q in c.sc.points() if key(q,fields) not in admitted and c.sc.consensus(models,q)==label)
        widened={'kind':box['kind'],'cells':sorted(set(box['cells'])|{c.sc._cell_number(target)})}
        check(not c.j.verify_proof(dict(proof,box=widened,points=len(widened['cells'])),widened,*rest),'wider tuple refused')
        no_scope={k:v for k,v in proof.items() if k!='r010_scope'}
        check(not c.j.verify_proof(no_scope,box,*rest),'missing scope')
        fake=dict(proof,r010_scope={**proof['r010_scope'],'context':'inne'})
        check(not c.j.verify_proof(fake,box,*rest),'foreign scope context')
        # Rebuild through make_proof; the genuine recorded points and anchors are left intact after rollback.
        data=json.loads(c.c.execute("SELECT data FROM l_repairs WHERE stage='DONE'").fetchone()[0])
        bad=dict(models[0],terms=[models[0]['terms'][0]])
        try:
            gate.proof_scope(c.sc,dict(data,models=[bad]),paired,[target],{js(target)})
        except AssertionError as exc:
            check('R010_RELATION_REQUIRED' in str(exc),'typed relational refusal')
        else:
            raise AssertionError('one field accepted')
        check(c.j.verify_proof(proof,box,*rest),'genuine proof still readable')
    finally:
        c.close()


def geometry():
    sys.path.insert(0,str(ROOT/'KOD'))
    from SCHEMA_C70 import Schema
    import AUTHORITY_R010 as gate
    from KERNEL_C6D import js
    fields=[dict(path=n,values=v,role='A',multiplier=1,offset=0,representative_fixed=f) for n,v,f in
            [('a',[0,1,2],True),('b',[0,1,2],True),('x',[0,1],False),('z',[1],False)]]
    g1={'terms':[{'field':'z','coefficient':1}],'value':1}
    m={'kind':'RELATIONAL_LINEAR','op':'<=','threshold':2,'g1':g1,
       'terms':[{'field':'a','coefficient':1},{'field':'x','coefficient':1}]}
    a={'a':0,'b':2,'x':0,'z':1}
    b={'a':2,'b':0,'x':1,'z':1}
    for kind in ('single_box','unanimous_cells_v1'):
        sc=Schema(dict(fields=fields,g1=g1,context='R010_TEST',point_budget=18,certificate_region=kind))
        data=dict(source={'coord':a},e2=b,models=[m],validations={'ALLOW':{'coord':a},'DENY':{'coord':b}})
        for both,labels in [(True,['ALLOW','DENY']),(False,['ALLOW'])]:
            observed={js(a),js(b)} if both else {js(a)}
            for label in labels:
                points=list(sc.box_points(gate.region(sc,data,label,both)))
                proof=gate.proof_scope(sc,data,both,points,observed)
                values={(q['a'],q['b']) for q in points}
                check(values<=({(0,2),(2,0)} if both else {(0,2)}) and
                      len(proof['representatives'])==(2 if both else 1),'joint tuple '+kind)
    return ['single_box','unanimous_cells_v1']


def check_locked(code,work):
    db=work/'MACHINE.sqlite'
    rec=records(db,'SELECT body,digest FROM c77_binding WHERE id=1')[0]
    damaged=json.loads(rec[0]);damaged['RUNTIME_C71.py']='0'*64
    def set_fields(body,sha):
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',(body,sha))
    s=canonical(damaged)
    set_fields(s,gtfs.digest(s.encode()))
    before=state(work)
    refusal=subprocess.run(command(code,work),capture_output=True,text=True,timeout=120)
    check(refusal.returncode!=0 and 'R010_PREDECESSOR_c77_binding' in refusal.stderr and state(work)==before,
          'foreign code binding / atomic rollback')
    set_fields(*rec)


def run(parent):
    with tempfile.TemporaryDirectory(prefix='p1-r010-wznow-') as td:
        base=Path(td)
        new=base/'r010';old=base/'r009'
        gtfs.cohort_code(ROOT/'KOD',new,0);gtfs.cohort_code(parent,old,0)
        for scenario in ('dwa_pola','kontrast'):
            work=base/scenario;items,services=setup(work,new,scenario)
            with services:
                invoke(new,work);enqueue(work,*items[0])
                if scenario=='kontrast':
                    for side in ('E1','E2'):
                        kill_at(new,work,'R009_SIDE_OBSERVED_BEFORE_RECORD_'+side,lambda:None)
                invoke(new,work)
                subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),
                                '_proof',str(new),str(work),str(int(scenario=='kontrast'))],check=True,timeout=180)
                if scenario=='kontrast':
                    paid=records(work/'LIVE_TARGET/PHYSICAL.sqlite',"SELECT id,count(*) FROM origins WHERE id LIKE '%/R009/SIDE/%' GROUP BY id ORDER BY id")
                    check([n for _,n in paid]==[1,1],'one physical replay per side')
        work=base/'stored';items,services=setup(work,old,'jedno_pole')
        with services:
            invoke(old,work)
            # Retain a historical contradictory external effect as well as its verified result.
            for rid,q in items[:3]:
                enqueue(work,rid,q);invoke(old,work)
            earlier=result(work,items[2][0]);before=state(work);wire=receipt_count(work)
            check(earlier[0]=='EFFECT_CONTRADICTED','historic error exists')
            kill_at(new,work,'R010_UPGRADE_BEFORE_COMMIT',lambda:check(state(work)==before,'uncommitted state'))
            check(before==state(work) and wire==receipt_count(work),'crash rollback')
            check_locked(new,work)
            invoke(new,work);invoke(new,work)
            after=state(work)
            check(all(after[k]==v for k,v in before.items() if k!='events' and not k.endswith('_binding')) and
                  after['events'][:len(before['events'])]==before['events'] and receipt_count(work)==wire,'intact history')
            check(result(work,items[2][0])==earlier and records(work/'MACHINE.sqlite',
                "SELECT count(*) FROM events WHERE op='R010_AUTHORITY_UPGRADE'")==[(1,)],'single migration')
        # Run on the same still-active R009 family at each real outbox boundary.
        examples={}
        for phase in ('READY_OLD','BATCH_READY','SEND_STARTED_DURABLE','REMOTE_COMMIT'):
            work=base/phase;items,services=setup(work,old,'dwa_pola')
            with services:
                invoke(old,work);enqueue(work,*items[0]);invoke(old,work)
                rid,q=items[2]
                check(not records(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT id FROM effects WHERE id=?',(rid,)), 'no initial effect')
                if phase=='READY_OLD':
                    invoke(new,work);enqueue(work,rid,q)
                else:
                    enqueue(work,rid,q);kill_at(old,work,phase,lambda:None)
                invoke(new,work)
                got=result(work,rid)
                total=records(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT count(*) FROM effects WHERE id=?',(rid,))[0][0]
                if phase in ('READY_OLD','BATCH_READY'):
                    check(got==['PHYSICAL_RESULT','DENY',[]] and total==0,'new or definitely unsent legacy use')
                    if phase=='BATCH_READY':
                        check(records(work/'MACHINE.sqlite','SELECT state FROM l_outbox WHERE request_id=?',(rid,))==[('CANCELLED',)],
                              'old unsent never dispatched')
                else:
                    check(total==1 and got==['EFFECT_CONTRADICTED','DENY',[['YCHILD','ALLOW']]],
                          'already-dispatched R009 id reconciled historically once')
                before=receipt_count(work);invoke(new,work)
                check(before==receipt_count(work),'restart repeated business operation')
                examples[phase]=dict(result=got,remote_effects=total)
        return dict(real_sigkills=6,geometry=geometry(),proof_tests=['same_slice','paired','wider_tuple','missing_scope',
                        'foreign_context','one_field'],old_boundary_results=examples,history_retained=earlier,
                    fresh_calls_during_completed_migration=0,one_replay_per_side=True,foreign_binding_refused=True)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_proof':
        proof_check(Path(sys.argv[2]),Path(sys.argv[3]),bool(int(sys.argv[4])))
    else:
        ap=argparse.ArgumentParser();ap.add_argument('--rodzic',type=Path,required=True);ap.add_argument('--wynik',type=Path,required=True)
        a=ap.parse_args();result=run(a.rodzic.resolve());gtfs.save(a.wynik,result);print('R010_WZNOWIENIE=OK',flush=True)
