"""Crash a live repair, resume its two readings, and migrate an actual R008 database."""
import argparse,json,os,signal,sqlite3,subprocess,sys,tempfile,time
from contextlib import closing
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(HERE))
from proby import check,save,protocol,cohort_code,workers,canonical,question


def records(db,sql,args=()):
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        return c.execute(sql,args).fetchall()


def enqueue(work,rid,q):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db,db:
        db.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,canonical(q)))


def command(code,work,fault=None):
    cmd=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)]
    return cmd+(['--fault',fault] if fault else [])


def invoke(code,work):
    r=subprocess.run(command(code,work),capture_output=True,text=True,timeout=420)
    check(r.returncode==0,r.stdout[-400:]+r.stderr[-1700:])


def kill_at(code,work,mark,inspect):
    with (work/(mark+'.log')).open('w') as f:
        proc=subprocess.Popen(command(code,work,mark),stdout=f,stderr=subprocess.STDOUT)
        try:
            flag=work/('FAULT_'+mark+'.json');deadline=time.monotonic()+120
            while not flag.exists():
                if proc.poll() is not None or time.monotonic()>=deadline:
                    raise ValueError('unreached '+mark+' '+(work/(mark+'.log')).read_text()[-1200:])
                time.sleep(.03)
            check(json.loads(flag.read_text())['pid']==proc.pid,'observed live process')
            inspect()
            proc.send_signal(signal.SIGKILL)
            check(proc.wait(timeout=12)==-signal.SIGKILL,'actual SIGKILL')
        finally:
            if proc.poll() is None:
                proc.kill();proc.wait()


def receipt_count(work):
    return [records(work/('LIVE_'+r)/'PHYSICAL.sqlite','SELECT count(*) FROM wire')[0][0] for r in ('A','B','TARGET')]


def state(work):
    db=work/'MACHINE.sqlite'
    return {t:records(db,'SELECT * FROM '+t+' ORDER BY rowid') for t in ('paid','c70_original','c70_initial','c76_results','issues','checkpoints','certificates','l_repairs','c70_binding','c71_binding','c74_binding','c77_binding','c78_binding','c81_binding','events')}


def with_work(base,name,code):
    work=base/name;work.mkdir();cfg,items=protocol('kontrast')
    (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
    job=dict(profile='gtfs_R006',question=question('kontrast'),feed=str(ROOT/'POMIAR_R006/GTFS.zip'),folder=str(work/'PRIVATE'))
    return work,items,workers(code,work,cfg['schema'],job)


def negative(code,work):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    from KERNEL_C6D import js,dg
    c=Controller(code,work)
    try:
        row=c.c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=2 AND label='DENY'").fetchone()
        box=json.loads(row['box']);proof=json.loads(row['proof'])
        family=json.loads(c.c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=2").fetchone()[0])
        anchor=c.c.execute('SELECT receipt_sha FROM paid WHERE id=?',(row['source'],)).fetchone()[0]
        args=('DENY',row['epoch'],2,dg(family),anchor)
        check(c.j.verify_proof(proof,box,*args),'positive control on actual proof')
        outside=next(q for q in c.sc.points() if q['trip']['member']==0 and c.sc.consensus(family,q)=='DENY')
        wider={'kind':box['kind'],'cells':sorted(set(box['cells'])|{c.sc._cell_number(outside)})}
        forged={**proof,'box':wider,'points':len(wider['cells'])}
        check(not c.j.verify_proof(forged,wider,*args),'third course cannot enter even if unanimously predicted')
        j=c.c.execute("select id,data from l_repairs where stage='DONE'").fetchone()
        data=json.loads(j['data']); del data['r009_sides']['E2']
        c.c.execute('BEGIN IMMEDIATE')
        try:
            c.c.execute('update l_repairs set data=? where id=?',(js(data),j['id']))
            check(not c.j.verify_proof(proof,box,*args),'missing opposite side must invalidate certificate')
        finally:c.c.rollback()
        check(c.j.verify_proof(proof,box,*args),'unmodified positive control after rollback')
    finally:c.close()


def run(old):
    with tempfile.TemporaryDirectory(prefix='p1-r009-restart-') as temp:
        base=Path(temp);new=base/'new';legacy=base/'old'
        cohort_code(ROOT/'KOD',new,False);cohort_code(old,legacy,False)
        w,items,services=with_work(base,'crash',new)
        db=w/'MACHINE.sqlite'
        with services:
            invoke(new,w)
            enqueue(w,*items[0])
            for side in ('E1','E2'):
                ident='REPAIR:1/R009/SIDE/'+side
                def snapshot():
                    check(records(w/'LIVE_TARGET/PHYSICAL.sqlite','SELECT count(*) FROM origins WHERE id=?',(ident,))==[(1,)]
                          and records(db,'SELECT count(*) FROM paid WHERE id=?',(ident,))==[(1,)],'real side already read')
                    data=json.loads(records(db,'SELECT data FROM l_repairs')[0][0])
                    check(ident not in data['evidence'],'not yet attached; cannot certify')
                kill_at(new,w,'R009_SIDE_OBSERVED_BEFORE_RECORD_'+side,snapshot)
            invoke(new,w)
            data=json.loads(records(db,'SELECT data FROM l_repairs')[0][0])
            for s in data['r009_sides'].values():
                check(data['evidence'].count(s['id'])==1 and records(w/'LIVE_TARGET/PHYSICAL.sqlite',
                      'SELECT count(*) FROM origins WHERE id=?',(s['id'],))==[(1,)],'idempotent side replay')
            check(records(db,"SELECT count(*) FROM events WHERE op='R009_SIDE_OBSERVED'")==[(2,)],'one attachment per side')
            call=subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_proof',str(new),str(w)],
                                capture_output=True,text=True,timeout=120)
            check(call.returncode==0,call.stderr[-2000:])
            before=receipt_count(w);invoke(new,w)
            check(receipt_count(w)==before,'no additional worker calls after completed repair')
        w,items,services=with_work(base,'old_db',legacy);db=w/'MACHINE.sqlite'
        with services:
            invoke(legacy,w);enqueue(w,*items[0]);invoke(legacy,w)
            old_state=state(w);prior_wire=receipt_count(w)
            kill_at(new,w,'R009_UPGRADE_BEFORE_COMMIT',lambda:check(state(w)==old_state,'uncommitted migration visible'))
            check(state(w)==old_state and receipt_count(w)==prior_wire,'rollback kept legacy records')
            damaged=json.loads(old_state['c77_binding'][0][1]);damaged['RUNTIME_C71.py']='0'*64
            from hashlib import sha256
            with closing(sqlite3.connect(db)) as c,c:
                c.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',
                          (canonical(damaged),sha256(canonical(damaged).encode()).hexdigest()))
            bad=subprocess.run(command(new,w),capture_output=True,text=True,timeout=90)
            check(bad.returncode and 'R009_PRIOR_BINDING_c77_binding' in bad.stderr,'foreign dependency not migrated')
            badstate=state(w);check(all(badstate[k]==v for k,v in old_state.items() if k!='c77_binding'),'atomic refusal')
            with closing(sqlite3.connect(db)) as c,c:
                c.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',old_state['c77_binding'][0][1:])
            invoke(new,w);invoke(new,w)
            after=state(w)
            check(all(after[k]==v for k,v in old_state.items() if k!='events' and not k.endswith('_binding')),
                  'unchanged old results, jobs, receipts, certificates and effects')
            check(after['events'][:len(old_state['events'])]==old_state['events'] and
                  records(db,"SELECT count(*) FROM events WHERE op='R009_VERIFIED_SCOPE_UPGRADE'")==[(1,)] and
                  receipt_count(w)==prior_wire,'upgraded once with preserved history')
            # A previously issued, wider certificate must not gain fresh permission on the third slice under R009.
            old_box=records(db,"SELECT id FROM certificates WHERE domain='JOINT' AND status='ACTIVE'")
            enqueue(w,'new-third',items[-3][1]);invoke(new,w)
            result=json.loads(records(db,"SELECT body FROM c76_results WHERE request_id='new-third'")[0][0])
            third={'label':result['verified_label'],'status':result['status'],'effects':[e['historical_label'] for e in result['effects']]}
        w,items,services=with_work(base,'pending_db',legacy);db=w/'MACHINE.sqlite'
        with services:
            invoke(legacy,w);enqueue(w,*items[0]);invoke(legacy,w)
            enqueue(w,'old-unsent-third',items[-3][1])
            def pending():
                check(records(db,"SELECT state FROM l_outbox WHERE request_id='old-unsent-third'")==[('INTENT',)],'real unsent old issue')
                check(not records(w/'LIVE_TARGET/PHYSICAL.sqlite',"SELECT id FROM effects WHERE id='old-unsent-third'"),'pending effect not committed')
            kill_at(legacy,w,'BATCH_READY',pending)
            invoke(new,w)
            check(records(db,"SELECT state FROM l_outbox WHERE request_id='old-unsent-third'")==[('CANCELLED',)],
                  'cancelled unverified old intent')
            check(records(db,"SELECT count(*) FROM events WHERE op='R009_UNSENT_OUTSIDE_LEGACY_SLICE'")==[(1,)],'one cancellation')
            out=json.loads(records(db,"SELECT body FROM c76_results WHERE request_id='old-unsent-third'")[0][0])
            check(out['status']=='PHYSICAL_RESULT' and out['verified_label']=='ALLOW' and out['effects']==[],
                  'physical fallback after cancelling old intent')
        check(third=={'label':'ALLOW','status':'PHYSICAL_RESULT','effects':[]},'no new effect outside historical validation')
        return dict(real_sigkills=4,unsent_old_intent_cancelled=True,immutable_legacy_history=True,zero_calls_on_migration=True,
                    both_sides_exactly_once=True,foreign_binding_refused=True,missing_side_refused=True,
                    expanded_certificate_refused=True,prior_active_certificates=len(old_box),continued=third)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_proof':
        negative(Path(sys.argv[2]),Path(sys.argv[3]))
    else:
        p=argparse.ArgumentParser();p.add_argument('--rodzic',type=Path,required=True);p.add_argument('--wynik',type=Path,required=True)
        a=p.parse_args();save(a.wynik,run(a.rodzic.resolve()))
