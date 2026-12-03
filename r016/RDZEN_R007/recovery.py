"""Repair qualification with live file services, real process deaths and disposable SQLite ledgers."""
from contextlib import closing,contextmanager
import json
import os
from pathlib import Path
import signal
import shutil
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from common import ROOT,PARENT_CODE,canonical,check,digest,workers
sys.path.append(str(ROOT/'RDZEN_R005'))
from protokol import contract as file_contract, coord, materialize as file_bank

def records(path,sql,args=()):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        return c.execute(sql,args).fetchall()

def enqueue(work,ident,q):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c,c:
        c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(ident,canonical(q)))

def tables(work):
    db=work/'MACHINE.sqlite'
    return dict(rows=records(db,'SELECT request_id,body,digest,event_seq FROM c76_results ORDER BY request_id'),
                events=records(db,"SELECT seq,payload FROM events WHERE op='76_RESULT_COMMITTED' ORDER BY seq"),
                origins={r:len(records(work/('LIVE_'+r)/'PHYSICAL.sqlite','SELECT id FROM origins')) for r in ('A','B','TARGET')},
                effects=len(records(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT id FROM effects')))

@contextmanager
def file_services(work,code):
    cfg=file_contract('active')
    work.mkdir()
    (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
    bank=work/'PRIVATE'/'files'
    job={'profile':'file_read_R005','folder':str(bank),'bank_id':'R007_VERIFIED_FILE_BANK'}
    with workers(code,work,cfg['schema'],job):
        file_bank(bank)
        yield

def cmd(code,work):
    return [sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)]

def start(code,work,extra=(),refusal=None):
    p=subprocess.run(cmd(code,work)+list(extra),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
    log=p.stdout.decode(errors='replace')
    if refusal is None:
        check(p.returncode==0,'controller '+log[-1800:])
    else:
        check(p.returncode!=0 and refusal in log,'expected refusal '+refusal+' '+log[-1300:])
    return log

def kill_at(code,work,boundary,inspect):
    marker=work/('FAULT_'+boundary+'.json')
    log=work/('at-'+boundary+'.log')
    with log.open('wb') as fh:
        p=subprocess.Popen(cmd(code,work)+['--fault',boundary],stdout=fh,stderr=subprocess.STDOUT)
        try:
            limit=time.monotonic()+100
            while not marker.exists():
                check(p.poll() is None and time.monotonic()<limit,'fault boundary '+boundary+' '+log.read_text()[-1700:])
                time.sleep(.015)
            body=json.loads(marker.read_text())
            check(body['pid']==p.pid and body['where']==boundary,'live process identity')
            before=inspect()
            p.send_signal(signal.SIGKILL)
            check(p.wait(timeout=10)==-signal.SIGKILL,'real process kill')
            return before
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()

def crash_points(base,code):
    proof=[]
    for boundary in ('RESULT_BEFORE_DURABLE','R007_EVENT_BEFORE_RESULT','R007_RESULT_BEFORE_COMMIT','RESULT_DURABLE'):
        work=base/('kill-'+boundary)
        with file_services(work,code):
            start(code,work)
            enqueue(work,'one',coord(0,1,4,1))
            before=kill_at(code,work,boundary,lambda:tables(work))
            visible=int(boundary=='RESULT_DURABLE')
            check(len(before['rows'])==len(before['events'])==visible,'atomic visibility '+boundary)
            check(tables(work)==before,'kill leaves only committed items')
            start(code,work,['--result','one'])
            completed=tables(work)
            check(len(completed['rows'])==len(completed['events'])==1,'one committed result and event')
            check(completed['rows'][0][3]==completed['events'][0][0] and json.loads(completed['rows'][0][1])['verified_label']=='ALLOW','event binding after restart')
            check(completed['origins']==before['origins'] and completed['effects']==before['effects'],'restart without replaying external work')
            start(code,work,['--result','one'])
            check(completed==tables(work),'second restart is idempotent')
            proof.append(dict(boundary=boundary,visible_before_kill=visible,results_after=1,events_after=1,extra_origins=0,extra_effects=0))
    return proof

def legacy_copy(work,dest):
    dest.mkdir()
    shutil.copyfile(work/'PUBLIC_CONTRACT.json',dest/'PUBLIC_CONTRACT.json')
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as source, closing(sqlite3.connect(dest/'MACHINE.sqlite')) as target:
        source.backup(target)
    for role in ('A','B','TARGET'):
        relative=Path('LIVE_'+role)/'READY.json'
        (dest/relative).parent.mkdir()
        shutil.copyfile(work/relative,dest/relative)

def reject_bad_predecessors(base,work,code):
    changed=base/'different-prior-source'
    legacy_copy(work,changed)
    with closing(sqlite3.connect(changed/'MACHINE.sqlite')) as db,db:
        body=json.loads(db.execute('SELECT body FROM c81_binding WHERE id=1').fetchone()[0])
        body['OUTCOMES_C81.py']='0'*64
        raw=canonical(body)
        db.execute('UPDATE c81_binding SET body=?,digest=? WHERE id=1',(raw,digest(raw.encode())))
    start(code,changed,refusal='81_RESTART_CODE')
    malformed=base/'incorrect-sealed-result'
    legacy_copy(work,malformed)
    with closing(sqlite3.connect(malformed/'MACHINE.sqlite')) as db,db:
        raw=db.execute("SELECT body FROM c76_results WHERE request_id='child'").fetchone()[0]
        fake=json.loads(raw)
        fake['request_id']='z-pending'
        raw=canonical(fake)
        h=digest(raw.encode())
        payload=dict(request_id='z-pending',result_sha=h,status=fake['status'])
        prev=db.execute('SELECT digest FROM events ORDER BY seq DESC LIMIT 1').fetchone()[0]
        fields=dict(domain='JOINT',op='76_RESULT_COMMITTED',payload=payload,prev=prev)
        ev=db.execute('INSERT INTO events(domain,op,payload,prev,digest) VALUES(?,?,?,?,?)',
                      ('JOINT',fields['op'],canonical(payload),prev,digest(canonical(fields).encode()))).lastrowid
        db.execute('INSERT INTO c76_results VALUES(?,?,?,?)',('z-pending',raw,h,ev))
    start(code,malformed,refusal='76_STORED_RESULT_BIND')
    for copy in (changed,malformed):
        db=copy/'MACHINE.sqlite'
        check(not records(db,"SELECT name FROM sqlite_master WHERE name='r007_review'")
              and not records(db,"SELECT seq FROM events WHERE op='R007_VERIFIED_UPGRADE'"),'failed migration retained the old schema')
    return ('unrelated_source_rejected','internally_hashed_wrong_result_rejected')

def migrate(base,codes):
    work=base/'migration';old=codes['R006'];new=codes['R007']
    with file_services(work,old):
        start(old,work)
        enqueue(work,'training',coord(2,3,2))
        start(old,work)
        enqueue(work,'child',coord(0,1,4,1))
        start(old,work)
        enqueue(work,'z-pending',coord(1,2,4,2))
        enqueue(work,'a-pending',coord(1,1,4,2))
        saved=kill_at(old,work,'RESULT_BEFORE_DURABLE',lambda:tables(work))
        db=work/'MACHINE.sqlite'
        def binding():
            return json.loads(records(db,'SELECT body FROM c81_binding WHERE id=1')[0][0])
        check(len(saved['rows'])==2 and binding()['CONTROLLER_C81.py']==PARENT_CODE,'real predecessor history')
        rejections=reject_bad_predecessors(base,work,new)
        def legacy_state():
            return [binding()['CONTROLLER_C81.py'],bool(records(db,"SELECT name FROM sqlite_master WHERE name='r007_review'")),
                    len(records(db,"SELECT seq FROM events WHERE op='R007_VERIFIED_UPGRADE'"))]
        expected=[PARENT_CODE,False,0]
        check(kill_at(new,work,'R007_UPGRADE_BEFORE_COMMIT',legacy_state)==expected and legacy_state()==expected,'upgrade rollback')
        # Confirm that the immutable predecessor still opens the rolled-back database; keep its pending row untouched.
        p=subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'recovery.py'),'legacy-read',str(old),str(work)],
                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=100)
        check(p.returncode==0,'R006 reads after aborted upgrade '+p.stdout.decode()[-1100:])
        start(new,work,['--result','z-pending'])
        after=tables(work)
        check(len(after['rows'])==4 and len(after['events'])==4 and set(saved['rows']).issubset(set(after['rows'])) and saved['events']==after['events'][:2],'old bytes and pending completion')
        check([json.loads(b)['request_id'] for _,b in after['events'][2:]]==['z-pending','a-pending'],'batch kept submission order')
        check(after['origins']==saved['origins'] and after['effects']==saved['effects'],'no duplicated upstream work during migration')
        check(legacy_state()==[digest((new/'CONTROLLER_C81.py').read_bytes()),True,1],'single new binding')
        start(new,work,['--result','child'])
        check(tables(work)==after and legacy_state()[2]==1,'idempotent upgrade')
        start(old,work,refusal='81_RESTART_CODE')
        return dict(predecessor_final_results=2,recovered_pending=2,recovered_in_submission_order=True,negative_fixtures=list(rejections),kills=2,old_rows_byte_exact=True,
                    physical_calls_repeated=0,upgrades=1,predecessor_read_after_rollback=True,downgrade_refused=True)

def expect_rejection(fn,reason):
    try:
        fn()
    except (ValueError,KeyError,TypeError,sqlite3.DatabaseError,AssertionError,RuntimeError) as exc:
        if reason and reason not in str(exc):
            raise RuntimeError('unexpected integrity error '+str(exc)+' wanted '+reason) from exc
        return
    raise AssertionError('R007 corruption accepted '+str(reason))

def live_checks(code,work):
    sys.path.insert(0,str(code))
    import CONTROLLER_C81 as runtime
    old=runtime.stored
    seen=[]
    def watch(db,row):
        seen.append(row['id'])
        return old(db,row)
    runtime.stored=watch
    c=runtime.Controller(code,work)
    other=sqlite3.connect(work/'MACHINE.sqlite',isolation_level=None)
    results=[]
    try:
        c.init()
        for rid,q in [('training',coord(2,3,2)),('child',coord(0,1,4,1)),('other',coord(1,1,4,2))]:
            other.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,canonical(q)))
            c.drain()
        check(not seen,'separate submitting connection did not rescan any completed result')
        clean=c.result('child')
        check(clean['effects'][0]['kind']=='YCHILD','child receipt fixture')
        orig_label=clean['verified_label']
        paid=clean['verified_observation']['paid_id'];effect=clean['effects'][0]['effect_id']
        seq=c.c.execute("SELECT event_seq FROM c76_results WHERE request_id='child'").fetchone()[0]
        def snapshot():
            return tuple(c.c.execute('SELECT (SELECT count(*) FROM paid),(SELECT count(*) FROM c76_results),(SELECT count(*) FROM receiver)').fetchone())
        def fault(name,rid,change,restore,reason=None):
            previous=c.result(rid)
            cost=snapshot()
            change()
            expect_rejection(lambda:c.result(rid),reason)
            expect_rejection(lambda:c.drain(),reason)
            check(snapshot()==cost,'no additional work after detected corruption')
            restore()
            c.drain()
            check(c.result(rid)==previous,'restored evidence '+name)
            results.append(name)
        def column(name,rid,table,key,value,field,replacement,reason=None,writer=other):
            where=' WHERE '+key+'=?'
            original=writer.execute('SELECT '+field+' FROM '+table+where,(value,)).fetchone()[0]
            update='UPDATE '+table+' SET '+field+'=?'+where
            fault(name,rid,lambda:writer.execute(update,(replacement,value)),lambda:writer.execute(update,(original,value)),reason)
        # Use an external SQLite connection as well as ordinary writes on the controller connection.
        h=dict(clean['historical_result'])
        h['label']='DENY' if orig_label=='ALLOW' else 'ALLOW'
        column('historical_result','child','l_inbox','id','child','result',canonical(h),'76_REUSE_HISTORICAL_ACK')
        column('original_request','child','l_inbox','id','child','coord','{}',writer=c.c)
        column('target_observation','child','paid','id',paid,'receipt_sha','0'*64,'76_PAID_DIGEST')
        column('call_record','child','c70_calls','id',paid,'digest','0'*64,'76_PAID_DIGEST')
        column('commit_event','child','events','seq',seq,'payload','{}','76_STORED_RESULT_BIND')
        column('outbox_response','child','l_outbox','id',effect,'response','{}')
        column('physical_ack','child','receiver','id',effect,'label','DENY' if orig_label=='ALLOW' else 'ALLOW','76_REMOTE_ACK')
        column('initial_effect','training','c70_initial','id','training','stage','INTENT','76_INITIAL_COMPLETED')
        def bad_post(body,name):
            index=[]
            def write():
                cursor=other.execute("INSERT INTO l_decisions(kind,body) VALUES('POST_RESULT',?)",(body,))
                index.append(cursor.lastrowid)
            fault(name,'child',write,lambda:other.execute('DELETE FROM l_decisions WHERE seq=?',(index[0],)))
        bad_post(canonical({'id':'child','match':False}),'late_conflicting_post')
        bad_post('{','malformed_post')
        # The other OS process holds a real uncommitted write, then commits on command.
        change=subprocess.Popen([sys.executable,'-I','-B','-S',str(HERE/'recovery.py'),'concurrent-writer',str(code),str(work)],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        original=other.execute('SELECT digest FROM c70_calls WHERE id=?',(paid,)).fetchone()[0]
        try:
            change.stdin.write(paid+'\n');change.stdin.flush()
            msg=change.stdout.readline().strip()
            check(msg=='UNCOMMITTED '+str(change.pid) and change.pid!=os.getpid(),'independent live writer '+msg)
            check(c.result('child')==clean,'read sees committed snapshot while writer is open')
            change.stdin.write('commit\n');change.stdin.flush()
            check(change.wait(timeout=30)==0,'external writer commit')
            expect_rejection(lambda:c.result('child'),'76_PAID_DIGEST')
            expect_rejection(c.drain,'76_PAID_DIGEST')
        finally:
            if change.poll() is None:
                change.kill();change.wait()
            change.stdin.close();change.stdout.close();change.stderr.close()
        other.execute('UPDATE c70_calls SET digest=? WHERE id=?',(original,paid))
        c.drain()
        check(c.result('child')==clean,'verified after restore by independent connection')
        results.append('pending_and_committed_edits_in_separate_process')
        # One old row is rechecked, independently of direct read-time checks.
        seen.clear()
        other.execute("UPDATE l_inbox SET coord=coord WHERE id='child'")
        c.drain()
        check(seen==['child'],'only the touched finished request rechecked')
        results.append('targeted_repeat_only')
        seen.clear()
        other.execute('BEGIN IMMEDIATE')
        other.execute("UPDATE l_inbox SET coord='{}' WHERE id='child'")
        other.rollback()
        c.drain()
        check(seen==[],'rolled back edits do not leave work items')
        results.append('external_rollback')
        for action in ("UPDATE c76_results SET digest='x' WHERE request_id='child'","DELETE FROM c76_results WHERE request_id='child'"):
            expect_rejection(lambda:c.c.execute(action),'IMMUTABLE_RESULT')
        results.append('immutable_update_and_delete')
        # A new publisher is allowed to submit after an independent edit; a bad receipt stops it before its effect.
        previous_count=snapshot()
        saved=other.execute('SELECT digest FROM c70_calls WHERE id=?',(paid,)).fetchone()[0]
        other.execute('UPDATE c70_calls SET digest=? WHERE id=?',('0'*64,paid))
        other.execute("INSERT INTO l_inbox(id,coord,state) VALUES('new-work',?,'NEW')",(canonical(coord(1,2,4,2)),))
        expect_rejection(c.drain,'76_PAID_DIGEST')
        check(snapshot()==previous_count and other.execute("SELECT state FROM l_inbox WHERE id='new-work'").fetchone()[0]=='NEW','blocked before new work')
        other.execute('UPDATE c70_calls SET digest=? WHERE id=?',(saved,paid))
        c.drain()
        check(c.result('new-work')['verified_label']=='ALLOW','new work resumed after correction')
        results.append('changed_evidence_stops_new_effect')
        other.execute("INSERT INTO c76_results VALUES('orphan','{}','x',9999999)")
        expect_rejection(c.drain,'R007_ORPHAN_OR_UNFINISHED_RESULT')
        results.append('orphan_final_result')
        return dict(checks=results,external_submissions_without_old_rebuilds=3,direct_read_detects_corruption=True,
                    idle_detects_corruption=True,initial_error_preserved=True)
    finally:
        other.close()
        c.close()

def gates(base,codes):
    print('R007 przerwania zapisu i wznowienia',flush=True)
    cuts=crash_points(base,codes['R007'])
    print('R007 zgodność z zapisaną bazą R006 i przerwane uaktualnienie',flush=True)
    migration=migrate(base,codes)
    print('R007 zmiany dowodów, odczyt i drugi zapisujący proces',flush=True)
    work=base/'integrity'
    with file_services(work,codes['R007']):
        p=subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'recovery.py'),'live',str(codes['R007']),str(work)],
                         stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
        check(p.returncode==0,'live evidence checks '+p.stdout.decode()[-2550:])
        cases=json.loads((work/'gates.json').read_text())
        start(codes['R007'],work,refusal='R007_ORPHAN_OR_UNFINISHED_RESULT')
        cases['restart_distrusts_inconsistent_ledger']=True
    return dict(cuts=cuts,migration=migration,integrity=cases)

if __name__=='__main__':
    mode,code,work=sys.argv[1],Path(sys.argv[2]),Path(sys.argv[3])
    if mode=='live':
        (work/'gates.json').write_text(canonical(live_checks(code,work)))
    elif mode=='concurrent-writer':
        ident=sys.stdin.readline().strip()
        with closing(sqlite3.connect(work/'MACHINE.sqlite',isolation_level=None)) as db:
            db.execute('BEGIN IMMEDIATE')
            changed=db.execute('UPDATE c70_calls SET digest=? WHERE id=?',('0'*64,ident))
            check(changed.rowcount==1,'one physical call in fixture')
            print('UNCOMMITTED '+str(os.getpid()),flush=True)
            check(sys.stdin.readline().strip()=='commit','commit signal')
            db.commit()
    elif mode=='legacy-read':
        sys.path.insert(0,str(code))
        from CONTROLLER_C81 import Controller
        c=Controller(code,work)
        try:
            check(c.result('child')['ok'],'predecessor can read')
        finally:
            c.close()
    else:
        raise ValueError(mode)
