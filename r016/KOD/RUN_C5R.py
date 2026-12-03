"""C5R continuous graph history with automatic latest-legal native FlowAdapter selection.
Original C5Q history and sources are retained unchanged.
Uses unchanged C5P worker, checkpoint operations and mathematical certificate.
SIGKILL targets only subprocess.Popen objects owned by this runner.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from CLIENT_C5R import Worker, schema, conn, event, paid, cp, prepare_request, cert, q, check_parents, selected_paid
from H_C5O import E1, E2, family, predict, choose, dg, js
from COMMON_C5R import G1, PH, PO, PINS, bundle

PARENT = 'P1_R070C5R_C5Q_CONTINUOUS_GRAPH_REAL_CRASH_R001_20261029'
PARENT_PIN = '00a6ca90a8b4a2d1c899a92758e9c988cf5b0fe0460d22ad57f6819da5b6e2e4'
POINTS = {'DEDUP': (68,30,28), 'PENDING': (69,29,30), 'BLOCKED': (70,28,28),
          'DURABLE_KILL': (70,28,29), 'ROLLBACK_KILL': (70,29,29)}


def ck(value, message):
    if not value:
        raise AssertionError('STOP_C5R_' + message)


def write_json(path, obj):
    with Path(path).open('x', encoding='utf-8') as f:
        f.write(js(obj) + '\n')
        f.flush()
        os.fsync(f.fileno())


def parent_history(parent, parent_p, parent_h, parent_o, code):
    ck(hashlib.sha256(Path(parent).read_bytes()).hexdigest() == PARENT_PIN, 'PARENT_SHA')
    check_parents(parent_h, parent_o)
    deps = json.loads((code/'DEPENDENCIES_C5R.json').read_text())
    ck(deps['parent_id'] == PARENT and deps['parent_sha256'] == PARENT_PIN, 'DEPENDENCIES_PARENT')
    with zipfile.ZipFile(parent) as z:
        ck(z.testzip() is None, 'PARENT_CRC')
        for name, digest in deps['files'].items():
            raw = (code/name).read_bytes()
            ck(hashlib.sha256(raw).hexdigest() == digest and raw == z.read(PARENT+'/KOD/'+name), 'DEPENDENCY_'+name)
    seen = set()
    for path in (parent, parent_p, parent_h, parent_o):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.endswith('ORIGIN_CERTIFICATES.jsonl'):
                    for line in z.read(name).decode().splitlines():
                        r = json.loads(line)['request']
                        if r['tenant_id'] == 'MESH_2':
                            seen.add(tuple(r[k] for k in ('balance','credit','amount')))
                elif path == parent_o and name.endswith('API.jsonl'):
                    for line in z.read(name).decode().splitlines():
                        r = json.loads(line).get('response', {})
                        if r.get('kind') == 'ORIGIN' and 'coord' in r:
                            seen.add(tuple(r['coord'][k] for k in ('balance','credit','amount')))
    ck(not any(pt in seen for pt in POINTS.values()), 'PARENT_SEMANTIC_NOVELTY')
    return seen


def actor_command(code, db, role, rid, proof=None, point=None, pause=None, ready=None, go=None, start=None):
    cmd = [sys.executable,'-I','-B','-S',str(code/'GATE_C5R.py'),
           '--db',str(db),'--role',role,'--rid',rid]
    for flag, value in [('proof',proof),('coord',js(point) if point else None),
                        ('pause',pause),('ready',ready),('go',go),('start',start)]:
        if value is not None:
            cmd += ['--'+flag, str(value)]
    return cmd


def actor(code, db, role, rid, proof=None, point=None):
    p = subprocess.run(actor_command(code,db,role,rid,proof,point),
                       capture_output=True, text=True, timeout=35)
    ck(p.returncode == 0, 'ACTOR_'+role+'_'+p.stderr[-500:])
    return json.loads(p.stdout.strip().splitlines()[-1])


def swarm(code, db, role, rid, proof=None, point=None):
    start = db.parent/('START_'+role+'.go')
    procs = [subprocess.Popen(actor_command(code,db,role,rid,proof,point,start=start),
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(12)]
    try:
        write_json(start, {'go':True})
        results=[]
        for p in procs:
            stdout,stderr=p.communicate(timeout=30)
            ck(p.returncode==0,'SWARM_'+role+'_'+stderr[-300:])
            results.append(json.loads(stdout.strip().splitlines()[-1]))
        ck(len({r['pid'] for r in results})==12,'SWARM_PROCESSES')
        return results
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill();p.wait()


def snapshot_counts(db, rid):
    c=sqlite3.connect('file:'+str(db)+'?mode=ro',uri=True,timeout=10)
    try:
        row=c.execute('SELECT status,ack FROM effects WHERE id=?',(rid,)).fetchone()
        return {'receiver':c.execute('SELECT count(*) FROM receiver WHERE id=?',(rid,)).fetchone()[0],
                'receipts':c.execute('SELECT count(*) FROM delivery_receipts WHERE id=?',(rid,)).fetchone()[0],
                'status':row[0] if row else None,'ack':row[1] if row else None}
    finally:c.close()


def wait_marker(proc, path):
    end=time.monotonic()+20
    while not Path(path).exists():
        ck(proc.poll() is None and time.monotonic()<end,'ACTOR_BARRIER')
        time.sleep(.01)
    marker=json.loads(Path(path).read_text())
    ck(marker['pid']==proc.pid,'OWN_CHILD_PID')
    return marker


def kill_owned_delivery(code, db, work, rid, stage):
    directory=work/'FAULTS'/stage
    directory.mkdir()
    ready=directory/'READY.json';go=directory/'NEVER_RELEASED.go'
    p=subprocess.Popen(actor_command(code,db,'deliver',rid,pause=stage,ready=ready,go=go),
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        marker=wait_marker(p,ready)
        ck(marker['stage']==stage and marker['rid']==rid,'FAULT_MARKER')
        before=snapshot_counts(db,rid)
        expected=1 if stage=='AFTER_RECEIVER_COMMIT' else 0
        ck(before=={'receiver':expected,'receipts':expected,'status':'PENDING','ack':0},'FAULT_OBSERVATION')
        # No process search, pkill, shell kill or arbitrary PID. Only our own child.
        p.send_signal(signal.SIGKILL)
        stdout,stderr=p.communicate(timeout=10)
        ck(p.returncode==-signal.SIGKILL,'REAL_SIGKILL_RETURN')
        after=snapshot_counts(db,rid)
        ck(after==before,'RECOVERY_DURABILITY')
        record={'stage':stage,'rid':rid,'pid':p.pid,'signal':int(signal.SIGKILL),
                'returncode':p.returncode,'before':before,'after':after,
                'marker':marker,'stdout':stdout,'stderr':stderr}
        write_json(directory/'KILL_RESULT.json',record)
        c=conn(db);event(c,'Q_PROCESS_SIGKILL',rid,{'stage':stage,'pid':p.pid,
                        'record_sha256':dg(record),'returncode':p.returncode});c.close()
        return record
    finally:
        if p.poll() is None:
            p.kill();p.wait()


def learn(c,w,work):
    a=paid(c,w,'E1_SOURCE',E1)
    ck(a['label']=='ALLOW','E1')
    tickets={stage:cp(c,w,stage,E1) for stage in ('CP1','CP2','CP3')}
    sequence=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    event(c,'WRONG_DIAGNOSTIC_CONSUMED','E2_REQUEST',{'old_result':a['label'],'receiver':'DIAGNOSTIC_ONLY'})
    d=conn(work/'DIAGNOSTIC_RECEIVER.sqlite')
    d.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,used_label TEXT,action TEXT,reference_label TEXT,before_api_seq INT)')
    d.execute('INSERT INTO effects VALUES(?,?,?,?,?)',('E2_DIAGNOSTIC',a['label'],'PERMIT','PENDING',w.seq))
    b=paid(c,w,'E2_REFERENCE',E2)
    d.execute('UPDATE effects SET reference_label=?',(b['label'],));d.close()
    ck(b['label']=='DENY','E2')
    c.execute('INSERT INTO diagnostic VALUES(1,?,?,?,?,?)',('E1_SOURCE','E2_REFERENCE',a['label'],b['label'],sequence+1))
    delta={k:{'E1':a['coord'][k],'E2':b['coord'][k]} for k in ('balance','credit','amount','vip') if a['coord'][k]!=b['coord'][k]}
    ck(bool(delta) and set(delta)<= {'balance','credit','amount'},'DECLARED_DELTA')
    delta_fields=tuple(sorted(delta))
    event(c,'R_DELTA_COMPUTED','E1_E2',{'source':'E1_SOURCE','reference':'E2_REFERENCE','differences':delta})
    hs=family();ck(len(hs)==49,'INITIAL_FAMILY')
    hs=[h for h in hs if predict(h,E1)==a['label'] and predict(h,E2)==b['label']]
    ck(len(hs)==28,'SEED_FAMILY')
    seen={dg(E1),dg(E2)};index=0
    for tag,changes in [('DELTA_BAL',{'balance':E2['balance']}),
                        ('DELTA_CREDIT_AMOUNT',{'credit':E2['credit'],'amount':E2['amount']})]:
        pt=E1.copy();pt.update(changes);before=[h['id'] for h in hs]
        r=selected_paid(c,w,tag,pt,E1,delta_fields,changes)
        ck(r['coord']==pt and r['prepared_reconstructed'] is True,'DELTA_PREPARED')
        hs=[h for h in hs if predict(h,pt)==r['label']]
        c.execute('INSERT INTO observations VALUES(?,?,?,?,?,?,?)',
                  (index,tag,tag,js(pt),js(before),js([h['id'] for h in hs]),r['label']))
        event(c,'H_ELIMINATE',tag,{'before':len(before),'after':len(hs)})
        seen.add(dg(pt));index+=1
    count=0
    while len(hs)>1 and count<16:
        pt=choose(hs,seen);ck(pt is not None,'DISCRIMINATOR')
        changes={k:pt[k] for k in ('balance','credit','amount') if pt[k]!=E1[k]}
        tag='ADAPT_'+str(count);before=[h['id'] for h in hs]
        r=selected_paid(c,w,tag,pt,E1,tuple(changes),changes)
        ck(r['coord']==pt and r['prepared_reconstructed'] is True,'ADAPT_PREPARED')
        hs=[h for h in hs if predict(h,pt)==r['label']]
        c.execute('INSERT INTO observations VALUES(?,?,?,?,?,?,?)',
                  (index,tag,tag,js(pt),js(before),js([h['id'] for h in hs]),r['label']))
        event(c,'H_ELIMINATE',tag,{'before':len(before),'after':len(hs)})
        seen.add(dg(pt));index+=1;count+=1
    ck(count==4 and len(hs)==1 and hs[0]['id']=='R_65_61','BOUNDED_H_RESULT')
    h=hs[0];hsha=dg(h)
    c.execute('INSERT INTO hypotheses VALUES(?,?,?)',(hsha,hsha,js(h)))
    # Additional live qualification cases do not supply the learned hypothesis.
    p3={**E1,'amount':30}
    r=selected_paid(c,w,'R_DEMAND_ONLY',p3,E1,('amount',),{'amount':30})
    ck(r['mode']=='CP3' and r['label']=='ALLOW' and r['dual_rebound'] is True,'CP3_DUAL_LATE')
    p1={**E1,'balance':64}
    r=selected_paid(c,w,'R_VERSION_FALLBACK',p1,E1,('balance',),{'balance':64},'CP2_OLD_VERSION')
    ck(r['mode']=='CP1' and r['label']=='DENY','EARLIER_COMPATIBLE_CP1')
    r=selected_paid(c,w,'R_CONTEXT_STOP',p1,E1,('balance',),{'balance':64},'ALL_BAD_CONTEXT')
    ck(r['kind']=='CP_DENIED','NO_COMPATIBLE_E1_ABORT')
    validation=[]
    for expected,pt in [('ALLOW',q((66,25,28))),('DENY',q((64,25,28)))]:
        ck(dg(pt) not in seen,'PROSPECTIVE_VALIDATION')
        tag='VALIDATE_'+expected;r=paid(c,w,tag,pt)
        ck(predict(h,pt)==r['label']==expected,'VALIDATE_H')
        validation.append({'id':tag,'q':pt,'label':r['label']})
    cpsha=dg([{'stage':k,'ticket':v} for k,v in sorted(tickets.items())])
    repair=dg({'source':a['mac'],'mismatch':b['mac'],'cp':cpsha,'h':hsha,'validation':validation})
    c.execute('BEGIN IMMEDIATE')
    c.execute('INSERT INTO repairs VALUES(?,?,?,?,?,?,?,?,?)',(repair,w.epoch,hsha,dg(validation),cpsha,
               dg(G1),dg({'old':dg(G1),'hypothesis':h}),'E1_SOURCE','E2_REFERENCE'))
    c.execute("UPDATE fences SET revision=2,status='ACTIVE',h_sha=?,repair_sha=? WHERE tenant='MESH_2' AND status='DIAGNOSTIC'",(hsha,repair))
    ck(c.execute('SELECT changes()').fetchone()[0]==1,'REPAIR_CAS')
    event(c,'REPAIR_PROMOTED',repair,{'h_sha':hsha,'revision':2})
    c.execute('COMMIT')
    return h,hsha,repair,cpsha


def run(work,code,parent,parent_p,parent_h,parent_o):
    work=Path(work);code=Path(code)
    ck(not work.exists(),'WORK_EXISTS')
    prior=parent_history(parent,parent_p,parent_h,parent_o,code)
    work.mkdir(parents=True);(work/'SESSIONS').mkdir();(work/'FAULTS').mkdir()
    write_json(work/'PRIOR_SEMANTIC_STATES.json',{'parent':PARENT_PIN,'points':sorted(prior)})
    db=work/'LIVE.sqlite';c=conn(db);schema(c)
    c.execute('CREATE TABLE selections(id TEXT PRIMARY KEY,epoch TEXT NOT NULL,request TEXT NOT NULL,response TEXT NOT NULL,response_sha TEXT NOT NULL)')
    c.execute('CREATE TABLE delivery_receipts(id TEXT PRIMARY KEY,payload TEXT NOT NULL,sha256 TEXT NOT NULL)')
    c.execute('PRAGMA synchronous=FULL');c.close()
    epochs=[hashlib.sha256(os.urandom(32)).hexdigest() for _ in range(2)]
    ck(epochs[0]!=epochs[1],'EPOCH_DISTINCT')
    w=None;blocked=None
    try:
        session=work/'SESSIONS/E1';session.mkdir();w=Worker(code,session,epochs[0])
        c=conn(db)
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_1','CONTROL_EPOCH',2,'ACTIVE','0'*64,'0'*64,'0'*64,'CONTROL_UNTOUCHED'))
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_2',w.epoch,0,'DIAGNOSTIC',w.worker_sha,w.progsha,'0'*64,'NOT_REPAIRED'))
        event(c,'OPEN_EPOCH',w.epoch,{'driver_pid':os.getpid()})
        _,control=w.request('CONTROL','CONTROL_BEGIN',coord=q((54,24,29)))
        event(c,'CONTROL_TENANT_REAL','CONTROL_BEGIN',{'label':control['label']})
        h,hsha,repair,cpsha=learn(c,w,work)
        event(c,'GRAPH_CONTRACT_BOUND',w.progsha)
        proof1=cert(c,w,2,hsha,repair)
        control_fence=c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone();c.close()
        prepare_request(db,w,'RID:DEDUP',q(POINTS['DEDUP']))
        issues=swarm(code,db,'issue','RID:DEDUP',proof1,q(POINTS['DEDUP']))
        ck(sum(r['status']=='ISSUED' for r in issues)==1 and sum(r['status']=='DUPLICATE' for r in issues)==11,'DEDUP_ISSUES')
        deliveries=swarm(code,db,'deliver','RID:DEDUP')
        ck(sum(r['effect_created'] for r in deliveries)==1,'DEDUP_DELIVERIES')
        c=conn(db);r=paid(c,w,'POST:DEDUP',q(POINTS['DEDUP']));ck(r['label']=='ALLOW','DEDUP_MATCH');c.close()
        prepare_request(db,w,'RID:PENDING',q(POINTS['PENDING']))
        ck(actor(code,db,'issue','RID:PENDING',proof1,q(POINTS['PENDING']))['status']=='ISSUED','PENDING_ISSUE')
        prepare_request(db,w,'RID:BLOCKED',q(POINTS['BLOCKED']))
        ready=work/'PREFLIGHT.json';go=work/'RELEASE_PREFLIGHT.go'
        blocked=subprocess.Popen(actor_command(code,db,'issue','RID:BLOCKED',proof1,q(POINTS['BLOCKED']),
                                  'ISSUE_PREFLIGHT',ready,go),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        preflight=wait_marker(blocked,ready)
        prepare_request(db,w,'RID:DURABLE_KILL',q(POINTS['DURABLE_KILL']))
        ck(actor(code,db,'issue','RID:DURABLE_KILL',proof1,q(POINTS['DURABLE_KILL']))['status']=='ISSUED','DURABLE_ISSUE')
        fault_after=kill_owned_delivery(code,db,work,'RID:DURABLE_KILL','AFTER_RECEIVER_COMMIT')
        ck(actor(code,db,'revoke','RV:E1')['status']=='REVOKED','REVOKE_E1')
        write_json(go,{'go':True})
        stdout,stderr=blocked.communicate(timeout=25)
        ck(blocked.returncode==0 and json.loads(stdout)['status']=='DENIED','BLOCKED_DENIED')
        blocked=None
        ck(actor(code,db,'deliver','RID:PENDING')['status']=='DENIED','PENDING_CANCELLED')
        ck(actor(code,db,'deliver','RID:DURABLE_KILL')['status']=='RECONCILED','DURABLE_RECONCILE')
        c=conn(db);r=paid(c,w,'POST:DURABLE',q(POINTS['DURABLE_KILL']));ck(r['label']=='ALLOW','DURABLE_MATCH');c.close()
        w.end();w=None
        session=work/'SESSIONS/E2';session.mkdir();w=Worker(code,session,epochs[1])
        c=conn(db);c.execute('BEGIN IMMEDIATE')
        c.execute("UPDATE fences SET epoch=?,revision=4,status='REVALIDATION_REQUIRED',worker_sha=?,program_sha=? WHERE tenant='MESH_2' AND revision=3 AND status='OFF'",(w.epoch,w.worker_sha,w.progsha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'ROTATE_CAS')
        event(c,'EPOCH_ROTATE',w.epoch,{'revision':4});c.execute('COMMIT');c.close()
        prepare_request(db,w,'RID:STALE',q(POINTS['ROLLBACK_KILL']))
        ck(actor(code,db,'issue','RID:STALE',proof1,q(POINTS['ROLLBACK_KILL']))['status']=='DENIED','STALE_CERT')
        c=conn(db)
        stale=selected_paid(c,w,'R_STALE_E1',{**E1,'amount':30},E1,('amount',),{'amount':30})
        ck(stale['kind']=='CP_DENIED' and stale['selection']['error']=='NO_CURRENT_EPOCH_E1_SOURCE','OLD_CP_NOT_REUSED_NEW_EPOCH')
        validation=[]
        for tag,pt in [('E2_VALID_ALLOW',q((66,25,28))),('E2_VALID_DENY',q((64,25,28)))]:
            r=paid(c,w,tag,pt);ck(predict(h,pt)==r['label'],'REVALIDATE')
            validation.append({'id':tag,'q':pt,'label':r['label']})
        repair2=dg({'epoch':w.epoch,'h':hsha,'fresh_paid':validation,'parent_repair':repair})
        c.execute('BEGIN IMMEDIATE')
        c.execute('INSERT INTO repairs VALUES(?,?,?,?,?,?,?,?,?)',(repair2,w.epoch,hsha,dg(validation),cpsha,dg(G1),
                   dg({'new_epoch_revalidation':validation}),'E1_SOURCE','E2_REFERENCE'))
        c.execute("UPDATE fences SET status='ACTIVE',h_sha=?,repair_sha=? WHERE tenant='MESH_2' AND revision=4 AND status='REVALIDATION_REQUIRED'",(hsha,repair2))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'REVALIDATE_CAS')
        event(c,'H_REVALIDATED_NEW_EPOCH',repair2);c.execute('COMMIT')
        proof2=cert(c,w,4,hsha,repair2);c.close()
        prepare_request(db,w,'RID:ROLLBACK_KILL',q(POINTS['ROLLBACK_KILL']))
        ck(actor(code,db,'issue','RID:ROLLBACK_KILL',proof2,q(POINTS['ROLLBACK_KILL']))['status']=='ISSUED','FRESH_ISSUE')
        fault_before=kill_owned_delivery(code,db,work,'RID:ROLLBACK_KILL','BEFORE_RECEIVER_COMMIT')
        ck(actor(code,db,'deliver','RID:ROLLBACK_KILL')['status']=='DELIVERED','ROLLBACK_RECOVER')
        c=conn(db);r=paid(c,w,'POST:ROLLBACK',q(POINTS['ROLLBACK_KILL']));ck(r['label']=='ALLOW','ROLLBACK_MATCH')
        ck(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone()==control_fence,'CONTROL_UNCHANGED');c.close()
        _,control_end=w.request('CONTROL','CONTROL_END',coord=q((54,24,29)))
        ck(control_end['label']==control['label'],'CONTROL_ORIGIN')
        ck(actor(code,db,'revoke','RV:END')['status']=='REVOKED','FINAL_LEASE_REVOKED')
        w.end();w=None
        c=conn(db)
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==3,'RECEIVER_COUNT')
        ck(c.execute("SELECT count(*) FROM effects WHERE status='ACKED' AND ack=1").fetchone()[0]==3,'ACK_COUNT')
        ck(c.execute("SELECT count(*) FROM effects WHERE status='CANCELLED'").fetchone()[0]==1,'CANCEL_COUNT')
        ck(c.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'FINAL_DB_INTEGRITY')
        c.close()
        api=[];wire=[];orig=[]
        for name in ('E1','E2'):
            sd=work/'SESSIONS'/name
            api += [json.loads(x) for x in (sd/'API.jsonl').read_text().splitlines()]
            wire += [json.loads(x) for x in (sd/'HTTP.jsonl').read_text().splitlines()]
            orig += [json.loads(x) for x in (sd/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        ck(len(wire)==94 and len(orig)==23,'FRESH_PHYSICAL_TOTALS')
        report={'status':'PASS_LOCAL_C5R_LATEST_LEGAL_CHECKPOINT_CONTINUOUS', 'parent_sha256':PARENT_PIN,
                'h_initial':49,'h_after_seeds':28,'learned_h':h,'checkpoint_resumptions':8,'learning_checkpoint_resumptions':6,'checkpoint_stage_counts':{'CP1':1,'CP2':6,'CP3':1},'checkpoint_selection_denials':2,'original_flow_adapter_reused':True,
                'physical_origin_total':len(orig),'original_http_events':len(wire),
                'main_databases':1,'snapshot_forks':0,'epochs':2,'signed_original_graph':True,
                'actual_sigkills':2,'terminated_returncodes':[fault_after['returncode'],fault_before['returncode']],
                'certified_delivered_novel_states':3,'post_issue_paid_matches':3,'receiver_effects':3,
                'pending_cancelled':1,'blocked_after_revocation':1,'stale_epoch_denied':1,
                'dedup_issue_processes':12,'dedup_delivery_processes':12,'unchanged_parent_code_files':96,
                'trust_scope':'TRUSTED_SINGLE_HOST_SQLITE_KNOWN_GRAPH_POLICY_NOT_REMOTE_ATTESTATION',
                'limits':['KNOWN_PINNED_PRIVATE_POLICY','BOUNDED_H_GRAMMAR','CONTROLLED_CRASH_POINTS_NOT_POWER_FAILURE',
                          'SINGLE_SQLITE_AUTHORITY_AND_RECEIVER','TRUSTED_HOST_OS','NO_REMOTE_ATTESTATION',
                          'ONLY_THREE_DECLARED_CHECKPOINT_STAGES','METADATA_FAULTS_ARE_CONTROLLED_LOCAL_COPIES',
                          'NOT_ALL_CLAIM_VARIANTS_INTEGRATED','NO_POSITIVE_ECONOMICS','NOT_FULL_P1']}
        write_json(work/'REPORT.json',report)
        print('C5R_REPORT='+js(report),flush=True)
        return report
    finally:
        if blocked is not None and blocked.poll() is None:
            blocked.kill();blocked.wait()
        if w is not None:
            w.end()


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for arg in ('work','code','parent','parent-p','parent-h','parent-o'):
        p.add_argument('--'+arg,required=True)
    a=p.parse_args()
    run(a.work,a.code,a.parent,a.parent_p,a.parent_h,a.parent_o)
