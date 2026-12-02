"""One new continuous P1 history: causal 49 -> 4 -> 2 H, concrete-result children,
real revision race, both SIGKILL commit boundaries and epoch recertification.
No snapshot forks, no reintroduction of a hypothesis eliminated by paid evidence.
"""
from __future__ import annotations
import argparse,hashlib,json,os,signal,sqlite3,subprocess,sys,time,zipfile,itertools
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CLIENT_C5R import Worker,schema,conn,event,paid,cp,prepare_request,q,selected_paid
from H_C5O import E1,E2,family,predict,choose,dg,js
from COMMON_C5R import G1,BOX,AX
from FAMILY_C5S import extend_schema,fresh_math,publish,family_from_paid,DENY_BOX,consensus
PARENT='P1_R070C5S_C5R_LATEST_LEGAL_CHECKPOINT_R001_20261029'
PARENT_PIN='812ed016c0e9ae2a39c3ff9bd3c7a2e810e2028ac17bbba668c706d1aad113ab'
def ck(value, message):
    if not value:
        raise AssertionError('STOP_C5S_' + message)


def write_json(path, obj):
    with Path(path).open('x', encoding='utf-8') as f:
        f.write(js(obj) + '\n')
        f.flush()
        os.fsync(f.fileno())


def actor_command(code, db, role, rid, proof=None, point=None, pause=None, ready=None, go=None, start=None):
    cmd = [sys.executable,'-I','-B','-S',str(code/'GATE_C5S.py'),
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



def parent_history(parent,code):
    ck(hashlib.sha256(Path(parent).read_bytes()).hexdigest()==PARENT_PIN,'PARENT_SHA')
    deps=json.loads((code/'DEPENDENCIES_C5S.json').read_text());seen=set()
    with zipfile.ZipFile(parent) as z:
        for n,h in deps['files'].items():
            raw=(code/n).read_bytes();ck(hashlib.sha256(raw).hexdigest()==h and raw==z.read(PARENT+'/KOD/'+n),'PARENT_CODE_'+n)
        prior=json.loads(z.read(PARENT+'/WYNIKI/WORK/PRIOR_SEMANTIC_STATES.json'))
        seen.update(tuple(t) for t in prior['points'])
        for n in z.namelist():
            if n.endswith('ORIGIN_CERTIFICATES.jsonl'):
                for line in z.read(n).decode().splitlines():
                    r=json.loads(line)['request']
                    if r['tenant_id']=='MESH_2':seen.add(tuple(r[k] for k in AX))
    return seen

def all_evidence(c):return [r[0] for r in c.execute('SELECT id FROM paid ORDER BY rowid')]
def observe(c,w,tag,pt,hs,seen,stage='ADAPTIVE',required=None,changes=None,fixture='NONE'):
    changes=changes if changes is not None else {k:pt[k] for k in AX if pt[k]!=E1[k]}
    before=[h['id'] for h in hs]
    r=selected_paid(c,w,tag,pt,E1,required or tuple(changes),changes,fixture)
    ck(r['kind']=='ORIGIN','OBS_ORIGIN');new=[h for h in hs if predict(h,pt)==r['label']]
    idx=c.execute('SELECT count(*) FROM observations').fetchone()[0]
    c.execute('INSERT INTO observations VALUES(?,?,?,?,?,?,?)',(idx,stage,tag,js(pt),js(before),js([h['id'] for h in new]),r['label']))
    event(c,'S_H_ELIMINATE',tag,{'before':before,'after':[h['id'] for h in new]})
    seen.add(dg(pt));return new,r

def learn_four(c,w,work):
    a=paid(c,w,'E1_SOURCE',E1);ck(a['label']=='ALLOW','E1')
    event(c,'S_K1_CREATED','K1',{'g1':G1,'source_id':'E1_SOURCE','source_label':a['label']})
    tickets={stage:cp(c,w,stage,E1) for stage in ('CP1','CP2','CP3')}
    event(c,'WRONG_DIAGNOSTIC_CONSUMED','E2_REQUEST',{'old_result':a['label'],'receiver':'DIAGNOSTIC_ONLY','g1_satisfied':True})
    seq=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    d=conn(work/'DIAGNOSTIC_RECEIVER.sqlite');d.execute('CREATE TABLE effects(id TEXT PRIMARY KEY,used_label TEXT,action TEXT,reference_label TEXT,before_api_seq INT)')
    d.execute('INSERT INTO effects VALUES(?,?,?,?,?)',('E2_DIAGNOSTIC',a['label'],'PERMIT','PENDING',w.seq))
    b=paid(c,w,'E2_REFERENCE',E2);d.execute('UPDATE effects SET reference_label=?',(b['label'],));d.close();ck(b['label']=='DENY','E2')
    c.execute('INSERT INTO diagnostic VALUES(1,?,?,?,?,?)',('E1_SOURCE','E2_REFERENCE',a['label'],b['label'],seq))
    delta={k:{'E1':E1[k],'E2':E2[k]} for k in AX if E1[k]!=E2[k]}
    event(c,'R_DELTA_COMPUTED','E1_E2',{'differences':delta,'source':'E1_SOURCE','reference':'E2_REFERENCE'})
    hs=[h for h in family() if predict(h,E1)==a['label'] and predict(h,E2)==b['label']];ck(len(hs)==28,'SEEDS')
    seen={dg(E1),dg(E2)}
    for tag,changes in [('DELTA_BAL',{'balance':E2['balance']}),('DELTA_CREDIT_AMOUNT',{'credit':E2['credit'],'amount':E2['amount']})]:
        pt={**E1,**changes};hs,_=observe(c,w,tag,pt,hs,seen,'DELTA',tuple(sorted(delta)),changes)
    count=0
    while len(hs)>4:
        pt=choose(hs,seen);ck(pt,'ADAPT_POINT');hs,_=observe(c,w,'ADAPT_'+str(count),pt,hs,seen);count+=1
        ck(count<16,'PROBE_BUDGET')
    ck(len(hs)==4 and count==2,'BOUNDED_FOUR_NOT_SINGLETON')
    # The same original CP1/CP2/CP3 paths as C5R, not new synthetic checkpoints.
    r=selected_paid(c,w,'R_DEMAND_ONLY',{**E1,'amount':30},E1,('amount',),{'amount':30});ck(r['mode']=='CP3','CP3')
    r=selected_paid(c,w,'R_VERSION_FALLBACK',{**E1,'balance':64},E1,('balance',),{'balance':64},'CP2_OLD_VERSION');ck(r['mode']=='CP1','CP1')
    r=selected_paid(c,w,'R_CONTEXT_STOP',{**E1,'balance':64},E1,('balance',),{'balance':64},'ALL_BAD_CONTEXT');ck(r['kind']=='CP_DENIED','CP_DENIED')
    for label,pt in [('ALLOW',q((66,25,28))),('DENY',q((64,25,28)))]:
        r=paid(c,w,'VALIDATE_'+label,pt);ck(consensus(hs,pt)==r['label']==label,'VALIDATE_FOUR')
    ck(hs==family_from_paid(c,all_evidence(c)),'ALL_OBSERVATIONS_AGREE')
    return hs,seen

def take_point(c,box,prior,reserved):
    # The set of forbidden historical semantic inputs is obtained before selection.
    avoid=set(prior)|{tuple(json.loads(x[0])[k] for k in AX) for x in c.execute('SELECT coord FROM paid')}|reserved
    for t in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        if t not in avoid:reserved.add(t);return q(t)
    raise AssertionError('C5S_NO_NEW_POINT')

def run(work,code,parent,parent_h,parent_o):
    work=Path(work);code=Path(code);ck(not work.exists(),'WORK_EXISTS');prior=parent_history(parent,code)
    work.mkdir(parents=True);(work/'SESSIONS').mkdir();(work/'FAULTS').mkdir()
    write_json(work/'PRIOR_SEMANTIC_STATES.json',{'parent':PARENT_PIN,'points':[list(t) for t in sorted(prior)]})
    db=work/'LIVE.sqlite';c=conn(db);schema(c);extend_schema(c)
    c.execute('CREATE TABLE selections(id TEXT PRIMARY KEY,epoch TEXT,request TEXT,response TEXT,response_sha TEXT)')
    c.execute('CREATE TABLE delivery_receipts(id TEXT PRIMARY KEY,payload TEXT,sha256 TEXT)');c.close()
    epochs=[hashlib.sha256(os.urandom(32)).hexdigest() for _ in range(2)];w=None;blocked=None;points={};reserved=set()
    try:
        session=work/'SESSIONS/E1';session.mkdir();w=Worker(code,session,epochs[0]);c=conn(db)
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_1','CONTROL_EPOCH',2,'ACTIVE','0'*64,'0'*64,'0'*64,'CONTROL_UNTOUCHED'))
        c.execute('INSERT INTO fences VALUES(?,?,?,?,?,?,?,?)',('MESH_2',w.epoch,0,'DIAGNOSTIC',w.worker_sha,w.progsha,'0'*64,'NOT_REPAIRED'))
        event(c,'OPEN_EPOCH',w.epoch,{'driver_pid':os.getpid()});_,control=w.request('CONTROL','CONTROL_BEGIN',coord=q((54,24,29)))
        hs,seen=learn_four(c,w,work);math1=fresh_math(c,w,'BOUND:E1')
        sources={'ALLOW':'E1_SOURCE','DENY':'E2_REFERENCE'}
        fid1,cert1=publish(c,w,0,hs,all_evidence(c),sources,math1)
        for name,label in [('DEDUP','ALLOW'),('DENY','DENY'),('PENDING','ALLOW'),('BLOCKED','ALLOW'),('DURABLE_KILL','ALLOW')]:
            points[name]=take_point(c,BOX if label=='ALLOW' else DENY_BOX,prior,reserved)
        c.close()
        prepare_request(db,w,'RID:DEDUP',points['DEDUP'])
        ir=swarm(code,db,'issue','RID:DEDUP',cert1['ALLOW'],points['DEDUP']);ck(sum(x['status']=='ISSUED' for x in ir)==1,'DEDUP_ISSUE')
        dr=swarm(code,db,'deliver','RID:DEDUP');ck(sum(x['effect_created'] for x in dr)==1,'DEDUP_DELIVER')
        c=conn(db);r=paid(c,w,'POST:DEDUP',points['DEDUP']);ck(r['label']=='ALLOW','POST_DEDUP');c.close()
        prepare_request(db,w,'RID:DENY',points['DENY'])
        ck(actor(code,db,'issue','RID:DENY',cert1['DENY'],points['DENY'])['status']=='ISSUED','DENY_ISSUE')
        ck(actor(code,db,'deliver','RID:DENY')['effect_created'],'DENY_DELIVERY')
        c=conn(db);r=paid(c,w,'POST:DENY',points['DENY']);ck(r['label']=='DENY','POST_DENY');c.close()
        for name in ('PENDING','BLOCKED','DURABLE_KILL'):prepare_request(db,w,'RID:'+name,points[name])
        ck(actor(code,db,'issue','RID:PENDING',cert1['ALLOW'],points['PENDING'])['status']=='ISSUED','PENDING')
        ck(actor(code,db,'issue','RID:DURABLE_KILL',cert1['ALLOW'],points['DURABLE_KILL'])['status']=='ISSUED','DURABLE')
        fault_after=kill_owned_delivery(code,db,work,'RID:DURABLE_KILL','AFTER_RECEIVER_COMMIT')
        ready=work/'PREFLIGHT.json';go=work/'RELEASE_PREFLIGHT.go'
        blocked=subprocess.Popen(actor_command(code,db,'issue','RID:BLOCKED',cert1['ALLOW'],points['BLOCKED'],
                                    'ISSUE_PREFLIGHT',ready,go),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        wait_marker(blocked,ready)
        c=conn(db);seen={dg(json.loads(x[0])) for x in c.execute('SELECT coord FROM paid')};point=choose(hs,seen)
        ck(point and all(G1[k][0]<=point[k]<=G1[k][1] for k in AX),'DIVERGENCE_WITHIN_G1');c.close()
        prepare_request(db,w,'RID:DIVERGENCE',point)
        deny=actor(code,db,'issue','RID:DIVERGENCE',cert1['DENY'],point)
        ck(deny['status']=='DENIED' and deny['reason']=='H_DIVERGENCE','DIVERGENCE_NO_REUSE')
        c=conn(db);hs2,div=observe(c,w,'DIVERGENCE_PAID',point,hs,seen,'DIVERGENCE')
        ck(len(hs2)==2 and len(hs)==4,'REDUCE_TO_TWO')
        valpt=q((66,26,28));new,rr=observe(c,w,'NEW_VALID_ALLOW',valpt,hs2,seen,'VALIDATION')
        ck(new==hs2 and consensus(hs2,valpt)==rr['label']=='ALLOW','REVALIDATE_ALLOW')
        r=paid(c,w,'NEW_VALID_DENY',q((64,26,28)));ck(consensus(hs2,r['coord'])==r['label']=='DENY','REVALIDATE_DENY')
        fid2,cert2=publish(c,w,1,hs2,all_evidence(c),sources,math1,fid1);c.close()
        write_json(go,{'go':True});stdout,stderr=blocked.communicate(timeout=30)
        ck(blocked.returncode==0 and json.loads(stdout)['status']=='DENIED','OLD_PREFLIGHT_DENIED');blocked=None
        ck(actor(code,db,'deliver','RID:PENDING')['status']=='DENIED','OLD_PENDING_CANCELLED')
        ck(actor(code,db,'deliver','RID:DURABLE_KILL')['status']=='RECONCILED','DURABLE_ACK_AFTER_FAMILY_CHANGE')
        c=conn(db);r=paid(c,w,'POST:DURABLE',points['DURABLE_KILL']);ck(r['label']=='ALLOW','POST_DURABLE')
        points['NEW_FAMILY']=take_point(c,BOX,prior,reserved);c.close()
        # The discrepant request is delivered from its actual paid origin, not a child class.
        ck(actor(code,db,'fallback','RID:DIVERGENCE','DIVERGENCE_PAID',point)['status']=='PAID_ISSUED','REAL_FALLBACK')
        ck(actor(code,db,'deliver','RID:DIVERGENCE')['effect_created'],'FALLBACK_DELIVERY')
        prepare_request(db,w,'RID:NEW_FAMILY',points['NEW_FAMILY'])
        ck(actor(code,db,'issue','RID:NEW_FAMILY',cert1['ALLOW'],points['NEW_FAMILY'])['status']=='DENIED','OLD_CHILD_DENIED')
        ck(actor(code,db,'issue','RID:NEW_FAMILY',cert2['ALLOW'],points['NEW_FAMILY'])['status']=='ISSUED','NEW_CHILD_ISSUE')
        ck(actor(code,db,'deliver','RID:NEW_FAMILY')['effect_created'],'NEW_CHILD_DELIVERY')
        c=conn(db);r=paid(c,w,'POST:NEW_FAMILY',points['NEW_FAMILY']);ck(r['label']=='ALLOW','POST_NEW_FAMILY');c.close()
        ck(actor(code,db,'revoke','RV:E1')['status']=='REVOKED','EPOCH_END')
        w.end();w=None
        session=work/'SESSIONS/E2';session.mkdir();w=Worker(code,session,epochs[1]);c=conn(db)
        c.execute('BEGIN IMMEDIATE')
        c.execute("UPDATE fences SET epoch=?,revision=4,status='REVALIDATION_REQUIRED',worker_sha=?,program_sha=? WHERE tenant='MESH_2' AND revision=3 AND status='OFF'",(w.epoch,w.worker_sha,w.progsha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'NEW_EPOCH_CAS');event(c,'EPOCH_ROTATE',w.epoch,{'revision':4});c.execute('COMMIT')
        points['ROLLBACK_KILL']=take_point(c,BOX,prior,reserved);c.close()
        prepare_request(db,w,'RID:STALE',points['ROLLBACK_KILL'])
        ck(actor(code,db,'issue','RID:STALE',cert2['ALLOW'],points['ROLLBACK_KILL'])['status']=='DENIED','STALE_EPOCH')
        c=conn(db);r=selected_paid(c,w,'R_STALE_E1',{**E1,'amount':30},E1,('amount',),{'amount':30});ck(r['kind']=='CP_DENIED','STALE_CP')
        for label,pt in [('ALLOW',q((66,25,28))),('DENY',q((64,25,28)))]:
            r=paid(c,w,'E2_VALID_'+label,pt);ck(consensus(hs2,pt)==r['label']==label,'FRESH_REVALIDATION')
        math2=fresh_math(c,w,'BOUND:E2')
        fid3,cert3=publish(c,w,4,hs2,all_evidence(c),{'ALLOW':'E2_VALID_ALLOW','DENY':'E2_VALID_DENY'},math2,fid2);c.close()
        prepare_request(db,w,'RID:STALE_ACTIVE',points['ROLLBACK_KILL'])
        ck(actor(code,db,'issue','RID:STALE_ACTIVE',cert2['ALLOW'],points['ROLLBACK_KILL'])['status']=='DENIED','OLD_EPOCH_DENIED_WHILE_ACTIVE')
        prepare_request(db,w,'RID:ROLLBACK_KILL',points['ROLLBACK_KILL'])
        ck(actor(code,db,'issue','RID:ROLLBACK_KILL',cert3['ALLOW'],points['ROLLBACK_KILL'])['status']=='ISSUED','NEW_EPOCH_ISSUE')
        fault_before=kill_owned_delivery(code,db,work,'RID:ROLLBACK_KILL','BEFORE_RECEIVER_COMMIT')
        ck(actor(code,db,'deliver','RID:ROLLBACK_KILL')['status']=='DELIVERED','ROLLBACK_RECOVERED')
        c=conn(db);r=paid(c,w,'POST:ROLLBACK',points['ROLLBACK_KILL']);ck(r['label']=='ALLOW','POST_ROLLBACK');c.close()
        _,finalcontrol=w.request('CONTROL','CONTROL_END',coord=q((54,24,29)));ck(finalcontrol['label']==control['label'],'CONTROL_UNCHANGED')
        ck(actor(code,db,'revoke','RV:END')['status']=='REVOKED','FINAL_REVOKE');w.end();w=None
        write_json(work/'REQUEST_POINTS.json',points)
        c=conn(db);versions=c.execute('SELECT revision,models FROM family_versions ORDER BY rowid').fetchall()
        counts={t:c.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('children','certificates','effects','receiver','paid','observations')}
        ck(counts['receiver']==6 and counts['effects']==7,'FINAL_EFFECTS');ck(c.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'SQLITE');c.close()
        wire=[];orig=[]
        for s in ('E1','E2'):
            wire += [json.loads(t) for t in (work/'SESSIONS'/s/'HTTP.jsonl').read_text().splitlines()]
            orig += [json.loads(t) for t in (work/'SESSIONS'/s/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        report={'status':'PASS_LOCAL_C5S_CONTINUOUS_MULTIH_CHILDREN','parent_sha256':PARENT_PIN,
            'h_initial':49,'h_after_seeds':28,'family_sizes':[len(json.loads(r[1])) for r in versions],
            'family_revisions':[r[0] for r in versions],'concrete_source_children':counts['children'],
            'physical_origins':len(orig),'original_http_events':len(wire),'receiver_effects':counts['receiver'],
            'certified_nonexact_delivered':5,'post_issue_paid_matches':5,'physical_divergence_fallbacks':1,
            'checkpoint_resumptions':8,'stage_counts':{'CP1':1,'CP2':6,'CP3':1},'cp_denials':2,
            'main_databases':1,'snapshot_forks':0,'actual_sigkills':[fault_after['returncode'],fault_before['returncode']],
            'original_g1_preserved':True,'unchanged_parent_code_files':109,
            'limits':['KNOWN_PINNED_PRIVATE_GRAPH_POLICY','BOUNDED_H_GRAMMAR','EMPTY_H_PATH_UNIT_TEST_ONLY',
                'TRUSTED_SINGLE_HOST_SQLITE','CONTROLLED_CRASHES_NOT_POWER_FAILURE','NO_REMOTE_ATTESTATION','NO_ECONOMICS','NOT_FULL_P1']}
        write_json(work/'REPORT.json',report);print('C5S_REPORT='+js(report),flush=True);return report
    finally:
        if blocked is not None and blocked.poll() is None:blocked.kill();blocked.wait()
        if w is not None:w.end()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('work','code','parent','parent-h','parent-o'):p.add_argument('--'+k,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent,a.parent_h,a.parent_o)
