"""P1 C5V R001: one NEW continuous SQLite authority: live empty H -> bounded repair -> recertified nonexact effects.
The unmodified C5T graph workflow executes from zero in this run. Its completed DB is
extended IN PLACE; no parent result snapshot copied, no historical paid calls replayed.
Non-exact result correctness is conditional on the pinned graph/policy contract.
"""
from __future__ import annotations
import argparse,hashlib,json,os,sqlite3,sys,itertools
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from RUN_C5T import run as run_c5t, parent_history
from AUDIT_C5T import check as audit_c5t
from CLIENT_C5R import Worker,conn,paid,cp,selected_paid,prepare_request,event,AX
from FAMILY_C5U import add_recovery_schema,recover,fresh_math,family_from_paid,BOX,DENY_BOX,G1,state_digest
from LANGUAGE_C5U import PLAN,COARSE,generate,refine,fit,consensus,validation_points,js,dg
from GATE_C5U import execute

ID='P1_R070C5W_C5V_ONE_LEDGER_CAUSAL_RECOVERY_R001_20261030'
PIN_C5S='323bc23619a5335fd04b6e53d4ffadd0f44ec0afa5f3e0b48786ff9501becce6'
PIN_C5H='d24144aedef9017ca73b8861087f3ef87b904a35f5304ebf87ef904ea8ee9d34'
PIN_C5O='8536021ca0300d461f8f5e2f8fdaf9ef669799fb97fa793e3c8920b99750c59a'

def ck(ok, why):
    if not ok:raise RuntimeError('STOP_C5V_'+why)

def sha(x):return hashlib.sha256(x).hexdigest()

def jsonwrite(path,obj):
    path=Path(path)
    with path.open('x',encoding='utf-8') as f:json.dump(obj,f,ensure_ascii=False,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())

def obs(c):return [(json.loads(r[0]),r[1]) for r in c.execute('SELECT coord,label FROM paid ORDER BY rowid')]
def evidence(c):return [r[0] for r in c.execute('SELECT id FROM paid ORDER BY rowid')]

def prefix_parts(c,prefix,paid_limit,receiver_limit):
    return {'events': [list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(prefix,))],
               'diagnostic':[list(r) for r in c.execute('SELECT * FROM diagnostic ORDER BY rowid')],
               'observations':[list(r) for r in c.execute('SELECT * FROM observations ORDER BY seq')],
               'checkpoints':[list(r) for r in c.execute('SELECT * FROM checkpoints WHERE epoch IN (SELECT DISTINCT epoch FROM paid WHERE id IN ("E1_SOURCE","E2_REFERENCE")) ORDER BY rowid')],
               'paid_prefix':[list(r) for r in c.execute('SELECT * FROM paid ORDER BY rowid LIMIT ?', (paid_limit,))],
               'receiver_prefix':[list(r) for r in c.execute('SELECT * FROM receiver ORDER BY rowid LIMIT ?', (receiver_limit,))]}

def prefix_digest(c,prefix,paid_limit,receiver_limit):return dg(prefix_parts(c,prefix,paid_limit,receiver_limit))

def novel(c,box,prior):
    excluded=set(prior)
    for (raw,) in c.execute('SELECT coord FROM paid'):
        pt=json.loads(raw);excluded.add(tuple(pt[k] for k in AX))
    for (raw,) in c.execute('SELECT coord FROM effects'):
        pt=json.loads(raw);excluded.add(tuple(pt[k] for k in AX))
    for t in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        if t not in excluded:return dict(zip(AX,t))|{'vip':True}
    raise RuntimeError('STOP_C5V_NO_NOVEL_POINT')

def run(work,code,cs,ch,co):
    work=Path(work);code=Path(code)
    ck(not work.exists(),'WORK_ALREADY_EXISTS')
    for p,pin in ((cs,PIN_C5S),(ch,PIN_C5H),(co,PIN_C5O)):
        ck(Path(p).is_file() and not Path(p).is_symlink() and sha(Path(p).read_bytes())==pin,'NATIVE_PARENT_SHA')
    prior=parent_history(cs,code)
    # Fresh experiment: actual original four-service graph workflow, two sessions,
    # checkpoint selector, multi-H descendants, real SIGKILL, and live empty H.
    prior_report=run_c5t(work,code,cs,ch,co)
    ck(prior_report['live_empty_family'] and prior_report['family_sizes']==[4,2,2,0] and
       prior_report['actual_sigkills']==[-9,-9] and prior_report['main_databases']==1,'LIVE_PREFIX')
    before_audit=audit_c5t(work,code,cs,ch,co)
    ck(before_audit['live_empty_family'] and before_audit['native_graph_origins']==31,'PARENT_AUDIT')
    jsonwrite(work/'PRE_RECOVERY_AUDIT.json',before_audit)
    db=work/'LIVE.sqlite';c=conn(db);prefix=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    baseline_receivers=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    origin_before=c.execute('SELECT count(*) FROM paid').fetchone()[0]
    immutable_sha=prefix_digest(c,prefix,origin_before,baseline_receivers)
    historical_parts={k:dg(v) for k,v in prefix_parts(c,prefix,origin_before,baseline_receivers).items()}
    baseline_receivers=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
    control_before=[list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]
    origin_before=c.execute('SELECT count(*) FROM paid').fetchone()[0]
    old=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(old[2]==6 and old[3]=='OFF_EMPTY_H','PRE_RECOVERY_OFF_EMPTY_H')
    parent_id=old[7];old_epoch=old[1]
    old_cert=c.execute("SELECT id FROM certificates WHERE tenant='MESH_2' ORDER BY revision DESC LIMIT 1").fetchone()[0]
    add_recovery_schema(c)
    ck(fit(obs(c),generate(COARSE))==[],'COARSE_H_REMAINS_EMPTY')
    hs=fit(obs(c));ck(len(hs)==1,'BOUNDED_REFINEMENT_UNIQUE')
    e1=json.loads(c.execute("SELECT coord FROM paid WHERE id='E1_SOURCE'").fetchone()[0])
    e2=json.loads(c.execute("SELECT coord FROM paid WHERE id='E2_REFERENCE'").fetchone()[0])
    validations=validation_points(hs,{dg(x) for x,_ in obs(c)},G1,e1)
    proposal={'parent_id':parent_id,'plan':PLAN,'grammar':refine(COARSE),'models':hs,
              'evidence':evidence(c),'validation_points':validations,
              'prefix_event_max':prefix,'single_main_db':True,
              'original_e1':'E1_SOURCE','original_e2':'E2_REFERENCE'}
    c.execute('INSERT INTO recovery_proposals VALUES(?,?,?)',('U:PROPOSAL',js(proposal),dg(proposal)))
    event(c,'V_REFINEMENT_PROPOSED','U:PROPOSAL',{'plan_sha':dg(PLAN),'family':hs,'without_truth_oracle':True})
    jsonwrite(work/'PRE_RECOVERY_PREFIX.json',{'event_max':prefix,'digest_sha256':immutable_sha,
        'receiver_count':baseline_receivers,'paid_count':origin_before,'parent_family_id':parent_id,
        'control_before':control_before,'proposal':proposal,'per_table_sha':historical_parts})
    c.close()
    session=work/'SESSIONS'/'RECOVERY';session.mkdir();w=None
    try:
        epoch=sha(os.urandom(32));ck(epoch!=old_epoch,'UNIQUE_NEW_EPOCH')
        w=Worker(code,session,epoch)
        ck((w.worker_sha,w.progsha)==(old[4],old[5]),'PINNED_SAME_EXECUTABLE')
        c=conn(db);c.execute('BEGIN IMMEDIATE')
        c.execute("UPDATE fences SET epoch=?,revision=7,worker_sha=?,program_sha=? WHERE tenant='MESH_2' AND revision=6 AND status='OFF_EMPTY_H'",(epoch,w.worker_sha,w.progsha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'FRESH_EPOCH_CAS')
        event(c,'V_FRESH_EPOCH_OFF',epoch,{'previous':old_epoch,'family_parent':parent_id})
        c.execute('COMMIT');c.close()
        ck(execute(db,'issue','U:FIT_ALONE_DENIED',old_cert,e1)['status']=='DENIED','FIT_IS_NOT_A_CERTIFICATE')
        c=conn(db)
        _,control=w.request('CONTROL','V:OTHER_TENANT_BEGIN',coord={'balance':54,'credit':24,'amount':29,'vip':True})
        sources={}
        for label,point in [('ALLOW',e1),('DENY',e2)]:
            rid='U:SOURCE_'+label;result=paid(c,w,rid,point)
            ck(result['label']==label,'SOURCE_ORIGIN_LABEL')
            sources[label]=rid
        for stage in ('CP1','CP2','CP3'):cp(c,w,stage,e1)
        v_ids={}
        for label,point in validations.items():
            changes={k:point[k] for k in AX if point[k]!=e1[k]}
            ck(changes,'NOVEL_VALIDATION_POINT')
            rid='U:VALIDATE_'+label
            r=selected_paid(c,w,rid,point,e1,tuple(changes),changes)
            ck(r['kind']=='ORIGIN' and r['label']==label==consensus(hs,point),'REAL_PAID_VALIDATION')
            v_ids[label]=rid
        ck(family_from_paid(c,evidence(c))==hs,'ALL_PAID_EVIDENCE_BIND')
        c.close()
        ck(execute(db,'issue','U:VALID_ONLY_DENIED',old_cert,e1)['status']=='DENIED','VALIDATION_NOT_CERTIFICATE')
        c=conn(db);proofs=fresh_math(c,w,'V:BOUNDARY');ev=evidence(c)
        # The same runtime public state transition as C5U; attempts must not mutate DB.
        args=dict(expected_revision=7,hs=hs,evidence=ev,sources=sources,proofs=proofs,
                  parent_id=parent_id,validation_ids=v_ids)
        denied=[]
        for name,mod in [('NO_VALIDATION',{'validation_ids':{}}),('NO_PROOF',{'proofs':{}}),
                         ('OLD_EVIDENCE',{'evidence':ev[:-1]}),('OLD_REVISION',{'expected_revision':6}),
                         ('EMPTY_H',{'hs':[]})]:
            state=state_digest(c)
            try:recover(c,w,**(args|mod))
            except ValueError as ex:
                ck(str(ex).startswith('FAMILY_C5U_') and state_digest(c)==state,'BAD_RECOVERY_NOT_ATOMIC')
                event(c,'V_BAD_RECOVERY_DENIED',name,{'error':str(ex)});denied.append(name)
            else:raise RuntimeError('STOP_C5V_BAD_RECOVERY_ACCEPTED_'+name)
        fid,certs=recover(c,w,**args)
        ck(c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone()==('ACTIVE',8),'ACTIVE_REV8')
        event(c,'V_RECOVERY_PUBLISHED',fid,{'models':hs,'certificates':certs,'validation':v_ids})
        c.close()
        ck(execute(db,'issue','U:OLD_AFTER_RECOVERY',old_cert,e1)['status']=='DENIED','OLD_CERT_NO_RESURRECTION')
        points={};post_matches=[]
        for label,box in [('ALLOW',BOX),('DENY',DENY_BOX)]:
            c=conn(db);point=novel(c,box,prior);c.close();points[label]=point
            rid='U:REUSE_'+label;prepare_request(db,w,rid,point)
            ck(execute(db,'issue',rid,certs[label],point)['status']=='ISSUED','NOVEL_CAPABILITY_ISSUE')
            ck(execute(db,'deliver',rid)['effect_created'],'PERSISTENT_EFFECT')
            ck(execute(db,'deliver',rid)['status']=='ALREADY_ACKED','IDEMPOTENT_REDELIVERY')
            c=conn(db);r=paid(c,w,'U:POST_'+label,point)
            ck(r['label']==label,'POST_CERT_CHECK');post_matches.append({'id':rid,'result':label,'point':point,'paid_post_id':'U:POST_'+label})
            c.close()
        _,control_end=w.request('CONTROL','V:OTHER_TENANT_END',coord={'balance':54,'credit':24,'amount':29,'vip':True})
        ck(control_end['label']==control['label']=='ALLOW','OTHER_TENANT_UNCHANGED')
        ck(execute(db,'revoke','V:END')['status']=='REVOKED','FINAL_REVOKE')
        ck(execute(db,'issue','U:AFTER_REVOKE',certs['ALLOW'],e1)['status']=='DENIED','FINAL_OFF')
        w.end();w=None
        c=conn(db)
        ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        final_parts={k:dg(v) for k,v in prefix_parts(c,prefix,origin_before,baseline_receivers).items()}
        ck(final_parts==historical_parts,'IMMUTABLE_HISTORICAL_CAUSAL_EVIDENCE:'+str([(k,historical_parts[k],final_parts[k]) for k in historical_parts if historical_parts[k]!=final_parts[k]]))
        ck([list(r) for r in c.execute("SELECT * FROM fences WHERE tenant='MESH_1'")]==control_before,'OTHER_TENANT_FENCE_UNCHANGED')
        ck(c.execute('SELECT count(*) FROM receiver').fetchone()[0]==baseline_receivers+2,'TOTAL_RECEIVER_PLUS_TWO')
        ck(fit(obs(c),generate(COARSE))==[],'NEGATIVE_COARSE_NEVER_ERASED')
        ck([len(json.loads(r[0])) for r in c.execute('SELECT models FROM family_versions ORDER BY rowid')]==[4,2,2,0,1],'FAMILY_HISTORY_4_2_2_0_1')
        ck(c.execute("SELECT count(*) FROM events WHERE op='V_RECOVERY_PUBLISHED'").fetchone()[0]==1,'SINGLE_RECOVERY')
        c.close()
        total_events=sum(1 for _ in (session/'HTTP.jsonl').open())
        origins=sum(1 for _ in (session/'ORIGIN_CERTIFICATES.jsonl').open())
        report={'status':'PASS_LOCAL_C5V_ONE_LEDGER_RECOVERY','parent_c5s_sha256':PIN_C5S,
             'baseline_c5t_audit':'PASS','one_continuous_db':True,'snapshot_forks':0,
             'all_h_false_then_recovery':True,'family_sizes':[4,2,2,0,1],
             'initial_h_count':len(generate(COARSE)),'refined_h_count':len(generate(refine(COARSE))),
             'active_h_after_refinement':len(hs),'preserved_pre_recovery_event_max':prefix,
             'historical_immutable_digest_sha256':immutable_sha,'baseline_paid_count':origin_before,
             'new_origins':origins,'new_http_events':total_events,'fresh_validation_calls':2,
             'new_certified_semantic_novel_effects':2,'after_issue_paid_matches':2,
             'total_receiver_effects':baseline_receivers+2,'rejected_bad_recoveries':denied,
             'other_tenant_fence_unchanged':True,'post_matches':post_matches,
             'capabilities_not_just_cost':{
                'causal_misuse_detected':True,'multiple_hypotheses_managed':True,
                'real_origin_falsified_all_h':True,'safe_off_with_paid_fallback':True,
                'relational_condition_recovered_from_evidence':True,
                'novel_states_issued_with_independent_proofs':2,
                'real_crashes_reconciled_in_prefix':2,
                'other_class_preserved':True},
             'limits':['KNOWN_PINNED_GRAPH_AND_PRIVATE_POLICY_FOR_CERTIFICATION',
                       'TRUSTED_LOCAL_HOST_NOT_REMOTE_ATTESTATION',
                       'BOUNDED_REFINEMENT_NOT_ARBITRARY_H_SYNTHESIS',
                       'ONE_CONTINUOUS_SQLITE_LEDGER_BUT_THREE_SEQUENTIAL_ORIGIN_SESSIONS',
                       'NO_POST_ISSUE_MISMATCH_IN_SAME_RUN',
                       'NO_ECONOMIC_OR_UNIQUE_CAPABILITY_COMPARISON','NOT_FULL_P1']}
        jsonwrite(work/'NEW_POINTS.json',points);jsonwrite(work/'REPORT_C5V.json',report)
        print('C5V_REPORT='+js(report),flush=True)
        return report
    finally:
        if w is not None:
            try:execute(db,'revoke','V:STOP')
            except Exception as exc:print('C5V_STOP_REVOKE_WARNING='+str(exc),flush=True)
            try:w.end()
            except Exception:pass

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('work','code','parent-s','parent-h','parent-o'):p.add_argument('--'+n,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent_s,a.parent_h,a.parent_o)
