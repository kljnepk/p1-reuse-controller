"""C5U: extend a verified immutable C5T native history on a new research copy.
One new epoch; no replay of historical HTTP, no mutation of the original project.
"""
from __future__ import annotations
import argparse,hashlib,itertools,json,os,sqlite3,sys,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CLIENT_C5R import Worker,conn,paid,cp,selected_paid,prepare_request,event,AX
from FAMILY_C5U import (recover,add_recovery_schema,fresh_math,family_from_paid,models_id,BOX,DENY_BOX,G1,state_digest)
from LANGUAGE_C5U import PLAN,COARSE,generate,refine,fit,consensus,validation_points,js,dg
from GATE_C5U import execute
from AUDIT_C5T import check as audit_parent
PARENT='P1_R070C5U_C5T_LIVE_EMPTY_FAMILY_R001_20261029'
PIN='395135373f2e3284b0037d58dd060d16bdd39f0b54cb04947ac223f1e46c326f'

def ck(v,why):
    if not v:raise RuntimeError('STOP_C5U_'+why)
def write(p,o):
    p=Path(p)
    with p.open('x') as f:json.dump(o,f,sort_keys=True,indent=2);f.write('\n')
def sha(b):return hashlib.sha256(b).hexdigest()
def evidence(c):return [r[0] for r in c.execute('SELECT id FROM paid ORDER BY rowid')]
def obs(c):return [(json.loads(x[0]),x[1]) for x in c.execute('SELECT coord,label FROM paid ORDER BY rowid')]
def extract_baseline(work,parent):
    ck(sha(Path(parent).read_bytes())==PIN,'PARENT_SHA')
    dest=work/'BASELINE';dest.mkdir()
    with zipfile.ZipFile(parent) as z:
        m=json.loads(z.read(PARENT+'/MANIFEST_RESULT_SHA256.json'))
        ck(len(m)==169 and z.testzip() is None,'PARENT_MANIFEST')
        for name,meta in m.items():
            raw=z.read(PARENT+'/'+name);ck(sha(raw)==meta['sha256'] and len(raw)==meta['bytes'],'PARENT_MEMBER')
            if name.startswith('WYNIKI/WORK/'):
                p=dest/name[len('WYNIKI/WORK/'):];p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(raw)
    return dest

def novel(c,box,prior):
    seen=set(prior)|{tuple(json.loads(x[0])[k] for k in AX) for x in c.execute('SELECT coord FROM paid')}
    seen|={tuple(json.loads(x[0])[k] for k in AX) for x in c.execute('SELECT coord FROM effects')}
    for p in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
        if p not in seen:return dict(zip(AX,p))|{'vip':True}
    raise RuntimeError('STOP_C5U_NO_NOVEL_POINT')

def run(work,code,parent,parent_s,parent_h,parent_o):
    work=Path(work);code=Path(code);ck(not work.exists(),'WORK_EXISTS');work.mkdir(parents=True)
    baseline=extract_baseline(work,parent)
    report=audit_parent(baseline,code,parent_s,parent_h,parent_o)
    ck(report['live_empty_family'] and report['no_certified_delivery_after_empty'],'BASELINE_AUDIT')
    write(work/'BASELINE_AUDIT.json',report)
    db=work/'LIVE.sqlite'
    source=sqlite3.connect('file:'+str(baseline/'LIVE.sqlite')+'?mode=ro',uri=True)
    target=sqlite3.connect(db);source.backup(target);source.close();target.close()
    c=conn(db);add_recovery_schema(c)
    prefix=c.execute('SELECT max(seq) FROM events').fetchone()[0]
    f=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
    ck(f[2]==6 and f[3]=='OFF_EMPTY_H','INITIAL_OFF_EMPTY')
    empty_parent=f[7];old_epoch=f[1];old_cert=c.execute("SELECT id FROM certificates WHERE epoch=? AND label='ALLOW' ORDER BY revision DESC LIMIT 1",(old_epoch,)).fetchone()[0]
    ck(fit(obs(c),generate(COARSE))==[],'COARSE_STILL_FALSE')
    hs=fit(obs(c));ck(hs,'REFINEMENT_REQUIRES_CANDIDATE')
    anchor=json.loads(c.execute("SELECT coord FROM paid WHERE id='E1_SOURCE'").fetchone()[0])
    deny_anchor=json.loads(c.execute("SELECT coord FROM paid WHERE id='E2_REFERENCE'").fetchone()[0])
    validation=validation_points(hs,{dg(q) for q,_ in obs(c)},G1,anchor)
    baseline_evidence=evidence(c);prior={tuple(t) for t in json.loads((baseline/'PRIOR_SEMANTIC_STATES.json').read_text())['points']}
    proposal={'parent_native_sha256':PIN,'parent_id':empty_parent,'plan':PLAN,'grammar':refine(COARSE),
              'models':hs,'evidence':baseline_evidence,'validation_points':validation,'baseline_event_max':prefix}
    c.execute('INSERT INTO recovery_proposals VALUES(?,?,?)',('U:PROPOSAL',js(proposal),dg(proposal)))
    event(c,'U_PLAN_FROZEN','U:PROPOSAL',proposal)
    write(work/'PROPOSAL.json',proposal)
    ses=work/'SESSION_RECOVERY';ses.mkdir();w=None
    try:
        epoch=sha(os.urandom(32));ck(epoch!=old_epoch,'FRESH_EPOCH')
        w=Worker(code,ses,epoch)
        ck(w.progsha==f[5] and w.worker_sha==f[4],'SAME_GRAPH_AND_POLICY')
        c.execute('BEGIN IMMEDIATE')
        c.execute("UPDATE fences SET epoch=?,revision=7,worker_sha=?,program_sha=? WHERE tenant='MESH_2' AND revision=6 AND status='OFF_EMPTY_H'",
                  (epoch,w.worker_sha,w.progsha))
        ck(c.execute('SELECT changes()').fetchone()[0]==1,'NEW_EPOCH_CAS')
        event(c,'U_EPOCH_OPEN_OFF',epoch,{'old_epoch':old_epoch,'revision':7,'program_sha':w.progsha,'worker_sha':w.worker_sha,'parent_id':empty_parent})
        c.execute('COMMIT');c.close()
        ck(execute(db,'issue','U:BEFORE_VALIDATION',old_cert,anchor)['status']=='DENIED','NO_ISSUE_FROM_FIT_ALONE')
        c=conn(db)
        _,control=w.request('CONTROL','U:CONTROL_BEGIN',coord={'balance':54,'credit':24,'amount':29,'vip':True})
        sources={}
        for label,q in [('ALLOW',anchor),('DENY',deny_anchor)]:
            rid='U:SOURCE_'+label;r=paid(c,w,rid,q);ck(r['label']==label,'SOURCE_CURRENT');sources[label]=rid
        for stage in ('CP1','CP2','CP3'):cp(c,w,stage,anchor)
        validation_ids={}
        for label,q in validation.items():
            rid='U:VALIDATE_'+label;changes={k:q[k] for k in AX if q[k]!=anchor[k]}
            ck(changes,'VALIDATION_NEW_POINT')
            r=selected_paid(c,w,rid,q,anchor,tuple(changes),changes)
            ck(r['kind']=='ORIGIN' and r['label']==consensus(hs,q)==label,'PROSPECTIVE_VALIDATION')
            validation_ids[label]=rid
        ck(family_from_paid(c,evidence(c))==hs,'ALL_EVIDENCE_STILL_MATCHES')
        c.close()
        ck(execute(db,'issue','U:AFTER_VALIDATION_NO_CERT',old_cert,anchor)['status']=='DENIED','NO_ISSUE_FROM_VALIDATION_ALONE')
        c=conn(db);proofs=fresh_math(c,w,'U:BOUND');ev=evidence(c)
        # Rejected calls use the same public transition API as the successful recovery.
        attempts=[
            ('MISSING_VALIDATION',dict(validation_ids={})),
            ('MISSING_PROOF',dict(proofs={})),
            ('STALE_EVIDENCE',dict(evidence=ev[:-1])),
            ('STALE_REVISION',dict(expected_revision=6)),
            ('EMPTY_CANDIDATE',dict(hs=[])),
        ]
        baseargs=dict(expected_revision=7,hs=hs,evidence=ev,sources=sources,proofs=proofs,parent_id=empty_parent,validation_ids=validation_ids)
        rejected=[]
        for name,change in attempts:
            before=state_digest(c)
            try:recover(c,w,**(baseargs|change))
            except ValueError as ex:
                ck(str(ex).startswith('FAMILY_C5U_'),'REJECTION_TYPE')
                ck(before==state_digest(c),'FAILED_RECOVERY_CHANGED_STATE')
                event(c,'U_RECOVERY_REJECTED',name,{'reason':str(ex),'state_sha256':before});rejected.append(name)
            else:raise RuntimeError('STOP_C5U_INVALID_RECOVERY_ACCEPTED_'+name)
        fid,certs=recover(c,w,**baseargs)
        ck(c.execute("SELECT status,revision FROM fences WHERE tenant='MESH_2'").fetchone()==('ACTIVE',8),'RECOVERED_ONLY_AFTER_PROOF')
        event(c,'U_RECOVERY_COMMITTED',fid,{'grammar_sha':dg(refine(COARSE)),'models':hs,'validation_ids':validation_ids,'proofs':certs})
        c.close()
        ck(execute(db,'issue','U:OLD_CERT_AFTER_RECOVERY',old_cert,anchor)['status']=='DENIED','OLD_CERT_CANNOT_REACTIVATE')
        points={}
        for label,box in [('ALLOW',BOX),('DENY',DENY_BOX)]:
            c=conn(db);q=novel(c,box,prior);c.close();points[label]=q
            rid='U:REUSE_'+label;prepare_request(db,w,rid,q)
            ck(execute(db,'issue',rid,certs[label],q)['status']=='ISSUED','NEW_CERTIFIED_ISSUE')
            ck(execute(db,'deliver',rid)['effect_created'],'NEW_DELIVERY')
            ck(execute(db,'deliver',rid)['status']=='ALREADY_ACKED','NO_DUPLICATE_EFFECT')
            c=conn(db);r=paid(c,w,'U:POST_'+label,q);ck(r['label']==label,'POST_ISSUE_MATCH');c.close()
        _,endcontrol=w.request('CONTROL','U:CONTROL_END',coord={'balance':54,'credit':24,'amount':29,'vip':True})
        ck(endcontrol['label']==control['label']=='ALLOW','OTHER_TENANT_CONTROL')
        ck(execute(db,'revoke','U:END')['status']=='REVOKED','REVOKE_BEFORE_KEY_RELEASE')
        ck(execute(db,'issue','U:AFTER_END',certs['ALLOW'],anchor)['status']=='DENIED','END_DENIES_NEW_REUSE')
        w.end();w=None
        c=conn(db);ck(c.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'SQLITE')
        sizes=[len(json.loads(r[0])) for r in c.execute('SELECT models FROM family_versions ORDER BY rowid')]
        totalreceivers=c.execute('SELECT count(*) FROM receiver').fetchone()[0]
        ck(totalreceivers==10,'RECEIVER_TOTAL')
        new_paid=c.execute("SELECT count(*) FROM paid WHERE id LIKE 'U:%'").fetchone()[0]
        ck(fit(obs(c),generate(COARSE))==[],'NEGATIVE_COARSE_RESULT_PRESERVED');c.close()
        wire=[json.loads(x) for x in (ses/'HTTP.jsonl').read_text().splitlines()]
        origins=[json.loads(x) for x in (ses/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
        out={'status':'PASS_LOCAL_C5U_BOUNDED_REFINEMENT_RECOVERY','parent_sha256':PIN,
             'initial_grammar_models':len(generate(COARSE)),'refined_grammar_models':len(generate(refine(COARSE))),
             'fitted_candidates':len(hs),'fitted_models':hs,'family_sizes':sizes,'baseline_events_preserved':prefix,
             'new_epochs':1,'new_native_graph_origins':len(origins),'new_paid_rows':new_paid,'new_http_events':len(wire),
             'new_paid_validations':2,'new_range_certificates':2,'new_certified_deliveries':2,'post_issue_matches':2,
             'receiver_effects_total':totalreceivers,'runtime_invalid_recoveries_rejected':rejected,
             'old_coarse_family_stays_empty':True,'old_native_archive_unchanged':True,
             'final_authority':'OFF_AFTER_EXPERIMENT_REVOCATION','history_mode':'COPY_OF_NATIVE_C5T_PREFIX_EXTENDED_WITH_FRESH_EPOCH_NOT_ORIGINAL_RUNNING_PROCESS',
             'limits':['ONE_PREDECLARED_MIDPOINT_REFINEMENT_NOT_OPEN_ENDED_SYNTHESIS','KNOWN_PINNED_PRIVATE_POLICY_FOR_RANGE_PROOFS',
                       'TRUSTED_SINGLE_HOST','NO_NEW_CONCURRENCY_OR_SIGKILL_TEST_IN_C5U','NO_REMOTE_ATTESTATION','NO_ECONOMICS','NOT_FULL_P1']}
        write(work/'REQUEST_POINTS.json',points);write(work/'REPORT.json',out)
        print('C5U_REPORT='+js(out),flush=True);return out
    finally:
        try:c.close()
        except Exception:pass
        if w is not None:
            try:execute(db,'revoke','U:STOP')
            except Exception as secondary:print('C5U_STOP_REVOKE_ERROR='+str(secondary),flush=True)
            w.end()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('work','code','parent','parent-s','parent-h','parent-o'):p.add_argument('--'+n,required=True)
    a=p.parse_args();run(a.work,a.code,a.parent,a.parent_s,a.parent_h,a.parent_o)
