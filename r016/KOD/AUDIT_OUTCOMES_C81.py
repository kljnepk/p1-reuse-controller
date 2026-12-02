"""Independent outcome audit grounded in physical service/consumer records.
Never imports the production outcome builder or controller.
"""
import json,collections
from pathlib import Path
from AUDIT_C72 import db,read,js,dg,sha,ck,truth

def audit_results(work,code,runs=None,require_returns=False):
    work=Path(work);code=Path(code);c=db(work/'MACHINE.sqlite')
    physical=db(work/'LIVE_TARGET/PHYSICAL.sqlite');initial=db(work/'INITIAL_DOWNSTREAM.sqlite')
    try:
        binding={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C76.py','OUTCOMES_C76.py')}
        bb=list(c.execute('SELECT * FROM c76_binding'));ck(len(bb)==1 and bb[0]['body']==js(binding) and bb[0]['digest']==dg(binding),'76_BINDING')
        boots=list(c.execute('SELECT * FROM c76_boots'));ck(all(b['source_sha']==binding['CONTROLLER_C76.py'] for b in boots),'76_BOOT_SOURCE')
        if runs is not None:
            ck({b['pid'] for b in boots}=={r['pid'] for r in runs},'76_ACTUAL_BOOTS')
            for r in runs:ck(next(b for b in boots if b['pid']==r['pid'])['state']==('CLOSED' if r['returncode']==0 else 'OPEN'),'76_BOOT_STATE')
        triggers={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        ck({'c76_no_result_update','c76_no_result_delete'}<=triggers,'76_IMMUTABLE_GATES_PRESENT')
        done={r['id']:r for r in c.execute("SELECT * FROM l_inbox WHERE state='DONE'")};out={r['request_id']:r for r in c.execute('SELECT * FROM c76_results')}
        ck(set(out)==set(done),'76_ALL_AND_ONLY_DONE')
        policy=read(work/'PRIVATE/TARGET.json')['policy'];events=list(c.execute('SELECT * FROM events ORDER BY seq'));byseq={e['seq']:e for e in events}
        published=[e for e in events if e['op']=='76_RESULT_COMMITTED'];ck(len(published)==len(out),'76_EXACT_RESULT_EVENTS')
        stats=collections.Counter();summaries=[]
        def evidence(obj,ident,coord,mode,before):
            p=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(ident,)).fetchone();real=physical.execute('SELECT receipt,request FROM origins WHERE id=?',(ident,)).fetchone()
            ck(p and real,'76_PHYSICAL_EVIDENCE_REQUIRED');raw=json.loads(p['receipt']);remote=json.loads(real['receipt'])
            ck(raw['join_receipt']==remote and p['receipt_sha']==dg(raw) and p['coord']==js(coord)==js(remote['coord']) and p['mode']==remote['mode']==mode,'76_ACTUAL_EVIDENCE')
            expected={'paid_id':ident,'mode':mode,'label':remote['label'],'receipt_sha':dg(raw),'generation':{k:remote[k] for k in ('epoch','version','context','schema_sha')}}
            ck(obj==expected and remote['label']==truth(coord,policy),'76_VERIFIED_LABEL_AND_CONTEXT')
            pp=[e for e in events if e['op']=='PAID' and json.loads(e['payload']).get('id')==ident]
            ck(len(pp)==1 and pp[0]['seq']<before,'76_PHYSICAL_BEFORE_RESULT')
            return remote['label']
        for ident,row in done.items():
            stored=out[ident];b=json.loads(stored['body']);coord=json.loads(row['coord']);history=json.loads(row['result']);ev=byseq.get(stored['event_seq'])
            denied=independent_refusals(c,physical,ident,code)
            ck(set(b)==({'denied_effect_attempts'} if denied else set())|{'contract','request_id','coord','status','ok','verified_label','verified_observation','historical_result','historical_result_sha','effects','contradicted_effects','compensation_performed','authorizes_future_reuse'},'76_RESULT_KEYS')
            ck(stored['digest']==dg(b) and ev and ev['op']=='76_RESULT_COMMITTED' and json.loads(ev['payload'])=={'request_id':ident,'result_sha':dg(b),'status':b['status']},'76_RESULT_EVENT_BIND')
            ck(b['contract']==('C81_VERIFIED_RESULT_WITH_EXPLICIT_NO_EFFECT_REFUSALS_V1' if denied else 'C76_VERIFIED_RESULT_WITH_EFFECT_HISTORY_V1') and b['request_id']==ident and b['coord']==coord and b['historical_result']==history and b['historical_result_sha']==dg(history),'76_HISTORY_UNCHANGED')
            ck(b.get('denied_effect_attempts',[])==denied,'81_EXPLICIT_REFUSAL_SET')
            expected_effects=[];init=c.execute('SELECT * FROM c70_initial WHERE id=?',(ident,)).fetchone()
            if init:
                actual=initial.execute('SELECT * FROM effects WHERE op_id=?',(ident,)).fetchone();r=json.loads(init['receipt']);eff=r['effect']
                ck(actual and actual['committed_sha']==dg(eff)==r['sha256'] and actual['request']==js(coord) and eff['request']==coord,'76_INITIAL_ACTUAL_EFFECT')
                expected_effects.append(('INITIAL_Y1',ident,eff['reused_y1'],r['sha256'],init['physical_id'],'REFERENCE_E2_AFTER_Y1'))
            for ack in c.execute("SELECT * FROM l_outbox WHERE request_id=? AND state='ACKED' ORDER BY rowid",(ident,)):
                real=physical.execute('SELECT payload,receipt FROM effects WHERE id=?',(ack['id'],)).fetchone();ck(real,'76_REMOTE_EFFECT_EXISTS');payload=json.loads(real['payload']);receipt=json.loads(real['receipt'])
                # A reconciled acknowledgement may annotate the same actual remote receipt.
                reply=json.loads(ack['response']);ck(payload==json.loads(ack['payload']) and all(reply[k]==receipt[k] for k in receipt if k!='reconciled'),'76_REMOTE_ACK_PRESERVED')
                expected_effects.append(('YCHILD',ack['id'],payload['label'],dg(reply),ident+':POST','AFTER_DURABLE_EFFECT'))
            ck(len(b['effects'])==len(expected_effects),'76_NO_HIDDEN_EFFECTS')
            bad=0
            for e,(kind,eid,label,rsha,pid,mode) in zip(b['effects'],expected_effects):
                ck(set(e)=={'kind','effect_id','committed','historical_label','effect_receipt_sha','verification','matches_verification','compensated'},'76_EFFECT_KEYS')
                ck(e['kind']==kind and e['effect_id']==eid and e['historical_label']==label and e['effect_receipt_sha']==rsha and e['committed'] is True and e['compensated'] is False,'76_HISTORICAL_EFFECT_NOT_ERASED')
                verified=evidence(e['verification'],pid,coord,mode,stored['event_seq']);match=label==verified
                ck(e['matches_verification'] is match,'76_EFFECT_TRUTH');bad+=not match
                stats['initial_contradictions' if kind=='INITIAL_Y1' else 'late_contradictions']+=not match
            mode=history['mode']
            if mode=='PHYSICAL_FALLBACK':pid=history['physical_id'];pm='PAID_FALLBACK'
            elif mode=='ORIGINAL_Y1_MATCHED':ck(init is not None,'76_INITIAL_FINAL');pid=init['physical_id'];pm='REFERENCE_E2_AFTER_Y1'
            else:ck(mode=='YCHILD_REUSE','76_HISTORICAL_MODE');pid=ident+':POST';pm='AFTER_DURABLE_EFFECT'
            label=evidence(b['verified_observation'],pid,coord,pm,stored['event_seq'])
            status='EFFECT_CONTRADICTED' if bad else ('EFFECT_CONFIRMED' if expected_effects else 'PHYSICAL_RESULT')
            ck(b['verified_label']==label and b['status']==status and b['ok'] is (bad==0) and b['contradicted_effects']==bad and b['compensation_performed'] is False and b['authorizes_future_reuse'] is False,'76_NO_FALSE_SUCCESS_OR_COMPENSATION')
            stats[status]+=1;stats['results']+=1;stats['verified_labels_correct']+=label==truth(coord,policy);stats['historical_wrong_final_labels']+=history['label']!=truth(coord,policy)
            summaries.append({'id':ident,'status':status,'ok':b['ok'],'verified_label':label,'historical_label':history['label'],'contradicted_effects':bad})
        if require_returns:
            inputs=sorted((work/'INPUTS').glob('*.json'),key=lambda p:int(p.stem))
            ck({p.name for p in (work/'RETURNS').glob('*.json')}=={p.name for p in inputs},'76_EXTERNAL_RETURN_SET')
            for p in inputs:
                ident=read(p)['id'];body=json.loads(out[ident]['body']);ck(read(work/'RETURNS'/p.name)==body,'76_EXTERNAL_RETURN_BIND')
                lines=[s[len('C76_RESULT='):] for s in (work/('REQUEST_'+p.stem+'.log')).read_text().splitlines() if s.startswith('C76_RESULT=')]
                ck(len(lines)==1 and json.loads(lines[0])==body,'76_PROCESS_RETURN_BOUND')
        return {'status':'PASS_C76_EXPLICIT_OUTCOME_AUDIT','counts':dict(stats),'results':summaries}
    finally:c.close();physical.close();initial.close()


def independent_refusals(c,physical,ident,code):
    result=[]
    for out in c.execute("SELECT * FROM l_outbox WHERE request_id=? AND state='DENIED' ORDER BY rowid",(ident,)):
        saved=c.execute('SELECT * FROM c81_refusals WHERE id=?',(out['id'],)).fetchone()
        ck(saved and saved['body']==out['response'] and saved['digest']==dg(json.loads(saved['body'])),'81_REFUSAL_RECORD')
        payload=json.loads(out['payload']);body=json.loads(saved['body'])
        expected={'status':'DENIED_LEASE_NO_EFFECT','id':out['id'],'payload_sha':dg(payload),
                  'wire_status':409,'wire_reply':{'error':'KERNEL_C6D_70_LEASE'},
                  'service_sha256':sha((Path(code)/'SERVICE_C71.py').read_bytes()),'committed':False,
                  'basis':'TRUSTED_FROZEN_SERVICE_CHECKS_EXISTING_EFFECT_BEFORE_LEASE_AND_ROLLS_BACK'}
        ck(body==expected,'81_TYPED_REFUSAL_CONTENT')
        wire=[w for w in physical.execute("SELECT * FROM wire WHERE path='/commit'") if json.loads(w['body'])==payload]
        ck(wire and all(w['status']==409 and json.loads(w['reply'])==body['wire_reply'] for w in wire),'81_PHYSICAL_REFUSAL_WIRE')
        ck(not physical.execute('SELECT 1 FROM effects WHERE id=?',(out['id'],)).fetchone() and
           not c.execute('SELECT 1 FROM receiver WHERE id=?',(out['id'],)).fetchone(),'81_ACTUAL_NO_EFFECT_OR_ACK')
        issue=c.execute('SELECT * FROM issues WHERE id=?',(out['id'],)).fetchone()
        dispatch=c.execute('SELECT * FROM u_dispatch WHERE id=?',(out['id'],)).fetchone()
        event=c.execute('SELECT * FROM events WHERE seq=?',(saved['event_seq'],)).fetchone()
        ck(issue and issue['status']=='DENIED' and dispatch and dispatch['payload_sha']==dg(payload) and
           dispatch['event_seq']<saved['event_seq'] and event['op']=='81_DEFINITE_EFFECT_REFUSAL' and
           event['payload']==saved['body'] and not c.execute('SELECT 1 FROM u_cancelled WHERE id=?',(out['id'],)).fetchone(),'81_DISPATCHED_REFUSAL_HISTORY')
        result.append(body)
    return result
