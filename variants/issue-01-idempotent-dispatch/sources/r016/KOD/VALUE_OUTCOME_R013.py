"""Reconstruct a typed client result from its paid receipt or a durable cached-value ACK."""
import json
from KERNEL_C6D import dg,js,require,sha
from VALUE_R013 import KIND,observation,validate,audit_slot,same_context
from OUTCOMES_C81 import paid

def postcheck_ids(request_id,effect_id):
    """Return the durable paid-read ID and monitor ticket for one effect.

    The first dispatch keeps the historical IDs. A proven no-effect retry is
    keyed by its distinct effect ID while remaining bound to the logical request.
    """
    effect_id=effect_id or request_id
    if effect_id==request_id:
        return request_id+':POST',request_id+':POST_MONITOR'
    suffix=sha(effect_id.encode('utf-8'))[:16]
    return request_id+':POST:'+suffix,request_id+':POST_MONITOR:'+suffix

def build(db,row,service_pin=None):
    rid=row['id'];q=json.loads(row['coord'])
    require(row['state']=='DONE' and row['result'] is not None,'R013_RESULT_PENDING')
    history=json.loads(row['result']);mode=history['mode']
    cfg=json.loads(db.execute('SELECT body FROM c70_binding WHERE id=1').fetchone()[0])['contract']
    orig,orig_rec,original=observation(db,cfg['source_id'])
    effects=[];selected=None;verification=None;slot=None
    initial=db.execute('SELECT * FROM c70_initial WHERE id=?',(rid,)).fetchone()
    if initial is not None:
        order=list(db.execute("SELECT seq,op,payload FROM events WHERE domain='JOINT' AND op='R013_INITIAL_VALUE_DELIVERED'"))
        ack=json.loads(initial['receipt']);item=ack['effect']
        require(initial['stage'] in ('MATCHED','REPAIR_STARTED','CONTEXT_CHANGED') and initial['coord']==js(q) and
                ack['status']=='COMMITTED' and ack['sha256']==dg(item) and
                item==dict(op_id=rid,source=orig['id'],source_receipt=orig['receipt_sha'],request=q,
                           client_value=original,contract=KIND),'R013_INITIAL_ACK')
        marks=[seq for seq,_,p in order if json.loads(p)==dict(id=rid,receipt_sha=ack['sha256'],contract=KIND)]
        paid_marks=[seq for seq,p in db.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='PAID'")
                    if json.loads(p)['id']==initial['physical_id']]
        require(len(marks)==len(paid_marks)==1 and marks[0]<paid_marks[0],'R013_INITIAL_CAUSAL_ORDER')
        ref,rr,v=observation(db,initial['physical_id'])
        comparable=same_context(rr,orig_rec)
        require(ref['mode']=='REFERENCE_E2_AFTER_Y1' and rr['coord']==q and
                comparable==(initial['stage']!='CONTEXT_CHANGED'),'R013_INITIAL_REFERENCE')
        effects.append(dict(kind='INITIAL_Y1',id=rid,source=orig['id'],delivered=original,observed=v,
                            reference=ref['id'],comparable=comparable,matches=(original==v) if comparable else None))
    rows=list(db.execute('SELECT * FROM l_outbox WHERE request_id=? ORDER BY rowid',(rid,)))
    denied=[]
    for out in rows:
        if out['state']=='CANCELLED':
            continue
        if out['state']=='DENIED':
            from VALUE_ADAPTER_R013 import SERVICE_PIN
            refusal=db.execute('SELECT * FROM c81_refusals WHERE id=?',(out['id'],)).fetchone()
            require(refusal and refusal['body']==out['response'],'R013_REFUSAL_RECEIPT')
            data=json.loads(refusal['body']);p=json.loads(out['payload'])
            issue=db.execute('SELECT status FROM issues WHERE id=?',(out['id'],)).fetchone()
            dispatch=db.execute('SELECT event_seq,payload_sha FROM u_dispatch WHERE id=?',(out['id'],)).fetchone()
            ev=db.execute('SELECT op,payload FROM events WHERE seq=?',(refusal['event_seq'],)).fetchone()
            require(refusal['digest']==dg(data) and data['id']==out['id'] and data['service_sha256']==(service_pin or SERVICE_PIN)
                    and data['status']=='DENIED_LEASE_NO_EFFECT' and data['committed'] is False
                    and data['wire_status']==409 and data['wire_reply']=={'error':'KERNEL_C6D_70_LEASE'}
                    and issue and issue[0]=='DENIED' and ev and ev[0]=='81_DEFINITE_EFFECT_REFUSAL' and ev[1]==refusal['body']
                    and dispatch and dispatch[0]<refusal['event_seq'] and dispatch[1]==data['payload_sha']==dg(p)
                    and not db.execute('SELECT 1 FROM receiver WHERE id=?',(out['id'],)).fetchone(),'R013_REFUSED_NO_EFFECT')
            denied.append(data)
            continue
        require(out['state']=='ACKED','R013_UNRESOLVED_DELIVERY')
        require(out['request_id']==rid,'R013_OUTBOX_REQUEST_BIND')
        body=json.loads(out['payload']);ack=json.loads(out['response']);sid=out['source_id']
        anchor,arec,v=observation(db,sid)
        d=db.execute('SELECT payload_sha,revision,event_seq FROM u_dispatch WHERE id=?',(out['id'],)).fetchone()
        issued=db.execute('SELECT * FROM issues WHERE id=?',(out['id'],)).fetchone()
        cert=db.execute('SELECT * FROM certificates WHERE id=?',(issued['certificate'],)).fetchone() if issued is not None else None
        received=db.execute('SELECT label FROM receiver WHERE id=?',(out['id'],)).fetchone()
        require(v==original and anchor['mode']=='PROSPECTIVE_VALIDATION' and cert and issued['status']=='ACKED'
                and d and cert['source']==sid and cert['revision']==issued['revision']==out['revision']==d['revision']
                and dg(json.loads(cert['proof']))==body['cert_sha'] and issued['coord']==js(q)
                and json.loads(cert['proof'])['full_result']==dict(contract=KIND,reference=orig['id'],reference_sha=dg(original),
                                                                  anchor_sha=dg(v),authorizes_cached_value=True)
                and d['payload_sha']==dg(body) and received and received[0]=='ALLOW'
                and ack['id']==body['id']==out['id'] and ack['coord']==body['coord']==q and
                ack['status']=='COMMITTED' and ack['label']==body['label']=='ALLOW' and
                ack['source_sha']==body['source_sha']==anchor['receipt_sha'] and ack['cert_sha']==body['cert_sha']
                and ack['value_source']==sid and ack['client_value']==v and ack['value_sha256']==dg(v)
                and ack['lease_sha']==dg(body['lease']) and arec['epoch']==body['lease']['epoch'] and
                arec['version']==body['lease']['phase']==ack['phase'],'R013_ACK_BINDING')
        n,audit=audit_slot(db,out['id'],cfg['schema']['result_contract']['audit_every'])
        slot=dict(ordinal=n,selected=audit)
        actual=None;post=None;comparable=None
        if audit:
            post,post_ticket=postcheck_ids(rid,out['id'])
            paid(db,post,q,'AFTER_DURABLE_EFFECT');_,post_receipt,actual=observation(db,post)
            comparable=same_context(arec,post_receipt)
            records=[json.loads(raw) for raw, in db.execute("SELECT body FROM l_decisions WHERE kind='POST_RESULT'")]
            if comparable:
                require(any(z['id']==rid and z['expected']=='ALLOW' and z['match']==(v==actual) for z in records),
                        'R013_SELECTED_POSTCHECK')
            else:
                retired=[json.loads(raw) for raw, in db.execute("SELECT payload FROM events WHERE op='R013_RETIRED_CONTEXT'")]
                require(any(z==dict(id=rid,ticket=post_ticket,physical_id=post) for z in retired) and
                        not any(z['id']==rid for z in records),'R013_POST_CONTEXT')
        else:
            unsampled_post,_=postcheck_ids(rid,history.get('effect_id') or rid)
            require(not db.execute("SELECT 1 FROM paid WHERE id=?",(unsampled_post,)).fetchone() and mode=='FULL_VALUE_CACHED',
                    'R013_UNSAMPLED_HAS_NO_REQUEST_VERIFICATION')
        selected=v
        effects.append(dict(kind='YCHILD',id=out['id'],source=sid,delivered=v,observed=actual,reference=post,
                            comparable=comparable,matches=v==actual if comparable else None))
    if mode=='FULL_VALUE_CACHED':
        require(slot and not slot['selected'] and selected is not None and history['effect_id']==effects[-1]['id'],
                'R013_CACHED_RESULT')
        answer=selected;status='CACHED_UNCHECKED'
    else:
        if mode=='PHYSICAL_FALLBACK':
            ident=history['physical_id'];expected_mode='PAID_FALLBACK'
        elif mode=='ORIGINAL_Y1_MATCHED':
            require(initial and initial['stage']=='MATCHED','R013_MATCHED_SOURCE')
            ident=initial['physical_id'];expected_mode='REFERENCE_E2_AFTER_Y1'
        else:
            require(mode=='YCHILD_REUSE' and slot and slot['selected'] and history['effect_id']==effects[-1]['id'],
                    'R013_CHECKED_CACHE')
            ident,_=postcheck_ids(rid,history['effect_id']);expected_mode='AFTER_DURABLE_EFFECT'
        verification=paid(db,ident,q,expected_mode)
        _,_,answer=observation(db,ident)
        status='PHYSICAL_RESULT' if not effects else 'EFFECT_CONFIRMED'
    if initial is not None and initial['stage']=='CONTEXT_CHANGED':
        status='INCOMPARABLE_REFERENCE'
    if any(e.get('comparable') is False for e in effects):
        status='INCOMPARABLE_REFERENCE'
    if any(e['matches'] is False for e in effects):
        status='EFFECT_CONTRADICTED'
    return dict(contract=KIND,request_id=rid,coord=q,mode=mode,status=status,client_value=validate(answer),
                verified_observation=verification,effects=effects,audit=slot,denied_effect_attempts=denied,
                compensation_performed=False)

def stored(db,row,builder=build):
    rec=db.execute('SELECT * FROM c76_results WHERE request_id=?',(row['id'],)).fetchone()
    require(rec is not None,'R013_RESULT_NOT_PUBLISHED')
    answer=builder(db,row)
    require(rec['body']==js(answer) and rec['digest']==dg(answer),'R013_DURABLE_VALUE')
    ev=db.execute('SELECT op,payload FROM events WHERE seq=?',(rec['event_seq'],)).fetchone()
    require(ev and ev['op']=='76_RESULT_COMMITTED' and json.loads(ev['payload'])==
            dict(request_id=row['id'],result_sha=dg(answer),status=answer['status']),'R013_DURABLE_VALUE_EVENT')
    return answer
