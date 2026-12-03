"""C81 verified outcomes, including explicit, bound no-effect refusals.
Derived from frozen C76; unchanged paths preserve the C76 result bytes.
Reads only the controller's own ledger. No worker/private oracle access or calls.
"""
import json
from KERNEL_C6D import require,js,dg

def schema(c):
    c.executescript('''
    CREATE TABLE IF NOT EXISTS c76_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS c76_boots(pid INTEGER PRIMARY KEY,state TEXT NOT NULL,source_sha TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS c76_results(request_id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS c76_no_result_update BEFORE UPDATE ON c76_results BEGIN SELECT RAISE(ABORT,'C76_IMMUTABLE_RESULT'); END;
    CREATE TRIGGER IF NOT EXISTS c76_no_result_delete BEFORE DELETE ON c76_results BEGIN SELECT RAISE(ABORT,'C76_IMMUTABLE_RESULT'); END;
    ''')

def paid(c,ident,coord,mode):
    p=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(ident,)).fetchone()
    require(p is not None and p['mode']==mode and p['coord']==js(coord),'76_PAID_COORD_AND_MODE')
    raw=json.loads(p['receipt']);rec=raw['join_receipt'];call=c.execute('SELECT * FROM c70_calls WHERE id=?',(ident,)).fetchone()
    require(call and p['receipt_sha']==dg(raw) and call['digest']==dg(json.loads(call['body']))==raw['request_sha'],'76_PAID_DIGEST')
    require(rec['id']==ident and rec['coord']==coord and rec['label']==p['label']==raw['label'] and rec['mode']==mode,'76_PAID_RECEIPT_BIND')
    require(json.loads(call['body'])['coord']==coord,'76_CALL_COORD')
    return {'paid_id':ident,'mode':mode,'label':p['label'],'receipt_sha':p['receipt_sha'],
        'generation':{k:rec[k] for k in ('epoch','version','context','schema_sha')}}

def build(c,row):
    require(row['state']=='DONE' and row['result'] is not None,'76_ONLY_DONE_HAS_FINAL_RESULT')
    ident=row['id'];coord=json.loads(row['coord']);historical=json.loads(row['result']);mode=historical['mode'];effects=[]
    initial=c.execute('SELECT * FROM c70_initial WHERE id=?',(ident,)).fetchone()
    if initial:
        require(initial['coord']==row['coord'] and initial['stage'] in ('MATCHED','REPAIR_STARTED'),'76_INITIAL_COMPLETED')
        receipt=json.loads(initial['receipt']);effect=receipt['effect']
        require(receipt['status']=='COMMITTED' and receipt['sha256']==dg(effect) and effect['op_id']==ident and effect['request']==coord,'76_INITIAL_RECEIPT')
        check=paid(c,initial['physical_id'],coord,'REFERENCE_E2_AFTER_Y1')
        effects.append({'kind':'INITIAL_Y1','effect_id':ident,'committed':True,'historical_label':effect['reused_y1'],
            'effect_receipt_sha':receipt['sha256'],'verification':check,'matches_verification':effect['reused_y1']==check['label'],
            'compensated':False})
    outs=list(c.execute('SELECT * FROM l_outbox WHERE request_id=? ORDER BY rowid',(ident,)))
    for out in outs:
        if out['state']=='CANCELLED':continue
        if out['state']=='DENIED':
            refusal(c,out)
            continue
        require(out['state']=='ACKED' and out['response'] is not None,'76_NO_UNRESOLVED_EFFECT')
        payload=json.loads(out['payload']);reply=json.loads(out['response']);ack=c.execute('SELECT * FROM receiver WHERE id=?',(out['id'],)).fetchone()
        require(ack and payload['coord']==coord and payload['id']==out['id'] and reply['status']=='COMMITTED' and
            all(reply[k]==payload[k] for k in ('id','coord','label','cert_sha','source_sha')) and reply['lease_sha']==dg(payload['lease']) and ack['label']==payload['label'],'76_REMOTE_ACK')
        check=paid(c,ident+':POST',coord,'AFTER_DURABLE_EFFECT')
        post=[json.loads(r['body']) for r in c.execute("SELECT body FROM l_decisions WHERE kind='POST_RESULT'") if json.loads(r['body'])['id']==ident]
        expected={'id':ident,'label':check['label'],'expected':payload['label'],'match':check['label']==payload['label']}
        require(post and all(p==expected for p in post),'76_POST_DECISION')
        effects.append({'kind':'YCHILD','effect_id':out['id'],'committed':True,'historical_label':payload['label'],
            'effect_receipt_sha':dg(reply),'verification':check,'matches_verification':payload['label']==check['label'],
            'compensated':False})
    if mode=='PHYSICAL_FALLBACK':
        observation=paid(c,historical['physical_id'],coord,'PAID_FALLBACK')
        require(observation['label']==historical['label'],'76_FALLBACK_LABEL')
    elif mode=='ORIGINAL_Y1_MATCHED':
        require(initial and initial['stage']=='MATCHED','76_ORIGINAL_MATCH')
        observation=paid(c,initial['physical_id'],coord,'REFERENCE_E2_AFTER_Y1')
        require(observation['label']==historical['label'],'76_ORIGINAL_LABEL')
    else:
        require(mode=='YCHILD_REUSE' and any(e['kind']=='YCHILD' and e['effect_id']==historical['effect_id'] and e['historical_label']==historical['label'] for e in effects),'76_REUSE_HISTORICAL_ACK')
        observation=paid(c,ident+':POST',coord,'AFTER_DURABLE_EFFECT')
    bad=[e for e in effects if not e['matches_verification']]
    status='EFFECT_CONTRADICTED' if bad else ('EFFECT_CONFIRMED' if effects else 'PHYSICAL_RESULT')
    body = {'contract':'C76_VERIFIED_RESULT_WITH_EFFECT_HISTORY_V1','request_id':ident,'coord':coord,
        'status':status,'ok':not bool(bad),'verified_label':observation['label'],'verified_observation':observation,
        'historical_result':historical,'historical_result_sha':dg(historical),'effects':effects,
        'contradicted_effects':len(bad),'compensation_performed':False,'authorizes_future_reuse':False}

    denied = [refusal(c,o) for o in outs if o['state']=='DENIED']
    if denied:
        body['contract']='C81_VERIFIED_RESULT_WITH_EXPLICIT_NO_EFFECT_REFUSALS_V1'
        body['denied_effect_attempts']=denied
    return body

def stored(c,row):
    result=c.execute('SELECT * FROM c76_results WHERE request_id=?',(row['id'],)).fetchone()
    require(result is not None,'76_RESULT_NOT_DURABLE')
    body=build(c,row);event=c.execute('SELECT * FROM events WHERE seq=?',(result['event_seq'],)).fetchone()
    require(result['body']==js(body) and result['digest']==dg(body) and event and event['op']=='76_RESULT_COMMITTED'
        and json.loads(event['payload'])=={'request_id':row['id'],'result_sha':dg(body),'status':body['status']},'76_STORED_RESULT_BIND')
    return body


def refusal(c,out):
    from RUNTIME_C81 import SERVICE_PIN
    row=c.execute('SELECT * FROM c81_refusals WHERE id=?',(out['id'],)).fetchone()
    require(row and row['body']==out['response'] and row['digest']==dg(json.loads(row['body'])),'81_REFUSAL_STORED')
    body=json.loads(row['body']);payload=json.loads(out['payload'])
    expected={'status':'DENIED_LEASE_NO_EFFECT','id':out['id'],'payload_sha':dg(payload),
              'wire_status':409,'wire_reply':{'error':'KERNEL_C6D_70_LEASE'},'service_sha256':SERVICE_PIN,
              'committed':False,'basis':'TRUSTED_FROZEN_SERVICE_CHECKS_EXISTING_EFFECT_BEFORE_LEASE_AND_ROLLS_BACK'}
    require(body==expected and out['state']=='DENIED','81_REFUSAL_KNOWN_SERVICE_CONTRACT')
    issue=c.execute('SELECT * FROM issues WHERE id=?',(out['id'],)).fetchone()
    dispatch=c.execute('SELECT * FROM u_dispatch WHERE id=?',(out['id'],)).fetchone()
    ev=c.execute('SELECT * FROM events WHERE seq=?',(row['event_seq'],)).fetchone()
    require(issue and issue['status']=='DENIED' and dispatch and dispatch['payload_sha']==dg(payload) and
            ev and ev['op']=='81_DEFINITE_EFFECT_REFUSAL' and ev['payload']==row['body'] and
            dispatch['event_seq']<row['event_seq'] and
            not c.execute('SELECT 1 FROM receiver WHERE id=?',(out['id'],)).fetchone() and
            not c.execute('SELECT 1 FROM u_cancelled WHERE id=?',(out['id'],)).fetchone(),'81_REFUSAL_NO_ACK_OR_UNSENT_CANCELLATION')
    return body
