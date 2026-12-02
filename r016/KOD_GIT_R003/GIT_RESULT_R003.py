"""Read-only verification of a named Git result sourced from earlier C81 observations."""
import json
import re
from KERNEL_C6D import js, dg, require
from OUTCOMES_C81 import paid
from SCHEMA_C70 import Schema

CONTRACT = 'GIT_CERTIFIED_EXACT_TAG_V1'
CADENCE = 3


def width_only(prior, q):
    old = prior.get('display', {}).get('width')
    new = q.get('display', {}).get('width')
    return (type(old) is int and type(new) is int and 4 <= old <= 40 and 4 <= new <= 40
            and old != new and {**prior,'display':{**prior['display'],'width':new}} == q)


def full_tag(record):
    tag=record.get('exact_tag')
    name, head = record.get('git_name'), record.get('head')
    if (not isinstance(tag,dict) or record.get('git_rc')!=0 or record.get('label')!='ALLOW'
            or not isinstance(name,str) or not name or re.search(r'-[0-9]+-g[0-9a-f]+$',name)
            or not isinstance(head,str) or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',head)
            or tag.get('format')!='GIT_EXACT_TAG_V1' or tag.get('ref')!='refs/tags/'+name
            or tag.get('head')!=head or not re.fullmatch(r'[0-9a-f]{%d}'%len(head),str(tag.get('object','')))):
        return None
    return dict(head=head, name=name, tag=tag)


def observation(c, ident):
    row=c.execute("select * from paid where domain='JOINT' and id=?",(ident,)).fetchone()
    require(row is not None,'R003_PAID_MISSING')
    bound=paid(c,ident,json.loads(row['coord']),row['mode'])
    return json.loads(row['receipt'])['join_receipt'],bound['receipt_sha']


def contexts(c, canary):
    body=json.loads(c.execute('select body from c70_calls where id=?',(canary['id'],)).fetchone()[0])
    if not body.get('upstream'):
        return None
    recs={**body['upstream'],'TARGET':canary}
    return {r:{k:rec[k] for k in ('role','version','epoch','context','schema_sha')} for r,rec in recs.items()}


def event_number(c, op, body):
    rows=c.execute("select seq from events where domain='JOINT' and op=? and payload=?",(op,js(body))).fetchall()
    require(len(rows)==1,'R003_EVENT_BIND')
    return rows[0][0]


def paid_number(c, record, receipt_hash):
    data={k:record[k] for k in ('id','coord','label','mode')}
    return event_number(c,'PAID',{**data,'receipt_sha':receipt_hash})


def acknowledged(c,row):
    out=c.execute('select * from l_outbox where request_id=?',(row['id'],)).fetchall()
    if len(out)!=1 or out[0]['state']!='ACKED' or c.execute('select 1 from c70_initial where id=?',(row['id'],)).fetchone():
        return None
    out=out[0]
    issue=c.execute("select * from issues where id=? and domain='JOINT' and status='ACKED'",(out['id'],)).fetchone()
    rec=c.execute('select * from receiver where id=?',(out['id'],)).fetchone()
    require(issue and rec and rec['label']==issue['label'] and rec['domain']==issue['domain']=='JOINT','R003_ACK_STATE')
    expected=dg(dict(id=out['id'],domain='JOINT',revision=issue['revision'],epoch=issue['epoch'],
                     label=issue['label'],coord=json.loads(issue['coord']),cert=issue['certificate']))
    require(rec['receipt_sha']==expected,'R003_RECEIVER_DIGEST')
    payload,reply=json.loads(out['payload']),json.loads(out['response'])
    cert=c.execute('select * from certificates where id=?',(issue['certificate'],)).fetchone()
    anchor,anchor_sha=observation(c,cert['source'])
    require(reply['status']=='COMMITTED' and all(payload[k]==reply[k] for k in ('id','coord','label','cert_sha','source_sha'))
            and js(payload['coord'])==row['coord']==issue['coord'] and out['id']==payload['id']
            and cert['label']==issue['label']==payload['label'] and cert['revision']==issue['revision']==out['revision']
            and payload['source_sha']==anchor_sha and out['source_id']==cert['source']
            and payload['cert_sha']==dg(json.loads(cert['proof'])) and reply['lease_sha']==dg(payload['lease']),
            'R003_ACK_PROVENANCE')
    mon=c.execute("select body from c81_monitors where request_id=? and state='COMPLETE' order by rowid desc limit 1",(row['id'],)).fetchone()
    if not mon:
        return None
    plan=json.loads(mon[0])
    guard,gs=observation(c,plan['paid_id'])
    require(guard['mode']=='GUARD_CANARY' and payload['lease']==guard['lease'] and
            guard['version']==reply['phase']==payload['lease']['phase'] and guard['epoch']==issue['epoch'],
            'R003_MONITOR_LEASE')
    return out,issue,cert,anchor,anchor_sha,guard,gs,expected


def candidates(c,row,known_witness=None):
    choice=c.execute('select coord,accept_exact_tag from r003_options where request_id=?',(row['id'],)).fetchone()
    if choice is None or not choice['accept_exact_tag']:
        return None
    require(choice['coord']==row['coord'],'R003_REQUEST_OPT_IN')
    bound=acknowledged(c,row)
    if bound is None:
        return None
    out,issue,cert,anchor,ash,guard,gsh,receiver_sha=bound
    q=json.loads(row['coord'])
    tag=full_tag(anchor)
    if cert['label']!='ALLOW' or tag is None or full_tag(guard)!=tag:
        return None
    ack=event_number(c,'DURABLE_ACK',{'id':out['id'],'receipt_sha':receiver_sha})
    binding=c.execute('select body,digest from c70_binding where id=1').fetchone()
    decoded=json.loads(binding['body'])
    require(dg(decoded)==binding['digest'],'R003_SCHEMA_BIND')
    schema=Schema(decoded['contract']['schema'])
    models=json.loads(c.execute("select models from family where domain='JOINT' and revision=?",(cert['revision'],)).fetchone()[0])
    proof=json.loads(cert['proof'])
    require(schema.spec['schema_id']=='CI_GIT_DESCRIBE' and schema.digest==guard['schema_sha']==proof['schema_sha']
            and proof['h_sha']==dg(models) and proof['box']==json.loads(cert['box']) and schema.contains(q,proof['box'])
            and schema.consensus(models,q)==cert['label'] and proof['anchor_sha']==ash
            and proof['epoch']==guard['epoch'] and proof['phase']==guard['version'],'R003_CLASS_SCOPE')
    # ACK order is immutable and includes earlier verified and reused child effects.
    ledger=c.execute("select i.id,r.receipt_sha from issues i join receiver r on r.id=i.id where i.certificate=? and i.revision=? and i.epoch=? and i.status='ACKED'",
                     (cert['id'],cert['revision'],cert['epoch']))
    ordered=sorted((event_number(c,'DURABLE_ACK',{'id':i,'receipt_sha':h}),i) for i,h in ledger)
    earlier=[i for seq,i in ordered if seq<=ack]
    require(earlier and earlier[-1]==out['id'],'R003_CERT_ORDER')
    if (len(earlier)-1)%CADENCE==0:
        return None
    checked=None
    for eid in reversed(earlier[:-1]):
        prev=c.execute("select request_id from l_outbox where id=? and state='ACKED'",(eid,)).fetchone()
        pr=c.execute('select body from c76_results where request_id=? and event_seq<?',(prev[0],ack)).fetchone() if prev else None
        if pr is None:
            continue
        from OUTCOMES_C81 import stored
        prior=stored(c,c.execute('select * from l_inbox where id=?',(prev[0],)).fetchone())
        if prior['ok'] and prior['status']=='EFFECT_CONFIRMED' and any(e['effect_id']==eid and e['matches_verification'] for e in prior['effects']):
            checked=eid
            break
    if checked is None:
        return None
    scope=('epoch','version','context','schema_sha','input','refs_sha','artifact_key')
    current_context=contexts(c,guard)
    if current_context is None or contexts(c,anchor)!=current_context or any(anchor.get(k)!=guard.get(k) for k in scope):
        return None
    # Only use full observations predating this request's monitor, never a later receipt during replay.
    boundary=paid_number(c,guard,gsh)
    require(boundary and boundary<ack,'R003_MONITOR_ORDER')
    if known_witness is None:
        coords=[js(schema.patch(q,{'display.width':v})) for v in schema.by_name['display.width']['values'] if v!=q['display']['width']]
        if not coords:
            return None
        slots=','.join('?' for _ in coords)
        witnesses=[r[0] for r in c.execute("select id from paid where domain='JOINT' and label='ALLOW' and coord in ("+slots+") order by rowid desc",coords)]
    else:
        witnesses=[known_witness]
    for wid in witnesses:
        w,wh=observation(c,wid)
        if not width_only(w['coord'],q) or full_tag(w)!=tag or any(w.get(k)!=guard.get(k) for k in scope):
            continue
        if not w.get('checkout_key') or not w.get('signature') or paid_number(c,w,wh)>=boundary or contexts(c,w)!=current_context:
            continue
        return dict(contract=CONTRACT,request_id=row['id'],coord=q,accept_exact_tag=True,generation=guard['version'],head=tag['head'],
                    version_name=tag['name'],label='ALLOW',effect_id=out['id'],certificate=cert['id'],
                    certificate_sha256=dg(json.loads(cert['proof'])),ack_sha256=dg(json.loads(out['response'])),
                    child_number=len(earlier),previous_checked_effect=checked,
                    anchor_id=anchor['id'],anchor_sha256=ash,monitor_id=guard['id'],monitor_sha256=gsh,
                    witness_id=wid,witness_sha256=wh,checkout_key=w['checkout_key'],exact_tag=tag['tag'],
                    context=current_context,fresh_physical_for_request=False)
    return None


def stored_result(c,row):
    rec=c.execute('select body,digest,event_seq from r003_named_results where request_id=?',(row['id'],)).fetchone()
    if rec is None:
        return None
    actual=json.loads(rec[0])
    body=candidates(c,row,actual['witness_id'])
    require(row['state']=='DONE' and body is not None and body==actual and dg(body)==rec[1] and json.loads(row['result'])==
            {'mode':'R003_EXACT_TAG_REUSE','label':'ALLOW','effect_id':body['effect_id']}, 'R003_STORED_RESULT')
    ev=c.execute('select op,payload from events where seq=?',(rec['event_seq'],)).fetchone()
    require(ev and ev['op']=='R003_NAMED_RESULT' and json.loads(ev['payload'])==
            {'id':row['id'],'sha256':rec['digest'],'context_checked':body['context']},'R003_RESULT_EVENT')
    require(not c.execute("select 1 from paid where id=?",(row['id']+':POST',)).fetchone(),'R003_DOUBLE_SOURCE')
    return body
