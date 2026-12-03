"""Reconstruct actual monitor purposes. Count root Git processes from their own Trace2 events."""
from collections import Counter
from contextlib import closing, contextmanager
import json
import os
import sqlite3
from git_stages import digest, encode, must


@contextmanager
def trace_to(path):
    var='P1_CI_GIT_TRACE_FILE'
    old=os.environ.get(var)
    os.environ[var]=str(path.resolve())
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(var,None)
        else:
            os.environ[var]=old


def git_counts(path):
    names={}
    exited={}
    with path.open(encoding='utf-8') as trace:
        for line in trace:
            r=json.loads(line)
            if '/' in r['sid']:
                continue
            if r['event']=='cmd_name':
                names[r['sid']]=r['name']
            if r['event']=='exit':
                exited[r['sid']]=r['code']
    counts=Counter()
    for sid,name in names.items():
        if name in ('clone','describe','fsck'):
            code=exited.get(sid)
            must(code==0 or (name=='describe' and code==128),'unfinished Git process '+name)
            counts[name]+=1
            if name=='describe' and code:
                counts['describe_deny']+=1
    return dict(sorted(counts.items()))


def copy_counts(receipts):
    states=Counter(r['checkout_state'] for r in receipts)
    must(set(states)<=set(('CREATED','REUSED','REBUILT')),'unknown checkout event')
    return {'clones':states['CREATED']+states['REBUILT'],'reused':states['REUSED'],'describes':len(receipts)}


def monitor_audit(work):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c, closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as worker:
        c.row_factory=sqlite3.Row
        events=[(seq,op,json.loads(body)) for seq,op,body in c.execute("select seq,op,payload from events where domain='JOINT' order by seq")]
        physical={i:json.loads(raw) for i,raw in worker.execute('select id,receipt from origins')}
        certs={r['id']:r for r in c.execute("select * from certificates where domain='JOINT'")}
        result=[]
        for r in c.execute('select * from c81_monitors order by event_seq'):
            plan=json.loads(r['body'])
            must(r['state']=='COMPLETE' and digest(r['body'].encode())==r['digest'],'durable monitor plan')
            rid=r['request_id']
            m=c.execute('select * from blind_monitor where ticket=?',(r['ticket'],)).fetchone()
            paid=c.execute('select * from paid where id=?',(plan['paid_id'],)).fetchone()
            actual=physical[plan['paid_id']]
            must(m['armed_event']<r['event_seq']<m['observation_event'] and m['state']=='PASS'
                 and actual==json.loads(paid['receipt'])['join_receipt'] and actual['coord']==plan['coord']
                 and actual['label']==plan['expected']==m['actual'] and m['receipt_sha']==paid['receipt_sha']
                 and m['physical_id']==actual['id'] and actual['mode']=='GUARD_CANARY','fresh physical monitor')
            out=json.loads(c.execute('select body from c76_results where request_id=?',(rid,)).fetchone()[0])
            coord=out['coord']
            before=[(op,p) for seq,op,p in events if seq<r['event_seq']]
            prior=any(op=='PAID' and p['coord']==coord for op,p in before)
            active=set()
            for op,p in before:
                if op=='CERTIFIED' and p['revision']==plan['revision']:
                    active.add(p['id'])
                if op=='X_CONTEXT_FENCED':
                    active.difference_update(p['revoked'])
            def inside(cert):
                box=json.loads(cert['box'])
                return all(lo<=coord[path.split('.')[0]][path.split('.')[1]]<=hi for path,(lo,hi) in box.items())
            covers=sorted(i for i in active if inside(certs[i]))
            fences=[p for seq,op,p in events if seq>r['event_seq'] and op=='X_CONTEXT_FENCED' and p['request_id']==rid]
            mode=out['historical_result']['mode']
            if fences:
                must(len(fences)==1 and fences[0]['physical_id']==actual['id']
                     and fences[0]['old_phase']!=fences[0]['new_phase']==actual['version'],'context fence evidence')
                category='CONTEXT_FENCE'
            elif mode=='YCHILD_REUSE':
                ack=c.execute("select payload from l_outbox where request_id=? and state='ACKED'",(rid,)).fetchone()
                must(ack and json.loads(ack[0])['lease']==actual['lease'] and covers and not prior,'lease consumed by child')
                category='CHILD_LEASE'
            elif mode=='PHYSICAL_FALLBACK':
                must(not covers or prior,'unexplained fallback')
                category='ALREADY_PAID' if covers else 'OUTSIDE_CERTIFICATE'
            else:
                raise AssertionError('unknown route after monitor')
            result.append({'id':rid,'category':category,'certificate':covers,'already_paid':prior,
                           'generation':actual['version'],'canary':plan['coord'],'observed':actual['label'],
                           'request_coord':coord,'final':out['verified_label']})
        must({r['id'] for r in result}=={x['id'].split(':MON:')[0] for x in physical.values() if x['mode']=='GUARD_CANARY'},
             'monitor count versus actual service')
        return result
