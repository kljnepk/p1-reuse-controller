"""C6G R001R1 localhost connection-only retry and bounded challenge pacing.

Important safety boundary: the retry wrapper hooks *HTTPConnection.connect only*.
It cannot resend a request that was transmitted or whose response was lost.
A read/write error remains a hard STOP requiring audit of the original effect.
Pacing is deterministic and does not affect experiment points or source H.
"""
from __future__ import annotations
import errno
import http.client
import json
import os
import socket
import threading
import time
from pathlib import Path

LOOPBACK='127.0.0.1'
MAX_ATTEMPTS=6
RETRY_DELAYS_S=(0.25, 0.75, 2.0, 5.0, 10.0)
CHALLENGE_PAUSE_S=0.14
CHALLENGE_BLOCK=32
CHALLENGE_BLOCK_PAUSE_S=1.0

_patch_enabled=False
_stats={'connect_attempts':0,'connect_retries':0,'terminal_connect_failures':0,
        'paced_cases':0,'completed_cases':0}
_lock=threading.Lock()
_trace_path=None


def _record(data):
    with _lock:
        if data.get('event')=='CONNECT_ATTEMPT':_stats['connect_attempts']+=1
        if data.get('event')=='CONNECT_RETRY':_stats['connect_retries']+=1
        if data.get('event')=='CONNECT_TERMINAL':_stats['terminal_connect_failures']+=1
        if data.get('event')=='PACE':_stats['paced_cases']+=1
        path=_trace_path
        if path is not None and data.get('event') in ('CONNECT_RETRY','CONNECT_TERMINAL'):
            line=json.dumps(data,sort_keys=True,separators=(',',':'))+'\n'
            with path.open('a',encoding='utf8') as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())


def _transient(error):
    if isinstance(error,(TimeoutError,socket.timeout)):
        return True
    return isinstance(error,OSError) and error.errno in (
        errno.ETIMEDOUT,errno.ECONNREFUSED,errno.ENOBUFS,
        errno.EADDRNOTAVAIL,errno.EHOSTUNREACH,
    )


def make_connection_guard(original, attempts=MAX_ATTEMPTS, delays=RETRY_DELAYS_S,
                          record=_record, sleeper=time.sleep):
    """Retry only the TCP connection phase; do not retry request/response/commit."""
    if attempts<1 or len(delays)<attempts-1:
        raise ValueError('NET_GUARD_CONFIG')
    def guarded(conn):
        host=getattr(conn,'host',None)
        if host!=LOOPBACK:
            return original(conn)
        for attempt in range(attempts):
            try:
                record({'event':'CONNECT_ATTEMPT','attempt':attempt+1,'port':getattr(conn,'port',None)})
                return original(conn)
            except OSError as error:
                if not _transient(error):raise
                if attempt+1==attempts:
                    record({'event':'CONNECT_TERMINAL','attempts':attempt+1,
                            'port':getattr(conn,'port',None),'error_type':type(error).__name__,
                            'errno':getattr(error,'errno',None)})
                    raise
                record({'event':'CONNECT_RETRY','attempt':attempt+1,'next_attempt':attempt+2,
                        'port':getattr(conn,'port',None),'error_type':type(error).__name__,
                        'errno':getattr(error,'errno',None),'delay_s':delays[attempt]})
                sleeper(delays[attempt])
    return guarded


def enable(work):
    global _patch_enabled,_trace_path
    if _patch_enabled:raise RuntimeError('NET_GUARD_ALREADY_ENABLED')
    work=Path(work)
    _trace_path=work/'C6G_CONNECT_GUARD.jsonl'
    if _trace_path.exists():raise RuntimeError('NET_GUARD_LOG_ALREADY_EXISTS')
    http.client.HTTPConnection.connect=make_connection_guard(http.client.HTTPConnection.connect)
    _patch_enabled=True


def pace_challenge(index, total):
    """Bound local ephemeral-port creation rate across physical Graph/SQL/JOIN."""
    if not (isinstance(index,int) and isinstance(total,int) and 0<=index<total):
        raise ValueError('NET_GUARD_BAD_CHALLENGE_INDEX')
    time.sleep(CHALLENGE_PAUSE_S)
    if index and index%CHALLENGE_BLOCK==0:
        time.sleep(CHALLENGE_BLOCK_PAUSE_S)
    _record({'event':'PACE'})


def checkpoint(work,processed,total,last_id,physical_origin_count,emit=False):
    global _stats
    if not 0<=processed<=total:raise ValueError('NET_GUARD_BAD_CHECKPOINT')
    with _lock:
        _stats['completed_cases']=processed
        status=dict(_stats)
    status.update({'status':'PARTIAL' if processed<total else 'COMPLETE',
                   'processed':processed,'total':total,'last_completed_id':last_id,
                   'physical_origin_count':physical_origin_count,
                   'mechanism':'CONNECT_ONLY_RETRY_NO_ORIGIN_RESPONSE_REPLAY',
                   'pacing_s':CHALLENGE_PAUSE_S,'block_pause_s':CHALLENGE_BLOCK_PAUSE_S,
                   'pacing_block':CHALLENGE_BLOCK})
    path=Path(work)/'C6G_CHALLENGE_PROGRESS.jsonl'
    with path.open('a',encoding='utf8') as stream:
        stream.write(json.dumps(status,sort_keys=True,separators=(',',':'))+'\n')
        stream.flush()
        os.fsync(stream.fileno())
    if emit:
        print('C6G_PROGRESS='+str(processed)+'/'+str(total)+' '+str(status['connect_retries'])+'_CONNECT_RETRIES',flush=True)
    return status


def selftest():
    cases=[]
    class Dummy:
        def __init__(self,host=LOOPBACK):self.host=host;self.port=44771
    calls=[]
    def fake(conn):
        calls.append(1)
        if len(calls)==1:raise TimeoutError('injected connect-only timeout')
        return 'CONNECTED'
    records=[];sleeps=[]
    guarded=make_connection_guard(fake,attempts=3,delays=(0.0,0.0),
                                   record=records.append,sleeper=sleeps.append)
    assert guarded(Dummy())=='CONNECTED'
    assert len(calls)==2 and len(sleeps)==1
    cases.append('TRANSIENT_CONNECT_TIMEOUT_RETRIED_BEFORE_REQUEST')
    assert [r['event'] for r in records]==['CONNECT_ATTEMPT','CONNECT_RETRY','CONNECT_ATTEMPT']
    cases.append('RETRIES_LOGGED')
    calls=[];records=[]
    try:guarded(Dummy('example.org'))
    except TimeoutError:pass
    else:raise AssertionError('NONLOOPBACK_SHOULD_NOT_RETRY')
    assert len(calls)==1
    cases.append('NONLOOPBACK_NOT_RETRIED')
    calls=[];records=[]
    def always_error(conn):
        calls.append(1);raise TimeoutError('connect exhausted')
    limit=make_connection_guard(always_error,attempts=2,delays=(0.0,),
                                record=records.append,sleeper=lambda x:None)
    try:limit(Dummy())
    except TimeoutError:pass
    else:raise AssertionError('EXHAUSTED_CONNECT_MUST_STOP')
    assert len(calls)==2 and records[-1]['event']=='CONNECT_TERMINAL'
    cases.append('EXHAUSTION_FAIL_CLOSED')
    calls=[]
    def not_transient(conn):
        calls.append(1);raise OSError(errno.EACCES,'permission denied')
    no=make_connection_guard(not_transient,attempts=3,delays=(0,0),
                             record=lambda x:None,sleeper=lambda x:None)
    try:no(Dummy())
    except OSError as e:assert e.errno==errno.EACCES
    else:raise AssertionError('NONTRANSIENT_CONNECT_MUST_STOP')
    assert len(calls)==1
    cases.append('NONTRANSIENT_FAIL_CLOSED')
    # The guarded function has only the connection, no request bytes or response.
    import inspect
    assert list(inspect.signature(guarded).parameters)==['conn']
    cases.append('NO_REQUEST_REPLAY_INTERFACE')
    return {'status':'PASS_NET_GUARD_SELFTEST','count':len(cases),'cases':cases}
