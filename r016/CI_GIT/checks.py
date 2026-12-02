"""Focused regressions at the cache, certificate and CI publication boundaries."""
from contextlib import closing
from pathlib import Path
import sqlite3

from git_stages import GitStages, git, must


def expect_failure(fn, phrase):
    try:
        fn()
    except (ValueError,RuntimeError,sqlite3.IntegrityError) as e:
        must(phrase in str(e), 'unexpected refusal '+str(e))
        return
    raise AssertionError('operation accepted: '+phrase)


def cache_tests(conf, root, point):
    s=GitStages({**conf,'objects':str(root),'stage_cache':True})
    a,_=s.mirror('first/A')
    must(not s.hit,'first clone')
    second,_=s.mirror('second/A')
    must(s.hit and a==second,'share exact input')
    b,_=s.verify(a)
    must(not s.hit,'initial fsck')
    must(s.verify(second)[0]==b and s.hit,'same sealed object')
    restarted=GitStages({**conf,'objects':str(root),'stage_cache':True})
    must(restarted.verify(a)[0]==b and not restarted.hit,'restart must reverify')
    expect_failure(lambda:s.target(point,99,b),'unknown source revision')
    expect_failure(lambda:GitStages({**conf,'objects':str(root),'bundle_sha256':'0'*64}),'bundle hash')
    # Change a private test mirror only. Its reference names remain identical.
    with (s._directory(a['key'])/'config').open('ab') as f:
        f.write(b'\n# unexpected edit\n')
    expect_failure(lambda:s.verify(a),'cached mirror changed')
    expect_failure(lambda:s.target(point,1,b),'Git mirror changed')
    expect_failure(lambda:git('--git-dir',root/'missing','describe','--tags',allow_describe_failure=True),'Git 128')
    return ['SHARED_CLONE','SHARED_FSCK','REVERIFY_AFTER_RESTART','UNKNOWN_GENERATION','SOURCE_PIN',
            'CHANGED_MIRROR_B','CHANGED_MIRROR_TARGET','UNRELATED_GIT_ERROR']


def schema_test(spec, anchor):
    from SCHEMA_C70 import Schema
    import copy
    restricted=copy.deepcopy(spec)
    next(x for x in restricted['fields'] if x['path']=='display.width')['certificate_requires_validated_value']=True
    schema=Schema(restricted)
    bounds={e['path']:[anchor[e['path'].split('.')[0]][e['path'].split('.')[1]]]*2 for e in restricted['fields']}
    must(schema.permits_validation_scope(bounds,anchor),'tested field value')
    bounds['display.width']=[7,12]
    must(not schema.permits_validation_scope(bounds,anchor),'out-of-scope certificate')
    return ['CERT_TESTED_VALUE','CERT_UNVALIDATED_VALUE_REFUSED']


def ledger_test(path):
    with closing(sqlite3.connect(path)) as db,db:
        expect_failure(lambda:db.execute('update releases set body=body'),'IMMUTABLE')
        expect_failure(lambda:db.execute('delete from releases'),'IMMUTABLE')
    return ['IMMUTABLE_UPDATE','IMMUTABLE_DELETE']


def shallow_cache_tests(conf,root,point):
    import copy
    from monitor_audit import git_counts,trace_to
    root.mkdir()
    trace=root/'GIT_TRACE.jsonl'
    with trace_to(trace):
        options={**conf,'objects':str(root/'objects'),'stage_cache':True,'checkout_cache':True,'checkout_limit':1}
        s=GitStages(options)
        a,_=s.mirror('test/A')
        b,_=s.verify(a)
        q=copy.deepcopy(point)
        q['source']['revision']=1
        first=s.target(q,1,b)
        must(first['checkout_state']=='CREATED' and first['label']=='ALLOW','first physical checkout')
        q['display']['width']=12
        wider=s.target(q,1,b)
        must(wider['checkout_state']=='REUSED' and first['git_name']!=wider['git_name'] and
             wider['git_name'].startswith(first['git_name']),'same checkout, fresh formatted name')
        q['release']['channel']=0
        night=s.target(q,1,b)
        must(night['checkout_state']=='REUSED' and night['git_rc']==128 and not night['git_name'],'nightly name unavailable')
        q['release']['channel']=1
        _,clone,_=s.checkouts[first['checkout_key']]
        with (clone/'config').open('ab') as f:
            f.write(b'\n# unexpected change in shallow copy\n')
        rebuilt=s.target(q,1,b)
        must(rebuilt['checkout_state']=='REBUILT' and rebuilt['git_name']==wider['git_name'],'damaged checkout rebuilt')
        q['checkout']['depth']=1
        shallow=s.target(q,1,b)
        must(shallow['checkout_state']=='CREATED' and shallow['git_rc']==128 and
             shallow['checkout_key']!=first['checkout_key'],'depth included in key')
        q['checkout']['depth']=4
        evicted=s.target(q,1,b)
        must(evicted['checkout_state']=='CREATED' and evicted['git_name']==wider['git_name'] and
             len(s.checkouts)==1,'bounded storage and eviction')
        gen2=s.target(q,2,b)
        must(gen2['head']!=first['head'] and gen2['checkout_state']=='CREATED','generation included in key')
        fresh_worker=GitStages(options)
        renewed,_=fresh_worker.verify(a)
        restart=fresh_worker.target(q,2,renewed)
        must(restart['checkout_state']=='CREATED' and restart['git_name']==gen2['git_name'],'new worker rebuilds')
    counts=git_counts(trace)
    must(counts=={'clone':7,'describe':8,'describe_deny':2,'fsck':2},'actual Git regression commands '+str(counts))
    return ['FRESH_FORMAT','FRESH_CHANNEL_DENIAL','DAMAGED_CHECKOUT_REBUILT','DEPTH_BOUND',
            'LRU_EVICTION','GENERATION_BOUND','NEW_WORKER_REBUILDS','TRACE2_CONFIRMS_GIT_COMMANDS']
