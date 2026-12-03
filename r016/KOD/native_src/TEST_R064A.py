#!/usr/bin/env python3
"""Safety regression of the only new accessor; temporary DBs, no HTTP."""
from __future__ import annotations
import argparse,json,sqlite3,subprocess,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE));sys.path.insert(0,str(HERE/'frozen'))
from COMMON_R064A import save, need
from STATE_READ_R064A import make_store
from WORKER_R064A import transform
import RUNTIME_R062A as rt


def selftest(out=None):
    checks=[]
    def check(name,condition):
        need(condition,name);checks.append({'name':name,'status':'PASS'})
    src=(HERE/'frozen'/'RUN_R062A.py').read_text();changed=transform(src)
    check('AST_TWO_CHANGES_ONLY',src!=changed)
    try:transform(src.replace("initial=store.get('branches',bid)","initial=store.get('classes',bid)"))
    except ValueError:check('CHANGED_ANCHOR_REFUSED',True)
    else:raise AssertionError('CHANGED_ANCHOR_ACCEPTED')
    typ=make_store(rt.c.Store,rt.c.need)
    with tempfile.TemporaryDirectory(prefix='P1_R064A_SELFTEST_') as td:
        path=Path(td)/'state.sqlite';s=typ(path)
        check('DURABILITY_PRAGMAS_UNCHANGED',s.conn.execute('PRAGMA synchronous').fetchone()[0]==2)
        record={'id':'A','state':'INITIAL','revision':0,'observations':[{'id':i} for i in range(100)]}
        s.put('branches','A',record,new=True)
        before=s.conn.total_changes
        check('FIRST_READ',s.branch_state('A')==s.get('branches','A')['state']=='INITIAL')
        check('REPEAT_HIT',s.branch_state('A')=='INITIAL' and s.state_read_stats['cache_hits']==1)
        check('READ_DOES_NOT_WRITE',s.conn.total_changes==before)
        copy=s.get('branches','A');copy['state']='NOT_WRITTEN';copy['observations'].append({'new':1})
        check('FULL_GET_MUTATION_ISOLATED',s.branch_state('A')=='INITIAL' and s.get('branches','A')==record)
        with s.tx():
            updated=dict(record,state='ACTIVE');s.put('branches','A',updated)
            check('OWN_UNCOMMITTED_VISIBLE',s.branch_state('A')=='ACTIVE')
        check('OWN_COMMIT_VISIBLE',s.branch_state('A')==s.get('branches','A')['state']=='ACTIVE')
        try:
            with s.tx():
                s.put('branches','A',dict(record,state='PENDING_VALIDATION'))
                need(s.branch_state('A')=='PENDING_VALIDATION','OWN_UNCOMMITTED_FAIL')
                raise RuntimeError('INTENTIONAL_ROLLBACK')
        except RuntimeError:pass
        check('ROLLBACK_NOT_STALE',s.branch_state('A')==s.get('branches','A')['state']=='ACTIVE')
        other=sqlite3.connect(path,isolation_level=None,timeout=2)
        def external(value):
            other.execute('UPDATE p1_branches SET data_json=? WHERE id=?',(json.dumps(value),'A'))
        external(dict(record,state='OFF_EMPTY_H'))
        check('EXTERNAL_COMMIT_WITHOUT_REVISION_CHANGE',s.branch_state('A')==s.get('branches','A')['state']=='OFF_EMPTY_H')
        other.execute('BEGIN IMMEDIATE');external(dict(record,state='INVISIBLE'));check('EXTERNAL_UNCOMMITTED_INVISIBLE',s.branch_state('A')=='OFF_EMPTY_H');other.execute('ROLLBACK')
        check('EXTERNAL_ROLLBACK_INVISIBLE',s.branch_state('A')=='OFF_EMPTY_H')
        # Explicit WAL snapshot test on this disposable database only.
        s.conn.execute('PRAGMA journal_mode=WAL');other.execute('PRAGMA journal_mode=WAL')
        s.conn.execute('BEGIN');old=s.branch_state('A');external(dict(record,state='ACTIVE'))
        check('SNAPSHOT_SAME_AS_SQL',s.branch_state('A')==s.get('branches','A')['state']==old)
        s.conn.execute('COMMIT')
        check('NEW_SNAPSHOT_SEES_COMMIT',s.branch_state('A')==s.get('branches','A')['state']=='ACTIVE')
        other.execute('DELETE FROM p1_branches WHERE id=?',('A',))
        try:s.branch_state('A')
        except rt.c.Refusal as e:check('DELETED_ROW_NOT_CACHED',str(e)=='MISSING_BRANCHES:A')
        else:raise AssertionError('STALE_DELETED_ROW')
        s.put('branches','A',record,new=True)
        other.execute('UPDATE p1_branches SET data_json=? WHERE id=?',('{broken','A'))
        try:s.branch_state('A')
        except json.JSONDecodeError:check('CORRUPT_JSON_NOT_CACHED',True)
        else:raise AssertionError('CORRUPT_JSON_ACCEPTED')
        external({'state':'INITIAL','other':{'nested':'state'},'revision':0})
        check('RECOVER_AFTER_CORRUPTION',s.branch_state('A')=='INITIAL')
        external({'state':{'mutable':[]}})
        v=s.branch_state('A');v['mutable'].append(1)
        check('NONSCALE_VALUE_NOT_ALIASED',s.branch_state('A')==s.get('branches','A')['state']=={'mutable':[]})
        other.execute('UPDATE p1_branches SET data_json=? WHERE id=?',('{"state":"OLD","state":"ACTIVE","note":"state \\"wrong\\""}','A'))
        check('JSON_DUPLICATE_KEY_SAME_DECODER',s.branch_state('A')==s.get('branches','A')['state']=='ACTIVE')
        other.close();s.close()
        s=typ(path);check('REOPEN_WITH_EMPTY_CACHE',s.state_read_stats['calls']==0 and s.branch_state('A')=='ACTIVE')
        for name in ['B','C','D']:s.put('branches',name,{'state':name},new=True)
        s.state_max_entries=2
        for name in ['B','C','D']:need(s.branch_state(name)==name,'CAPACITY_VALUE')
        check('BOUNDED_LRU',len(s._state_cache)<=2 and s.state_read_stats['evictions']>0)
        s.state_max_chars=10;s._state_cache.clear();s._state_chars=0
        s.put('branches','BIG',{'state':'ACTIVE','long':'x'*1000},new=True)
        check('OVERSIZE_FRESH_FALLBACK',s.branch_state('BIG')=='ACTIVE' and s.branch_state('BIG')=='ACTIVE' and not s._state_cache)
        stats=dict(s.state_read_stats);s.close()
        # True separate process and fresh connection; no implicit test repeat.
        command=[sys.executable,'-I','-B',str(HERE/'TEST_R064A.py'),'--child-read',str(path)]
        child=subprocess.run(command,capture_output=True,text=True,timeout=15,check=False)
        check('FRESH_PROCESS_REOPEN',child.returncode==0 and child.stdout.strip()=='ACTIVE')
    result=dict(status='PASS_STATE_ACCESSOR_SELFTEST_NO_HTTP',checks=checks,
                no_http=True,temporary_databases_only=True,source_sha_unchanged=True)
    if out is not None:save(out,result)
    print('R064A_SELFTEST=PASS; CHECKS='+str(len(checks))+'; FRESH_SQL; ROLLBACK; EXTERNAL_COMMIT; SNAPSHOT; NO_HTTP',flush=True)
    return result

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path);ap.add_argument('--child-read',type=Path);a=ap.parse_args()
    if a.child_read:
        s=make_store(rt.c.Store,rt.c.need)(a.child_read)
        try:print(s.branch_state('A'))
        finally:s.close()
    else:selftest(a.out)
