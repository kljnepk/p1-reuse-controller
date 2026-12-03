#!/usr/bin/env python3
"""Separate offline audit: deterministic effects, independent solver and cost pair.
Does not import controller, optimiser, adapter, learner or measured runner.
"""
from __future__ import annotations
import argparse, collections, json, math, statistics, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE));sys.path.insert(0,str(HERE/'frozen'))
from COMMON_R064A import ID,PREVIOUS_SHA,R062_SHA,PLAN,key,sha,load,save,need,semantic_signature,db_evidence
from AUDIT_CORE_R062A import audit_integrated
from REFERENCE_R062A import graph,verify,maxflow


def audit_arm(path, task, version, binding):
    native=load(path/'ARM_RESULT.json');meta=load(path/'WORKER_META_R064A.json')
    need(native['status']=='COMPLETE_MEASUREMENTS_AUDIT_PENDING' and meta['returncode']==0,'ARM_INCOMPLETE')
    need(native['arm']=='P1_SINGLE' and meta['version']==version and meta['task_index']==task,'ARM_ID')
    need(not meta['profiler_enabled'] and not (path/'PROFILE_R063A.json').exists(),'UNEXPECTED_PROFILER')
    old=(HERE/'frozen'/'RUN_R062A.py').read_bytes()
    need(meta['original_runner_sha256']==sha(old),'ORIGINAL_RUNNER_CHANGED')
    new=old.decode().replace('    import RUNTIME_R062A as rt\n','    import RUNTIME_R062A as rt\n    _R064_INSTALL(rt)\n').replace("initial=store.get('branches',bid)['state']=='INITIAL'","initial=store.branch_state(bid)=='INITIAL'")
    need(meta['active_runner_sha256']==sha(new.encode() if version=='OPT' else old),'ACTIVE_RUNNER_CHANGED')
    need(meta['core_store_methods_inherited'],'CORE_STORE_OVERRIDE')
    sig=semantic_signature(lambda n:(path/n).read_bytes(),'P1_SINGLE')
    need(sig==binding['semantic'],'DECISIONS_OR_HTTP_CHANGED:'+str(path.name))
    full=db_evidence(path/'authority.sqlite')
    need(full==binding['database'],'DATABASE_HISTORY_CHANGED:'+str(path.name))
    work=load(HERE/'frozen'/'WORKLOAD.json');spec=work['tasks'][task]['spec']
    wire=[json.loads(l) for l in (path/'RAW_HTTP.jsonl').read_text().splitlines() if l]
    certs=[json.loads(l) for l in (path/'ORIGIN_CERTIFICATES.jsonl').read_text().splitlines() if l]
    refs={r['receipt']:r for r in certs};need(len(refs)==len(certs),'DUPLICATE_CERTIFICATES')
    paid=0
    for w in wire:
        need(w['endpoint'].startswith('http://127.0.0.1:') and w['status']==200 and 'error' not in w,'WIRE_FAILURE')
        if w['service']=='opaque_origin':
            r=w['payload']['request'];coords=[r[f] for f in ('balance','credit','amount','vip')]
            cert=refs[w['response']['receipt_id']];v=verify(graph(spec,coords),cert)
            need(cert['request']==r and w['response']['result']==('ALLOW' if v>=r['amount'] else 'DENY'),'BAD_ORIGIN_CERT')
            paid+=1
    rows=[json.loads(l) for l in (path/'RESPONSES.jsonl').read_text().splitlines() if l]
    need([r['index'] for r in rows]==list(range(192)),'RESPONSE_ORDER')
    wrong=provisional=0;cache={}
    for r in rows:
        req=r['request'];coords=[req[f] for f in ('balance','credit','amount','vip')]
        cap=(coords[0],coords[1],coords[3])
        if cap not in cache:cache[cap]=maxflow(graph(spec,coords))
        truth='ALLOW' if cache[cap]>=coords[2] else 'DENY'
        wrong+=r['result']['delivered']!=truth;provisional+=r['result']['primary']!=truth
    need(wrong==0,'WRONG_DELIVERED')
    need(len(wire)==native['http_calls']==840 and paid==len(certs)==native['origin_calls']==121,'COUNTS')
    core=audit_integrated(path)
    need(all(math.isfinite(native[x]) and native[x]>0 for x in ('task_wall_ns','task_cpu_ns','peak_rss_bytes')),'INVALID_METRICS')
    stats=meta['state_read']
    if version=='OPT':
        need(meta['ast_only_two_declared_changes'] and stats['calls']==stats['sql_reads']==192,'STATE_QUERY_MISSING')
        need(stats['cache_hits']+stats['json_decodes']==192 and 0<stats['json_decodes']<192,'NO_VERIFIABLE_DECODE_REDUCTION')
        need(meta['cache_entries']<=8 and meta['cache_characters']<=8_000_000 and stats['max_cached_chars']<=8_000_000,'CACHE_LIMIT')
    else:need(stats is None and not meta['ast_only_two_declared_changes'],'BASELINE_NOT_FROZEN')
    return dict(task='MESH_'+str(task+1),version=version,wall_seconds=native['task_wall_ns']/1e9,
        cpu_seconds=native['task_cpu_ns']/1e9,peak_rss_bytes=native['peak_rss_bytes'],
        http=len(wire),origin=paid,wrong_provisional=provisional,wrong_delivered=wrong,
        deterministic_effects_equal=True,database_history_equal=True,state_read=stats,
        counts=full['row_counts'],core_audit=core)


def audit(out):
    binding=load(out/'BINDING_R064A.json')
    need(binding['previous_sha256']==PREVIOUS_SHA and binding['r062_sha256']==R062_SHA,'PREVIOUS_BINDING')
    index=load(out/'RUN_INDEX_R064A.json')
    need(index['complete'] and [(r['task'],r['block'],r['version']) for r in index['steps']]==PLAN,'INCOMPLETE_OR_WRONG_PLAN')
    tests=load(out/'SELFTEST_R064A.json')
    need(tests['status']=='PASS_STATE_ACCESSOR_SELFTEST_NO_HTTP' and len(tests['checks'])==24 and all(c['status']=='PASS' for c in tests['checks']),'SELFTEST_FAILED')
    results=[];pairs={}
    for t,b,v in PLAN:
        r=audit_arm(out/key(t,b,v),t,v,binding['tasks']['MESH_'+str(t+1)]);r['block']=b
        results.append(r);pairs.setdefault((t,b),{})[v]=r
    comparisons=[]
    for (t,b),p in sorted(pairs.items()):
        old,new=p['BASE'],p['OPT']
        comparisons.append(dict(task='MESH_'+str(t+1),block=b,base_seconds=old['wall_seconds'],opt_seconds=new['wall_seconds'],
            ratio_opt_over_base=new['wall_seconds']/old['wall_seconds'],
            relative_time_reduction=1-new['wall_seconds']/old['wall_seconds'],
            base_cpu_seconds=old['cpu_seconds'],opt_cpu_seconds=new['cpu_seconds'],
            original_state_decodes=192,new_state_decodes=new['state_read']['json_decodes'],
            meets_fixed_ten_percent_gate=new['wall_seconds']<=0.9*old['wall_seconds']))
    gate=('CANDIDATE_FASTER_VS_SAME_P1' if all(r['meets_fixed_ten_percent_gate'] for r in comparisons)
          else 'NO_CONSISTENT_TEN_PERCENT_GAIN_VS_SAME_P1')
    return dict(status='PASS_SEMANTIC_EQUIVALENCE_STATE_READ_OPT_PILOT',optimisation_gate=gate,
        comparisons=comparisons,arms=results,total_http=sum(r['http'] for r in results),
        total_origin=sum(r['origin'] for r in results),wrong_delivered=sum(r['wrong_delivered'] for r in results),
        wrong_provisional=sum(r['wrong_provisional'] for r in results),
        whole_P1_superiority='NOT_EVALUATED_AGAINST_COMPETITORS_IN_R064A',
        limitations=['Two repeated pairs on each of two development workloads, not independent tasks/population inference',
            'Only comparison of one engineering optimisation against the same P1 without it',
            'Raw SQL reads, persistence, HTTP, hypotheses, validation and audit policy are unchanged',
            'No cProfile/named-scope profiler in the measured arms; raw evidence logging remains charged',
            'Elapsed wall time excludes the same final exports and service teardown as frozen R062A'])

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    result=audit(a.out);save(a.out/'AUDIT_R064A.json',result)
    print('R064A_AUDIT='+result['status'],flush=True)
    print('R064A_OPTIMISATION='+result['optimisation_gate'],flush=True)
