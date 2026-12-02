#!/usr/bin/env python3
"""Independent audit of the R067B early-use candidate and R064A OPT control.
No controller, adapter or learned model is imported. All graph labels come from
independent certificate verification and the frozen reference solver.
"""
from __future__ import annotations
import collections, hashlib, json, sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'frozen'))
from AUDIT_CORE_R067B import audit_integrated
from REFERENCE_R062A import graph,verify,maxflow

RAW=('balance','credit','amount','vip')

def canon(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(obj):return hashlib.sha256(canon(obj).encode()).hexdigest()
def load(p):return json.loads(Path(p).read_text(encoding='utf-8'))
def lines(p):return [json.loads(x) for x in Path(p).read_text(encoding='utf-8').splitlines() if x]
def need(cond,msg):
    if not cond:raise ValueError(msg)

def read_arm(path, task_index, kind, work):
    task=work['tasks'][task_index];p=Path(path)
    native=load(p/'ARM_RESULT.json'); rows=lines(p/'RESPONSES.jsonl');wire=lines(p/'RAW_HTTP.jsonl')
    certs=lines(p/'ORIGIN_CERTIFICATES.jsonl');protocol=load(p/'ARM_PROTOCOL.json')
    meta=load(p/'WORKER_META_R067B.json')
    need(native['status']=='COMPLETE_MEASUREMENTS_AUDIT_PENDING' and
         native['task']==task['id'] and native['arm']=='P1_SINGLE','NATIVE_ARM_INCOMPLETE')
    need(len(rows)==len(task['requests'])==192 and [r['index'] for r in rows]==list(range(192)),
         'REQUEST_STREAM_LENGTH_ORDER')
    need([[r['request'][f] for f in RAW] for r in rows]==task['requests'],'INPUT_STREAM_CHANGED')
    need(meta['kind']==kind and meta['task_index']==task_index and meta['profiler_enabled'] is False,
         'WRONG_WORKER_VARIANT')
    need(meta['r064_core_store_methods_inherited'] is True and
         meta['r064_state_read']['sql_reads']==(322 if kind=='EARLY' else 192) and
         meta['r064_state_read']['cache_hits']==(312 if kind=='EARLY' else 182) and
         meta['r064_state_read']['json_decodes']==10,
         'R064_STATE_OPT_REMOVED')
    need(len(wire)==native['http_calls'] and len(certs)==native['origin_calls'],
         'HTTP_AND_CERT_TOTAL')
    need([r['seq'] for r in wire]==list(range(1,len(wire)+1)), 'NON_SEQUENTIAL_HTTP')
    need([c['receipt'] for c in certs]==list(range(1,len(certs)+1)),'NON_SEQUENTIAL_CERTS')
    need(protocol['profile_definitions']=={task['id']:task['spec']} and
         protocol['tenants']=={task['id']:task['id']},'MODIFIED_GRAPH_PROTOCOL')
    cert_by_receipt={r['receipt']:r for r in certs}
    for w in wire:
        need(w.get('status')==200 and 'error' not in w and w['endpoint'].startswith('http://127.0.0.1:'),
             'FAILED_NONLOCAL_OR_TRANSPORT')
        need(w['request_bytes']==len(canon(w['payload']).encode()) and
             w['response_bytes']==len(canon(w['response']).encode()),'WIRE_BYTE_MISMATCH')
        if w['service']=='prepare':
            expected=graph(task['spec'],[w['response']['request'][f] for f in RAW])
            need(w['response']['flow_graph']==expected and w['response']['graph_sha256']==sha(expected),
                 'PREPARE_FAKE_GRAPH')
        if w['service']=='opaque_origin':
            req=w['payload']['request'];g=graph(task['spec'],[req[f] for f in RAW]);certificate=cert_by_receipt[w['response']['receipt_id']]
            need(w['payload']['prepared']['flow_graph']==g and
                 certificate['request']==req and certificate['graph_sha256']==sha(g),
                 'ORIGIN_PAYLOAD_MISMATCH')
            value=verify(g,certificate)
            truth='ALLOW' if value>=req['amount'] else 'DENY'
            need(w['response']['result']==truth,'ORIGIN_INCORRECT_LABEL')
    need(sum(w['service']=='opaque_origin' for w in wire)==native['origin_calls']==121,
         'ORIGIN_CALLS_CHANGED')
    need(native['source_executions'] and len(native['source_executions'])==2 and
         [r['result'] for r in native['source_executions']]==['DENY','ALLOW'], 'REAL_E1_MISSING')
    time_last=0
    for r in rows:
        req=r['request'];out=r['result']
        value=maxflow(graph(task['spec'],[req[f] for f in RAW]))
        truth='ALLOW' if value>=req['amount'] else 'DENY'
        need(out['delivered']==truth,'ISSUED_WRONG_ANSWER')
        need(out['primary'] in ('ALLOW','DENY') and
             out['audited']==(out['reference'] is not None) and
             out['delivered']==(out['reference'] if out['reference'] is not None else out['primary']),
             'AUDIT_DELIVERY_NOT_VALID')
        need(0<=r['wall_ns']<=r['cumulative_work_ns'] and r['cpu_ns']>=0 and
             r['cumulative_work_ns']>=time_last,'TIMING_NOT_MONOTONIC')
        time_last=r['cumulative_work_ns']
    need(native['task_wall_ns']>=native['setup_ns']+native['source_and_initialization_ns']+
         sum(r['wall_ns'] for r in rows),'OMITTED_COST')
    need(native['task_wall_ns']>=time_last and native['task_cpu_ns']>=0,'TASK_TIMES_INVALID')
    core=audit_integrated(p)
    early=core['early_reuses']
    need(early==(130 if kind=='EARLY' else 0),'EARLY_COUNT_MISMATCH')
    need(len(wire)==(710 if kind=='EARLY' else 840),'HTTP_SAVINGS_NOT_PROVEN')
    exdb=sqlite3.connect((p/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        need(exdb.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and
             exdb.execute('PRAGMA foreign_key_check').fetchall()==[], 'SQLITE_INTEGRITY')
        ex={id_:json.loads(raw) for id_,raw in exdb.execute('SELECT id,data_json FROM p1_executions')}
        cps=[r[0] for r in exdb.execute('SELECT checkpoint_id FROM checkpoints')]
    finally:exdb.close()
    need(len(cps)==(452 if kind=='EARLY' else 582),'UNREAL_CPS_OR_MISSING_CPS')
    for r in rows:
        ident=r['request']['request_id'];e=ex[ident]
        need(r['result']['primary']==e['result'] and r['result']['route']==e['route'] and
             r['result']['reused']==e['bypassed'],'RESPONSE_NOT_COMMITTED')
        need(e.get('execution_kind') in ((None,'FULL') if kind=='OPT' else (None,'FULL','EARLY_REUSE_AFTER_CONTEXT')),
             'UNKNOWN_EXECUTION_KIND')
    return dict(task=task['id'],kind=kind,wall_ns=native['task_wall_ns'],cpu_ns=native['task_cpu_ns'],
                wall_ms=native['task_wall_ns']/1e6,cpu_ms=native['task_cpu_ns']/1e6,
                http=len(wire),origin=native['origin_calls'],early=early,checkpoints=len(cps),
                core_status=core['status'],responses=rows,wire=wire,classes=load(p/'FINAL_CLASSES.json'),
                branches=load(p/'FINAL_BRANCHES.json'),events=lines(p/'EVENTS.jsonl'),
                worker_meta=meta)

def normalized_branch(br):
    # Dynamic evidence IDs/HTTP sequence are compared via actual mapped records.
    keep=('id','root','mode','envelope','revision','state','hypotheses','source_e1',
          'source_results','current_cycle','initial_result','source_class_kind','validation_profile')
    return {k:br.get(k) for k in keep}

def equivalent_pair(opt,early):
    need(opt['task']==early['task'] and opt['kind']=='OPT' and early['kind']=='EARLY','MISPAIRED')
    need(opt['classes']==early['classes'],'FINAL_CLASSES_CHANGED')
    need([normalized_branch(x) for x in opt['branches']]==
         [normalized_branch(x) for x in early['branches']],'FINAL_H_BRANCH_STATE_CHANGED')
    need(len(opt['responses'])==len(early['responses'])==192,'MISSING_RESPONSES')
    for a,b in zip(opt['responses'],early['responses']):
        need(a['index']==b['index'] and a['request']==b['request'],'CHANGED_INPUT')
        need(a['result']==b['result'],'SEMANTIC_RESPONSE_CHANGED')
    wa={(x['mode'],x['service']):x for x in opt['wire']}
    wb={(x['mode'],x['service']):x for x in early['wire']}
    need(len(wa)==len(opt['wire']) and len(wb)==len(early['wire']), 'DUPLICATED_HTTP_KEY')
    # The ONLY vanished wire events may be prepare for one of the 130 audited
    # early records; all other HTTP roles are matched one-for-one and checked.
    early_ids={r['request']['request_id'] for r in early['responses'] if
               (r['request']['request_id']+'/PREPARE','prepare') not in wb}
    need(len(early_ids)==130,'WRONG_OMITTED_PREPARES')
    need(set(wb)==set(wa)-{(rid+'/PREPARE','prepare') for rid in early_ids},
         'HTTP_OMISSION_SCOPE')
    for key,w in wb.items():
        original=wa[key]
        need((w['service'],w['mode'],w['payload'],w['response'],w['status'])==
             (original['service'],original['mode'],original['payload'],original['response'],original['status']),
             'NONPREPARE_HTTP_CHANGED')
    need(collections.Counter(e['event_type'] for e in opt['events'])==
         collections.Counter(e['event_type'] for e in early['events']),'EVENT_SEMANTICS_CHANGED')
    return True

def audit_pair(result_root,task_index,pair_index,work):
    prefix=('MESH_'+str(task_index+1)+'__PAIR'+str(pair_index))
    opt=read_arm(result_root/(prefix+'__OPT'),task_index,'OPT',work)
    early=read_arm(result_root/(prefix+'__EARLY'),task_index,'EARLY',work)
    equivalent_pair(opt,early)
    wall=(opt['wall_ns']-early['wall_ns'])/opt['wall_ns']
    cpu=(opt['cpu_ns']-early['cpu_ns'])/opt['cpu_ns']
    return dict(task=opt['task'],pair=pair_index,base_ms=opt['wall_ms'],early_ms=early['wall_ms'],
                improvement_pct=100*wall,cpu_improvement_pct=100*cpu,
                http_before=opt['http'],http_after=early['http'],origin_each=121,
                early_reuses=130,semantic='PASS')

def audit_all(result_root:Path):
    result_root=Path(result_root);work=load(result_root/'WORKLOAD.json')
    protocol=load(result_root/'PROTOCOL_R062A.json')
    frozen=Path(__file__).resolve().parent/'frozen'
    need(work==load(frozen/'WORKLOAD.json') and protocol==load(frozen/'PROTOCOL_R062A.json'),
         'FROZEN_WORKLOAD_CHANGED')
    setup=load(result_root/'RUN_INDEX_R067B.json')
    expected=[('MESH_1',1,'OPT'),('MESH_1',1,'EARLY'),('MESH_1',2,'EARLY'),('MESH_1',2,'OPT'),
              ('MESH_2',1,'EARLY'),('MESH_2',1,'OPT'),('MESH_2',2,'OPT'),('MESH_2',2,'EARLY')]
    need([(x['task'],x['pair'],x['kind']) for x in setup['steps']]==expected,
         'EXPERIMENT_ORDER_CHANGED')
    need(setup['status']=='EXECUTIONS_COMPLETE_AUDIT_PENDING' and
         all(s['returncode']==0 and not s['timeout'] for s in setup['steps']),
         'INCOMPLETE_OR_RETRIED_RUN')
    pairs=[]
    for t in range(2):
        for n in (1,2):pairs.append(audit_pair(result_root,t,n,work))
    passed=(all(r['improvement_pct']>=3 and r['cpu_improvement_pct']>0 for r in pairs if r['task']=='MESH_2')
            and all(r['improvement_pct']>=-2 for r in pairs if r['task']=='MESH_1'))
    return dict(status='PASS_SEMANTIC_EQUIVALENCE_R067B',
                benefit='NATIVE_GO_CANDIDATE' if passed else 'NO_CONFIRMED_LOCAL_GAIN_KEEP_R064A_OPT',
                accepted_local=passed,method='two cold task pairs, balanced order, eight fresh processes, no profiler',
                thresholds_predeclared=dict(mesh2_both_wall_min_percent=3,mesh2_both_cpu_positive=True,
                                             mesh1_each_min_percent=-2),
                pairs=pairs,original_version='R064A_OPT',candidate_version='R067B_EARLY',
                http_total=sum(2*(r['http_before']+r['http_after']) for r in pairs[::2]),
                provenance='Independent event, SQLite, real HTTP and graph certificate audit')
