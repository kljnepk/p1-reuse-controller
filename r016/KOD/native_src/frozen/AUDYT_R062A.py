#!/usr/bin/env python3
"""Offline audit of all measured arms; never calls origin or trains the P1 arm.
Verifies certificates, real responses, source cold-start, core event replay,
baseline decisions, quality and the predeclared comparison rule.
"""
from __future__ import annotations
import argparse,collections,csv,hashlib,json,sqlite3,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE))
from REFERENCE_R062A import graph,maxflow,verify,predicate,predict
from AUDIT_CORE_R062A import audit_integrated

RAW=('balance','credit','amount','vip')
ARMS=('ORIGIN','EXACT_CACHE','PREPARED_CERT_CACHE','VERSION_SPACE','P1_SINGLE','P1_BQC','P1_SINGLE_FULL')

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(x):return hashlib.sha256(canon(x).encode()).hexdigest()
def load(p):return json.loads(p.read_text())
def jsonl(p):return [json.loads(s) for s in p.read_text().splitlines() if s]
def need(x,msg):
    if not x:raise ValueError(msg)

def audit(out):
    start=time.perf_counter_ns();work=load(out/'WORKLOAD.json');p=load(out/'PROTOCOL_R062A.json')
    need(work==load(HERE/'WORKLOAD.json') and p==load(HERE/'PROTOCOL_R062A.json'),'FROZEN_PROTOCOL_CHANGED')
    index=load(out/'RUN_INDEX.json');need(index['status']=='COMPLETE_ALL_COLD_ARMS_AUDIT_PENDING','INCOMPLETE_ARMS')
    expected=[(task['id'],arm) for task,order in zip(work['tasks'],work['arm_orders']) for arm in order]
    need([(s['task'],s['arm']) for s in index['steps']]==expected,'ARM_ORDER')
    need(all(s['returncode']==0 and not s['timeout'] for s in index['steps']),'PROCESS_FAILED')
    results=[];proofs={};truth_cache={};reference_calls=0
    for task in work['tasks']:
        for arm in ARMS:
            root=out/(task['id']+'__'+arm);native=load(root/'ARM_RESULT.json');rows=jsonl(root/'RESPONSES.jsonl')
            wire=jsonl(root/'RAW_HTTP.jsonl');certs=jsonl(root/'ORIGIN_CERTIFICATES.jsonl');ap=load(root/'ARM_PROTOCOL.json')
            need(native['status']=='COMPLETE_MEASUREMENTS_AUDIT_PENDING','ARM_INCOMPLETE')
            need(ap['profile_definitions']=={task['id']:task['spec']} and ap['tenants']=={task['id']:task['id']},'WRONG_TASK_GRAPH')
            need(len(rows)==len(task['requests'])==192==native['requests'],'REQUEST_COUNT')
            need([r['index'] for r in rows]==list(range(192)),'ROW_ORDER')
            need([[r['request'][f] for f in RAW] for r in rows]==task['requests'],'STREAM_CHANGED')
            need([r['seq'] for r in wire]==list(range(1,len(wire)+1)),'WIRE_SEQUENCE')
            need(len(wire)==native['http_calls']<=p['resources']['http_per_arm'],'HTTP_TOTAL')
            need([v['receipt'] for v in certs]==list(range(1,len(certs)+1)) and len(certs)==native['origin_calls'],'CERT_ORDER')
            certificates={v['receipt']:v for v in certs};paid={};origin_by_seq={};raw_by_seq={v['seq']:v for v in wire}
            def prepared(st):
                req=st['request'];coords=[req[f] for f in RAW];g=graph(task['spec'],coords)
                need(st['flow_graph']==g and st['graph_sha256']==sha(g),'MATERIALIZED_GRAPH')
                need(st['topology_sha256']==sha(task['spec']) and st['execution_context']==req['execution_context']=='flow:'+sha(task['spec']),'TOPOLOGY_CONTEXT')
                need(st['opaque_payload']=={f:req[f] for f in RAW},'DERIVED_DUAL_REPRESENTATION')
                return g
            for call in wire:
                need(call.get('status')==200 and 'error' not in call,'HTTP_FAILURE')
                need(call['endpoint'].startswith('http://127.0.0.1:'),'NONLOCAL_ENDPOINT')
                need(call['request_bytes']==len(canon(call['payload']).encode()) and call['response_bytes']==len(canon(call['response']).encode()),'BYTE_COUNTS')
                need('FULL_EQUIVALENCE' not in call['mode'],'TEST_REPLAY_INSIDE_MEASUREMENT')
                if call['service']=='prepare':prepared(call['response'])
                if call['service']=='opaque_origin':
                    g=prepared(call['payload']['prepared']);res=call['response'];cer=certificates[res['receipt_id']]
                    need(cer['request']==call['payload']['request'] and cer['graph_sha256']==sha(g),'CERT_REQUEST_BINDING')
                    value=verify(g,cer);label='ALLOW' if value>=cer['request']['amount'] else 'DENY'
                    need(label==res['result'],'ORIGIN_FALSE_LABEL');origin_by_seq[call['seq']]=label
                    paid[cer['request']['request_id']]=cer
                    if arm!='PREPARED_CERT_CACHE':need('certificate' not in res,'SOLUTION_LEAKED_TO_LABEL_METHOD')
                    else:need(res.get('certificate',{}).get('max_flow')==cer['max_flow'],'CERT_RESPONSE_BINDING')
            need(len(origin_by_seq)==len(certs),'CERT_COVERAGE')
            sources=native['source_executions']
            need([[r['request'][f] for f in RAW] for r in sources]==task['source_states'],'SOURCE_COORDS')
            need([r['result'] for r in sources]==['DENY','ALLOW'],'SOURCE_LABELS')
            for src in sources:
                need(src['origin_http_seq'] in origin_by_seq and origin_by_seq[src['origin_http_seq']]==src['result'],'UNPAID_SOURCE')
            wrong_primary=[];wrong_delivered=[];audited=0;reused=0
            seen={r['request']['request_id']:{'request':r['request'],'result':r['result']} for r in sources}
            vs={0:[{'id':i} for i in range(33768)],1:[{'id':i} for i in range(33768)]}
            if arm=='VERSION_SPACE':
                for src in sources:
                    rr=src['request'];region=int(rr['balance']>=rr['amount']);vs[region]=[h for h in vs[region] if predict(h,rr)==src['result']]
            last_ns=0
            for row in rows:
                r=row['request'];res=row['result'];coords=[r[f] for f in RAW];key=(task['id'],r['balance'],r['credit'],r['vip'])
                if key not in truth_cache:
                    truth_cache[key]=maxflow(graph(task['spec'],coords));reference_calls+=1
                truth='ALLOW' if truth_cache[key]>=r['amount'] else 'DENY'
                if res['primary']!=truth:wrong_primary.append({'index':row['index'],'request':r,'proposed':res['primary'],'truth':truth})
                if res['delivered']!=truth:wrong_delivered.append({'index':row['index'],'request':r,'delivered':res['delivered'],'truth':truth})
                need(res['delivered'] in ('ALLOW','DENY',None),'RESULT_DOMAIN')
                need(0<=row['wall_ns']<=row['cumulative_work_ns'] and row['cpu_ns']>=0 and row['cumulative_work_ns']>=last_ns,'TIMING_ORDER')
                last_ns=row['cumulative_work_ns'];audited+=int(res['audited']);reused+=int(res['reused'])
                calls=[raw_by_seq[i] for i in range(row['http_first'],row['http_last']+1)]
                if res['audited']:
                    reference=res.get('reference')
                    need(reference==res['delivered'] and any(v['service']=='opaque_origin' and v['payload']['request']==r and v['response']['result']==reference for v in calls),'AUDIT_DELIVERY_NOT_BOUND')
                elif not res['reused']:
                    need(any(v['service']=='opaque_origin' and v['payload']['request']==r and v['response']['result']==res['delivered'] for v in calls),'NO_ORIGIN_FOR_FALLBACK')
                if arm=='ORIGIN':need(not res['reused'] and not res['audited'] and res['basis']=='REAL_ORIGIN','ORIGIN_ARM_CHANGED')
                if arm=='EXACT_CACHE' and res['reused']:
                    source=seen[res['source_request']]
                    need({k:v for k,v in source['request'].items() if k!='request_id'}=={k:v for k,v in r.items() if k!='request_id'} and source['result']==res['delivered'],'INVALID_EXACT_REUSE')
                if arm=='PREPARED_CERT_CACHE' and res['reused']:
                    source_id=res['source_request'];need(source_id in seen and source_id in paid,'UNPAID_FUTURE_CERTIFICATE')
                    old=paid[source_id];g=graph(task['spec'],coords);caps={(u,v):x for u,v,x in g['edges']}
                    if res['basis']=='SAME_CAPACITY_MAXFLOW':
                        oldr=old['request'];need(r['balance']==oldr['balance'] and (r['credit'] if r['vip'] else 0)==(oldr['credit'] if oldr['vip'] else 0),'CAPACITY_CACHE_KEY')
                        expected_label='ALLOW' if old['max_flow']>=r['amount'] else 'DENY'
                    elif res['basis']=='FEASIBLE_FLOW_BOUND':
                        need(old['max_flow']>=r['amount'] and all(0<=f<=caps[u,v] for u,v,f in old['edge_flows']),'INVALID_FLOW_REUSE');expected_label='ALLOW'
                    elif res['basis']=='CUT_UPPER_BOUND':
                        side=set(old['cut_source_side']);upper=sum(x for u,v,x in g['edges'] if u in side and v not in side)
                        need(upper<r['amount'],'INVALID_CUT_BOUND');expected_label='DENY'
                    else:raise ValueError('UNKNOWN_CERT_BASIS')
                    need(res['delivered']==expected_label,'CERT_RESULT_CHANGED')
                if arm=='VERSION_SPACE':
                    region=int(r['balance']>=r['amount']);hs=vs[region]
                    if res['reused']:need(hs and all(predict(h,r)==res['primary'] for h in hs),'VS_NOT_UNANIMOUS')
                    else:need(not hs or len({predict(h,r) for h in hs})!=1,'VS_UNJUSTIFIED_FALLBACK')
                    need(res['H_before']==len(hs),'VS_COUNT_BEFORE')
                    if res.get('evidence_http') is not None:
                        seq=res['evidence_http'];need(origin_by_seq[seq]==res['delivered'],'VS_REFERENCE')
                        vs[region]=[h for h in hs if predict(h,r)==res['delivered']]
                    need(res['H_after']==len(vs[region]),'VS_COUNT_AFTER')
                seen[r['request_id']]={'request':r,'result':res['delivered']}
            need(native['task_wall_ns']>=last_ns and native['task_cpu_ns']>=0,'FULL_TASK_TIMING')
            need(native['task_wall_ns']>=native['setup_ns']+native['source_and_initialization_ns']+sum(r['wall_ns'] for r in rows),'OMITTED_COLD_TIME')
            need(native['cumulative_checkpoints']=={str(n):rows[n-1]['cumulative_work_ns'] for n in p['checkpoints_at']},'CUMULATIVE_TIMING')
            details={}
            if arm.startswith('P1_'):
                details=audit_integrated(root);proofs[(task['id'],arm)]=details
                db=sqlite3.connect((root/'authority.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
                ex={ident:json.loads(payload) for ident,payload in db.execute('SELECT id,data_json FROM p1_executions')};db.close()
                for measured in rows:
                    result=measured['result'];entry=ex[measured['request']['request_id']]
                    need(result['primary']==entry['result'] and result['reused']==entry['bypassed'] and result['route']==entry['route'],'MEASURED_OUTPUT_NOT_FROM_CONTROLLER')
                    if not result['audited']:need(result.get('reference') is None and result['delivered']==result['primary'],'UNAUDITED_OUTPUT_REWRITTEN')

            else:
                db=sqlite3.connect((root/'baseline.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
                need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','BASELINE_SQLITE');db.close()
            roles=collections.Counter()
            for call in wire:
                mode=call['mode']
                role=('selection_probes' if '/PROBE/' in mode else 'candidate_validation' if '-validation-' in mode
                      else 'operative_audit' if '/SHADOW_AUDIT' in mode else 'sources' if '/SOURCE_' in mode or any(src['request']['request_id'] in mode for src in sources)
                      else 'request_service')
                roles[role]+=1
            result={'task':task['id'],'arm':arm,'task_wall_ms':native['task_wall_ns']/1e6,'task_cpu_ms':native['task_cpu_ns']/1e6,
                    'setup_ms':native['setup_ns']/1e6,'sources_and_initialization_ms':native['source_and_initialization_ns']/1e6,
                    'http_calls':len(wire),'origin_calls':len(certs),'http_request_bytes':sum(v['request_bytes'] for v in wire),
                    'http_response_bytes':sum(v['response_bytes'] for v in wire),'http_roles':dict(roles),
                    'primary_reuses':reused,'operative_audits':audited,'wrong_provisional':len(wrong_primary),
                    'wrong_delivered':len(wrong_delivered),'quality_gate':not wrong_delivered,
                    'provisional_counterexamples':wrong_primary,'delivered_counterexamples':wrong_delivered,
                    'peak_rss_bytes':native['peak_rss_bytes'],'core_audit':details}
            results.append(result)
    # Stronger causal control: selected queries, their labels and final H must
    # match between checkpoint and full replay in the SAME workload instance.
    ablations=[]
    for task in work['tasks']:
        key=task['id'];a=out/(key+'__P1_SINGLE');z=out/(key+'__P1_SINGLE_FULL')
        def probe_signature(folder):
            return [(r['payload']['branch'],r['payload']['kind'],r['payload']['replacements'],r['payload']['result'],r['payload']['hypotheses_after'])
                    for r in jsonl(folder/'EVENTS.jsonl') if r['event_type']=='PROBE_HTTP_OBSERVATION']
        need(probe_signature(a)==probe_signature(z),'ABLATION_DIFFERENT_EXPERIMENTS')
        ba,bz=load(a/'FINAL_BRANCHES.json'),load(z/'FINAL_BRANCHES.json')
        need([(b['id'],b['hypotheses'],b['state']) for b in ba]==[(b['id'],b['hypotheses'],b['state']) for b in bz],'ABLATION_H_DIFFERS')
        ar=next(r for r in results if (r['task'],r['arm'])==(key,'P1_SINGLE'))
        zr=next(r for r in results if (r['task'],r['arm'])==(key,'P1_SINGLE_FULL'))
        ablations.append({'task':key,'same_queries_labels_final_H':True,'full_minus_checkpoint_http':zr['http_calls']-ar['http_calls'],
                          'full_minus_checkpoint_wall_ms':zr['task_wall_ms']-ar['task_wall_ms'],
                          'probes':ar['core_audit']['selection_probes']})
    comparisons=[]
    for method in ('P1_SINGLE','P1_BQC'):
        eligible=True;wins=True;ratios=[]
        for task in work['tasks']:
            pr=next(r for r in results if r['task']==task['id'] and r['arm']==method)
            refs=[r for r in results if r['task']==task['id'] and r['arm'] in p['main_baselines'] and r['quality_gate']]
            eligible &= pr['quality_gate'] and bool(pr['core_audit'].get('both_source_families_inferred')) and len(refs)==4
            wins &= all(pr['task_wall_ms']<=0.9*r['task_wall_ms'] for r in refs)
            ratios.extend({'task':task['id'],'baseline':r['arm'],'p1_over_baseline_wall':pr['task_wall_ms']/r['task_wall_ms']} for r in refs)
        black_box_wins=all(x['p1_over_baseline_wall']<=0.90 for x in ratios if x['baseline']!='PREPARED_CERT_CACHE')
        white_box_wins=all(x['p1_over_baseline_wall']<=0.90 for x in ratios if x['baseline']=='PREPARED_CERT_CACHE')
        comparisons.append({'method':method,'quality_and_full_cycle_gate':eligible,'ratios':ratios,
                            'label_only_baseline_gain_gate':eligible and black_box_wins,
                            'stronger_white_box_baseline_gain_gate':eligible and white_box_wins,
                            'outcome':'NOT_ELIGIBLE_QUALITY_OR_CYCLE' if not eligible else 'CANDIDATE_GAIN_REQUIRES_CONFIRMATION' if wins else 'NO_NET_GAIN_ESTABLISHED_IN_THIS_PILOT'})
    return {'status':'PASS_AUDIT_COLD_FULL_CYCLE_COST_PILOT','measured_tasks':len(work['tasks']),'measured_arms':len(results),
            'reference_distinct_capacity_states':reference_calls,'arms':results,'ablations':ablations,'comparisons':comparisons,
            'scope':'Prospective native replication of a development pilot on two generated structured meshes; not a universal P1 verdict or production benefit proof',
            'timing_note':'reported task wall/CPU includes operational state and raw evidence recording; exports, process teardown and this offline reference/audit are separate; no posthoc subtraction',
            'audit_ns':time.perf_counter_ns()-start}

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True,type=Path);a=ap.parse_args()
    report=audit(a.out)
    with (a.out/'INDEPENDENT_AUDIT_R062A.json').open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    with (a.out/'COMPARISON_R062A.csv').open('x',newline='') as f:
        keys=['task','arm','task_wall_ms','task_cpu_ms','http_calls','origin_calls','primary_reuses','wrong_provisional','wrong_delivered','quality_gate','peak_rss_bytes']
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows({k:r[k] for k in keys} for r in report['arms'])
    print('R062A_INDEPENDENT_AUDIT='+report['status'],flush=True)
    for row in report['comparisons']:print('R062A_PILOT_'+row['method']+'='+row['outcome'],flush=True)
