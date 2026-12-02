"""Read-only independent audit of the actual SQL/HTTP run evidence, no P1 imports."""
import argparse
from collections import Counter
import contextlib
import hashlib
import json
from pathlib import Path
import sqlite3

HERE=Path(__file__).resolve().parent
ARMS=('FULL','EXACT','MONOTONE','INDEX','CONSENSUS','ACTIVE','CONSENSUS_ALL_GAPS','ACTIVE_ALL_GAPS')

def check(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def enc(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

def read(path):
    return json.loads(path.read_text())

def db(path):
    c=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)
    c.row_factory=sqlite3.Row
    return c

def oracle(snap, v, q):
    # Explicitly enumerate both legs and all constraints, independent of SQL and Index.
    d=snap['dates'][v-1]
    start=snap['clock_anchor']+q['passenger']['ready']
    feasible=[]
    for departure,transfer_arrival in d['first']:
        for connection,finish in d['second']:
            if (q['journey']['changes']>=1 and departure-start>=q['access']['minutes']
                  and connection-transfer_arrival>=q['transfer']['minutes'] and finish<=snap['deadline']):
                feasible.append([departure,transfer_arrival,connection,finish])
    return ('ALLOW' if feasible else 'DENY'),feasible

def audit_arm(work, snap, rows, binding):
    p1=work.name.startswith(('ACTIVE','CONSENSUS'))
    rstats=read(work/'RUN.json')
    expected={r['id']:r for r in rows}
    correct=0
    effects=[]
    modes=Counter()
    truth_by_day={}
    paid_by_mode=Counter()
    with contextlib.ExitStack() as stack:
        def con(path):
            return stack.enter_context(contextlib.closing(db(path)))
        outputs=list(con(work/'RELEASED.sqlite').execute('SELECT * FROM answers ORDER BY rowid'))
        check([r['id'] for r in outputs]==list(expected),work.name+' missing, repeated or reordered result')
        for a in outputs:
            rid=a['id']
            q=json.loads(a['coord'])
            v=a['version']
            check(q==expected[rid]['coord'] and v==expected[rid]['version'],'input substitution')
            label,_=oracle(snap,v,q)
            correct+=int(a['answer']==label)
            modes[a['source']]+=1
            truth_by_day.setdefault(v,Counter())[label]+=1
        origins,wire={},{}
        if work.name!='INDEX':
            for role in ('A','B','TARGET'):
                c=con(work/('LIVE_'+role)/'PHYSICAL.sqlite')
                origins[role]=c.execute('SELECT count(*) FROM origins').fetchone()[0]
                wire[role]=dict(c.execute('SELECT path,count(*) FROM wire GROUP BY path'))
                check(wire[role]['/origin']==origins[role],'unreconciled origin')
                check(not c.execute('SELECT 1 FROM wire WHERE status!=200 LIMIT 1').fetchone(),'wire rejection')
                if role!='TARGET':
                    continue
                target=c
                check([tuple(i) for i in target.execute('SELECT old_version,new_version FROM transitions')]==[(1,2)],'version transition')
                for origin in target.execute('SELECT request,receipt,request_sha FROM origins'):
                    call=json.loads(origin['request'])
                    ret=json.loads(origin['receipt'])
                    check(sha(enc(call))==origin['request_sha'] and call['coord']==ret['coord'],'physical input binding')
                    check(oracle(snap,ret['version'],ret['coord'])[0]==ret['label'],'independent oracle vs physical worker')
                    paid_by_mode[ret['mode']]+=1
        info={'run':rstats,'decision_methods':dict(modes),'verified_correct':correct,
              'day_answers':truth_by_day,'target_calls':origins.get('TARGET',0),'origins':origins,'wire':wire,
              'all_http_including_admin':sum(n for counts in wire.values() for n in counts.values()),
              'physical_calls_by_purpose':dict(paid_by_mode),'wrong_released_labels':len(rows)-correct}
        check(correct==len(rows),'wrong released decision '+work.name)
        if not p1:
            info['wrong_committed_effects']=len(rows)-correct
            return info
        m=con(work/'MACHINE.sqlite')
        init=con(work/'INITIAL_DOWNSTREAM.sqlite')
        binding_row=m.execute('SELECT body,digest FROM c81_binding').fetchone()
        used=json.loads(binding_row['body'])
        check(binding_row['digest']==sha(enc(used)) and all(used[n]==s for n,s in binding['executed'].items()),'executed module mismatch')
        spec=read(work/'PUBLIC_CONTRACT.json')
        check(spec['schema']['context']==sha(enc(snap)),'public snapshot digest')
        original_row=m.execute('SELECT body,digest FROM c70_original').fetchone()
        original=json.loads(original_row['body'])
        check(sha(enc(original))==original_row['digest'],'original sealed body')
        original_receipt=json.loads(target.execute('SELECT receipt FROM origins WHERE id=?',(original['id'],)).fetchone()[0])
        check(original_receipt['checkpoints']==original['checkpoints'] and original_receipt['coord']==original['coord'] and original_receipt['label']==original['label'],'original remote receipt')
        cps={cp['body']['id']:cp for cp in original['checkpoints']}
        for key,cp in cps.items():
            check(sha(enc(cp['body']))==cp['digest'] and cp['body']['source']==original['id'],'original checkpoint')
            remote=target.execute('SELECT body,digest FROM checkpoints WHERE id=?',(key,)).fetchone()
            check(remote is not None and remote['digest']==cp['digest'] and json.loads(remote['body'])==cp['body'],'physical checkpoint binding')
        replay_stages=Counter()
        checked_fields=[]
        for trial in m.execute('SELECT mask,record,coord,paid_id FROM l_subsets ORDER BY rowid'):
            r=json.loads(trial['record'])
            cp=cps[r['checkpoint']['id']]
            check(r['source']==original['id'] and r['checkpoint']['digest']==cp['digest'] and r['stage']==cp['body']['stage'],'checkpoint selection')
            req=json.loads(target.execute('SELECT request FROM origins WHERE id=?',(trial['paid_id'],)).fetchone()[0])
            check(req['coord']==json.loads(trial['coord']) and req['checkpoint']==r['checkpoint']
                  and set(req['patch'])<=set(cp['body']['mutable']) and req['patch']==r['patch'],'physical permitted substitution')
            cq=json.loads(json.dumps(cp['body']['request']))
            for path,x in req['patch'].items():
                box,field=path.split('.')
                cq[box][field]=x
            check(cq==req['coord'] and sorted(req['patch'])==sorted(json.loads(trial['mask'])),'subset replay')
            physical=target.execute('SELECT receipt FROM origins WHERE id=?',(trial['paid_id'],)).fetchone()[0]
            replay_stages[str(r['stage'])]+=1
            checked_fields.append({'mask':json.loads(trial['mask']),'label':json.loads(physical)['label'],'paid_id':trial['paid_id']})
        parents={r['domain']:r['status'] for r in m.execute("SELECT domain,status FROM family WHERE domain IN ('PREP_A','PREP_B')")}
        check(parents=={'PREP_A':'ACTIVE','PREP_B':'ACTIVE'},'unrelated parent class')
        expected_initial=set()
        expected_child=set()
        result_rows=list(m.execute('SELECT * FROM c76_results ORDER BY rowid'))
        check(len(result_rows)==len(rows),'C81 results count')
        for a,x in zip(outputs,result_rows):
            r=json.loads(x['body'])
            seq=m.execute('SELECT op,payload FROM events WHERE seq=?',(x['event_seq'],)).fetchone()
            check(sha(enc(r))==x['digest'] and r['request_id']==a['id'] and r['coord']==json.loads(a['coord'])
                  and r['verified_label']==a['answer'] and a['status']==r['status'] and seq['op']=='76_RESULT_COMMITTED'
                  and json.loads(seq['payload'])['result_sha']==x['digest'],'immutable result and release')
            lab=a['answer']
            for effect in r['effects']:
                if effect['kind']=='INITIAL_Y1':
                    expected_initial.add(effect['effect_id'])
                    rec=init.execute('SELECT request,reused_y1,committed_sha FROM effects WHERE op_id=?',(effect['effect_id'],)).fetchone()
                    check(rec['committed_sha']==effect['effect_receipt_sha'] and rec['reused_y1']==effect['historical_label'] and json.loads(rec['request'])==r['coord'],'initial side effect')
                else:
                    expected_child.add(effect['effect_id'])
                    out=json.loads(target.execute('SELECT receipt FROM effects WHERE id=?',(effect['effect_id'],)).fetchone()[0])
                    check(sha(enc(out))==effect['effect_receipt_sha'] and out['label']==effect['historical_label'] and out['coord']==r['coord'],'child side effect')
                wrong=int(effect['historical_label']!=lab)
                check(wrong==int(not effect['matches_verification']),'effect error accounting')
                effects.append({'request':a['id'],'kind':effect['kind'],'wrong':wrong,'consumed':effect['historical_label'],'verified':lab})
        check(expected_child=={r[0] for r in target.execute('SELECT id FROM effects')} and
              expected_initial=={r[0] for r in init.execute('SELECT op_id FROM effects')},'unmatched physical side effect')
        repairs=[]
        for r in m.execute('SELECT id,stage,data FROM l_repairs ORDER BY rowid'):
            data=json.loads(r['data'])
            repairs.append({'id':r['id'],'trigger_request':data['request'],'stage':r['stage'],'delta':data.get('delta_fields'),
                            'off_reason':data.get('off_reason'),'model_counts':data.get('model_counts'),'probes':data.get('probes')})
        certificates=[{'label':r['label'],'revision':r['revision'],'box':json.loads(r['box']),'status':r['status']} for r in
                        m.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY id")]
        family=[{'revision':r['revision'],'status':r['status'],'model_count':len(models),
                 'min_relation_terms':min((len(h.get('terms',[])) for h in models),default=0)}
                for r in m.execute("SELECT * FROM family WHERE domain='JOINT' ORDER BY revision") for models in [json.loads(r['models'])]]
        checks=list(m.execute('SELECT coord FROM u_checks'))
        info.update({'effects':effects,'wrong_committed_effects':sum(e['wrong'] for e in effects),
                     'repairs':repairs,'family':family,'certificates':certificates,'parents':parents,
                     'checkpoints':[cp['body']['stage'] for cp in cps.values()],'subset_stages':dict(replay_stages),'subsets':checked_fields,
                     'validation_gap_minutes':sorted({json.loads(c['coord'])['transfer']['minutes'] for c in checks}),
                     'grid_checks':len(checks),'original_label':original['label'],'e1':original['coord'],
                     'original_sealed':original['id'],
                     'mismatching_historical_final_labels':sum(json.loads(x['body'])['historical_result']['label']!=a['answer'] for a,x in zip(outputs,result_rows)),
                     'revocations':[json.loads(r[0]) for r in m.execute("SELECT payload FROM events WHERE op='U_BRANCH_REVOKED'")],
                     'completed_monitors':m.execute("SELECT count(*) FROM c81_monitors WHERE state='COMPLETE'").fetchone()[0]})
        return info

def audit(jobs):
    s=read(HERE/'SNAPSHOT.json')
    rows=read(HERE/'REQUESTS.json')
    binding=read(jobs.parent/'BINDING.json')
    # One reference run scores the common stream. Additional oracle checks on internal calls are reported separately.
    grid={enc(r['coord']):r['coord'] for r in rows}
    changes=Counter((oracle(s,1,q)[0],oracle(s,2,q)[0]) for q in grid.values())
    result={'requests':len(rows),'unique_coordinates':len(grid),'day_changes':{a+'->'+b:n for (a,b),n in changes.items()},
            'oracle_pairs_one_common_scoring_stream':sum(len(s['dates'][r['version']-1]['first'])*len(s['dates'][r['version']-1]['second']) for r in rows),
            'reference_clock_minutes':s['clock_anchor'],'deadline_minutes':s['deadline'],'arms':{}}
    for mode in ARMS:
        result['arms'][mode]=audit_arm(jobs/mode,s,rows,binding)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('jobs',type=Path)
    p.add_argument('output',type=Path)
    args=p.parse_args()
    result=audit(args.jobs)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=False)+'\n')
    for name,arm in result['arms'].items():
        print(name,arm['verified_correct'],arm['target_calls'],arm['wrong_committed_effects'],arm['all_http_including_admin'])
