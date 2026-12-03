"""Independent evidence audit. Does not import the runner or P1 implementation.

Recomputes calibration via csv.reader and the finite compatible family via
extrema of ALLOW/DENY examples (not the production pairwise-cut synthesizer).
"""
import argparse,csv,hashlib,hmac,itertools,json,math,sqlite3,statistics
from collections import Counter
from pathlib import Path

def canonical(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def digest(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def file_sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def load(p):return json.loads(Path(p).read_text())
def check(ok,label):
    if not ok:raise AssertionError('AUDIT_C82_'+label)
def db(p):return sqlite3.connect('file:'+str(Path(p).resolve())+'?mode=ro',uri=True)
def rows(c,table):
    c.row_factory=sqlite3.Row
    return [dict(r) for r in c.execute('SELECT * FROM '+table)]
def leaf(q,p):
    for k in p.split('.'):q=q[k]
    return q
def authentic(r,key):
    raw={k:v for k,v in r.items() if k!='signature'}
    return hmac.compare_digest(r['signature'],hmac.new(key.encode(),canonical(raw).encode(),hashlib.sha256).hexdigest())
def moments(path):
    out=[[0,0,0,0] for _ in range(8)]
    with Path(path).open(newline='') as f:
        for row in csv.reader(f):
            ch,x,w=[int(v) for v in row];check(0<=ch<8 and abs(x)<=10000 and 1<=w<=9,'CORPUS_ROW')
            out[ch]=[out[ch][0]+1,out[ch][1]+w,out[ch][2]+w*x,out[ch][3]+w*x*x]
    return {'moments':out,'source_sha256':file_sha(path),'source_bytes':Path(path).stat().st_size,'rows':sum(x[0] for x in out)}
def expected_semantic(q,fixture,summaries):
    prepared={}
    for i,e in enumerate(fixture['contract']['schema']['fields']):
        m=summaries[e['role']]['moments'][i%8]
        prepared[e['path']]=leaf(q,e['path'])*(1+m[1]%7)+m[2]//max(m[1],1)
    p=fixture['worker_policy'];g=p['g1']
    inside=sum(t['coefficient']*leaf(q,t['field']) for t in g['terms'])==g['value']
    excluded=any(leaf(q,t['field'])==t['value'] for t in p.get('exclude',[]))
    score=sum(t['coefficient']*leaf(q,t['field']) for t in p['terms'])
    label='ALLOW' if inside and not excluded and score>=p['threshold'] else 'DENY'
    return {'coord':q,'prepared':prepared,'summaries_sha256':digest(summaries),'label':label}
def independent_family(fixture):
    contract=fixture['contract'];g=contract['schema']['g1'];inside=lambda q:sum(t['coefficient']*leaf(q,t['field']) for t in g['terms'])==g['value']
    allow=[v['coord'] for v in fixture['queries'] if inside(v['coord']) and v['expected_label']=='ALLOW']
    deny=[v['coord'] for v in fixture['queries'] if inside(v['coord']) and v['expected_label']=='DENY']
    check(bool(allow) and bool(deny),'FAMILY_CONTRAST')
    check(all(v['expected_label']=='DENY' for v in fixture['queries'] if not inside(v['coord'])),'G1_OUTSIDE')
    models={}
    for n in range(1,contract['max_linear_terms']+1):
        for fs in itertools.combinations(sorted(fixture['delta_fields']),n):
            for coefs in itertools.product(sorted(contract['linear_coefficients']),repeat=n):
                if coefs[0]<0 or math.gcd(*coefs)>1:continue
                a=[sum(c*leaf(q,f) for c,f in zip(coefs,fs)) for q in allow]
                d=[sum(c*leaf(q,f) for c,f in zip(coefs,fs)) for q in deny]
                for op,cuts in [('>=',range(max(d)+1,min(a)+1)),('<=',range(max(a),min(d)))]:
                    for cut in cuts:
                        key='L:'+','.join(str(c)+'*'+f for c,f in zip(coefs,fs))+':'+op+':'+str(cut)
                        models[key]={'kind':'RELATIONAL_LINEAR','g1':g,'terms':[{'coefficient':c,'field':f} for c,f in zip(coefs,fs)],'op':op,'threshold':cut}
    return [models[k] for k in sorted(models)]

def episode(path,method,block,fixture,summaries,family,code_sha):
    report=load(path/'RUN.json');check(report['method']==method and report['block']==block,'RUN_IDENTITY')
    check(report['code_sha256']==code_sha,'RUN_CODE')
    check(report['status']=='COMPLETE_PENDING_INDEPENDENT_AUDIT' and report['host'] in ['Linux','Darwin'],'RUN_COMPLETION_AND_HOST')
    check(report['instrumentation_http_calls_excluded']==6,'PROBES_DISCLOSED')
    with db(path/'CLIENT.sqlite') as c:
        obs=rows(c,'observations');saved=rows(c,'saved');syn=rows(c,'synthesis')
    check(len(obs)==17 and [r['id'] for r in obs]==[r['id'] for r in fixture['queries']],'OBS_ORDER')
    check(len(syn)==1 and json.loads(syn[0]['models'])==family,'INDEPENDENT_FAMILY')
    check(report['models_sha256']==digest(family) and report['model_count']==5,'FAMILY_REPORT')
    check(report['synthesis_seconds']==syn[0]['wall'] and report['synthesis_cpu_seconds']==syn[0]['cpu'],'SYNTHESIS_TIMING')
    check(len(saved)==(1 if method=='CP2' else 0),'CLIENT_CHECKPOINT_COUNT')
    cfg={r:load(path/r/'CONFIG.json') for r in ['A','B','TARGET']}
    ready={r:load(path/r/'READY.json') for r in cfg}
    all_rows={};counts=Counter();app_bytes=0;raw_scans=raw_rows=raw_bytes=hits=cache_entries=0
    for role in cfg:
        with db(path/role/'SERVICE.sqlite') as c:
            data={t:rows(c,t) for t in ['wire','origins','cache','checkpoints','aggregate_runs','transitions']}
        all_rows[role]=data;check(not data['transitions'],'STATIONARY_CONTEXT')
        expected_origins=17 if role=='TARGET' or method!='CP2' else 2
        check(len(data['origins'])==expected_origins,'ORIGIN_COUNT_'+role)
        origin_map={r['id']:r for r in data['origins']}
        for w in data['wire']:
            check(w['status']==200,'UNEXPECTED_REFUSAL')
            counts[w['path']]+=1
            check(w['request_bytes']==len(w['body'].encode()) and w['response_bytes']==len(w['reply'].encode()),'WIRE_BYTES')
            app_bytes+=w['request_bytes']+w['response_bytes']
            if w['path'] in ['/origin','/target']:
                request=json.loads(w['body']);o=origin_map[request['id']]
                check(o['request']==w['body'] and o['receipt']==w['reply'],'WIRE_ORIGIN_BIND')
            else:
                check(w['path']=='/status' and method=='CP2','STATUS_PATH')
                st=json.loads(w['reply']);check(st['epoch']==ready[role]['epoch'] and st['version']==1 and st['source_sha256']==summaries[role]['source_sha256'],'STATUS_SNAPSHOT')
        for o in data['origins']:
            rec=json.loads(o['receipt']);check(authentic(rec,cfg[role]['key']),'RECEIPT_SIGNATURE')
            request=json.loads(o['request']);check(rec['id']==o['id']==request['id'],'ORIGIN_ID')
            if role!='TARGET':
                check(rec['summary']==summaries[role] and rec['coord']==request['coord'],'UPSTREAM_SOURCE')
                check(rec['version']==1 and rec['epoch']==ready[role]['epoch'],'UPSTREAM_VERSION')
                expected=expected_semantic(request['coord'],fixture,summaries)['prepared']
                subset={e['path']:expected[e['path']] for e in fixture['contract']['schema']['fields'] if e['role']==role}
                check(rec['prepared']==subset,'UPSTREAM_PREPARED');hits+=int(rec['cache_hit'])
                check(request['cache']==(method=='MEMO'),'CACHE_METHOD')
        for a in data['aggregate_runs']:
            check(role!='TARGET' and a['version']==1 and a['source_sha']==summaries[role]['source_sha256'] and a['rows']==block['rows_per_stage'] and a['bytes']==summaries[role]['source_bytes'],'SCAN_IDENTITY')
            check(a['wall']>=0 and a['cpu']>=0,'SCAN_TIMING');raw_scans+=1;raw_rows+=a['rows'];raw_bytes+=a['bytes']
        for a in data['cache']:
            check(role!='TARGET' and method=='MEMO' and json.loads(a['summary'])==summaries[role],'CACHE_CONTENT')
            check(a['key']==digest({'source':summaries[role]['source_sha256'],'version':1,'epoch':ready[role]['epoch'],'aggregate_code':code_sha}),'CACHE_CONTEXT_KEY')
        cache_entries+=len(data['cache'])
        check(len(data['checkpoints'])==(1 if method=='CP2' and role=='TARGET' else 0),'SERVER_CHECKPOINT_COUNT')
    semantics=[]
    for i,(o,q) in enumerate(zip(obs,fixture['queries'])):
        req=json.loads(o['request']);rec=json.loads(o['response']);expected=expected_semantic(q['coord'],fixture,summaries)
        check(expected['label']==q['expected_label'] and rec['semantic']==expected,'SEMANTIC_EQUIVALENCE')
        check(rec['semantic_sha256']==digest(expected) and authentic(rec,cfg['TARGET']['key']),'TARGET_SIGNED_SEMANTIC')
        target=next(t for t in all_rows['TARGET']['origins'] if t['id']==q['id'])
        check(target['request']==o['request'] and target['receipt']==o['response'],'CLIENT_SERVER_BIND')
        if method=='CP2' and i>=2:
            cp=json.loads(saved[0]['body']);check(digest(cp)==saved[0]['digest'] and digest(cp['body'])==cp['digest'],'CP_HASH')
            check(req['checkpoint']=={'id':cp['body']['id'],'digest':cp['digest']},'CP_REFERENCE')
            check(cp['body']['summaries']==summaries and cp['body']['coord']==fixture['queries'][0]['coord'],'CP_SOURCE')
            check(req['prepared']==expected['prepared'],'REPLAY_PREPARED')
            changes={e['path']:leaf(q['coord'],e['path']) for e in fixture['contract']['schema']['fields'] if leaf(q['coord'],e['path'])!=leaf(cp['body']['coord'],e['path'])}
            check(req['patch']==changes,'REPLAY_PATCH')
        else:
            for role in ['A','B']:
                source=next(t for t in all_rows[role]['origins'] if t['id']==q['id']+'/'+role)
                check(req['upstream'][role]==json.loads(source['receipt']),'FULL_UPSTREAM_BIND')
        semantics.append(expected)
    check(report['semantic_sha256']==digest(semantics),'SEMANTIC_REPORT')
    expected_counts={'/target':17,'/origin':4 if method=='CP2' else 34}
    if method=='CP2':expected_counts['/status']=60
    check(dict(counts)==expected_counts,'EXACT_HTTP_COUNTS')
    check(raw_scans=={'FULL':34,'CP2':4,'MEMO':2}[method] and hits==(32 if method=='MEMO' else 0) and cache_entries==(2 if method=='MEMO' else 0),'RAW_WORK_AND_CACHE')
    for k in ['e1_seconds','anchors_seconds','trials_seconds','acquisition_seconds','synthesis_seconds','total_seconds','client_cpu_seconds','total_cpu_seconds']:
        check(math.isfinite(report[k]) and report[k]>0,'TIMING_'+k)
    check(report['e1_seconds']<report['anchors_seconds']<report['acquisition_seconds']<report['total_seconds'],'TIME_ORDER')
    check(abs(report['anchors_seconds']+report['trials_seconds']-report['acquisition_seconds'])<.01,'TIME_PARTITION')
    check(report['total_seconds']>=report['acquisition_seconds']+report['synthesis_seconds'],'TOTAL_INCLUDES_SYNTHESIS')
    check(abs(report['client_cpu_seconds']+sum(report['service_cpu_seconds'].values())-report['total_cpu_seconds'])<1e-8,'CPU_SUM')
    return {**report,'rows_per_stage':block['rows_per_stage'],'protocol_http':sum(counts.values()),'http_including_probes':sum(counts.values())+6,'raw_scans':raw_scans,'raw_rows':raw_rows,'raw_bytes_read':raw_bytes,'cache_hits':hits,'json_application_body_bytes':app_bytes,'final_sqlite_bytes':sum(p.stat().st_size for p in path.rglob('*.sqlite'))}

def main(root):
    root=Path(root).resolve();code=root/'KOD';work=root/'WORK';fixture=load(code/'FIXTURE_C82.json');plan=load(code/'PLAN_C82.json');freeze=load(code/'SOURCE_FREEZE_C82.json')
    for name,pin in freeze['files'].items():check(file_sha(code/name)==pin,'FROZEN_'+name)
    for name,pin in freeze['provenance_files'].items():check(file_sha(root/'PROVENANCE'/name)==pin,'PROVENANCE_'+name)
    check(freeze['parent_archive_sha256']==fixture['native_parent_sha256'],'PARENT_ARCHIVE_PIN')
    with db(root/'PROVENANCE'/'MACHINE.sqlite') as c:
        for q in fixture['queries']:
            r=c.execute('SELECT coord,label,receipt_sha,receipt FROM paid WHERE id=?',(q['id'],)).fetchone()
            check(json.loads(r[0])==q['coord'] and r[1]==q['expected_label'] and r[2]==q['source_receipt_sha256'] and digest(json.loads(r[3]))==r[2],'NATIVE_FIXTURE')
        event=json.loads(c.execute("SELECT payload FROM events WHERE op='70_LANGUAGE_FROM_PHYSICAL_CONTRASTS' ORDER BY seq LIMIT 1").fetchone()[0])
    check(event['models_sha']==fixture['initial_h_sha256'] and event['count']==5,'NATIVE_H')
    check(load(root/'PROVENANCE'/'PUBLIC_CONTRACT.json')==fixture['contract'],'NATIVE_CONTRACT')
    check(load(root/'PROVENANCE'/'PRIVATE/TARGET.json')['policy']==fixture['worker_policy'],'NATIVE_POLICY')
    family=independent_family(fixture);check(digest(family)==fixture['initial_h_sha256'] and len(family)==5,'INDEPENDENT_FINITE_FAMILY')
    execution=load(work/'PLAN_EXECUTED.json');complete=load(work/'COMPLETE_C82.json')
    check(not execution['quick'] and execution['blocks']==plan['blocks'] and execution['source_freeze']==freeze and execution['plan_sha256']==file_sha(code/'PLAN_C82.json'),'PLAN_EXECUTION')
    check(complete['blocks']==30 and complete['episodes']==90 and complete['plan_sha256']==execution['plan_sha256'],'ALL_EPISODES')
    results=[]
    for level in plan['levels_rows_per_stage']:
        blocks=[b for b in plan['blocks'] if b['rows_per_stage']==level]
        check(len(blocks)==6 and {tuple(b['order']) for b in blocks}==set(itertools.permutations(plan['methods'])),'BALANCED_ORDER')
    for block in plan['blocks']:
        folder=work/block['id'];summaries={r:moments(folder/'INPUTS'/(r+'.csv')) for r in ['A','B']}
        check(all(s['rows']==block['rows_per_stage'] for s in summaries.values()),'INPUT_SIZE')
        paired=[]
        for method in block['order']:
            result=episode(folder/method,method,block,fixture,summaries,family,freeze['files']['EXPERIMENT_C82.py']);results.append(result);paired.append(result['semantic_sha256'])
        check(len(set(paired))==1,'PAIRED_EXACT_SEMANTICS')
    summaries=[]
    for level in plan['levels_rows_per_stage']:
        table={m:[r for r in results if r['rows_per_stage']==level and r['method']==m] for m in plan['methods']}
        row={'rows_per_stage':level,'methods':{}}
        for m,rs in table.items():
            row['methods'][m]={k:statistics.median(r[k] for r in rs) for k in ['acquisition_seconds','trials_seconds','total_seconds','synthesis_seconds','total_cpu_seconds','protocol_http','raw_scans','json_application_body_bytes','final_sqlite_bytes']}
            row['methods'][m]['total_seconds_min']=min(r['total_seconds'] for r in rs);row['methods'][m]['total_seconds_max']=max(r['total_seconds'] for r in rs)
        for base,method in [('FULL','CP2'),('FULL','MEMO'),('MEMO','CP2')]:
            pairs=[]
            for b in [b for b in plan['blocks'] if b['rows_per_stage']==level]:
                a=next(r for r in table[base] if r['block']['id']==b['id']);z=next(r for r in table[method] if r['block']['id']==b['id'])
                pairs.append(a['total_seconds']/z['total_seconds'])
            row[base+'_over_'+method]={'median_paired_ratio':statistics.median(pairs),'min':min(pairs),'max':max(pairs),'wins_of_second':sum(x>1 for x in pairs),'n':len(pairs)}
        summaries.append(row)
    check(len({r['host'] for r in results})==1,'SINGLE_HOST_PLATFORM')
    report={'status':'PASS_C82_INDEPENDENT_COMPONENT_AUDIT','host':results[0]['host'],'blocks':30,'episodes':90,'observations':1530,'all_semantics_equal':True,'independent_compatible_models':len(family),'native_model_sha256':digest(family),'source_unchanged':True,'total_protocol_http':sum(r['protocol_http'] for r in results),'instrumentation_http':540,'summary':summaries,'limitations':plan['limitations']}
    out=root/'ANALYSIS';out.mkdir(exist_ok=True)
    (out/'AUDIT_C82.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    (out/'EPISODES_C82.json').write_text(json.dumps(results,sort_keys=True,indent=2)+'\n')
    columns=['rows_per_stage','method','total_seconds','acquisition_seconds','synthesis_seconds','total_cpu_seconds','protocol_http','http_including_probes','raw_scans','raw_rows','raw_bytes_read','json_application_body_bytes','final_sqlite_bytes']
    with (out/'MEASUREMENTS_C82.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['block']+columns);w.writeheader()
        for r in results:w.writerow({'block':r['block']['id'],**{k:r[k] for k in columns}})
    print(canonical({k:v for k,v in report.items() if k!='summary'}))
    for row in summaries:print(canonical(row))

if __name__=='__main__':main(__import__('sys').argv[1])
