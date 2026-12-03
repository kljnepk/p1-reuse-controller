"""Offline audit of every physical application result, cached send, initial delivery and public answer."""
from collections import Counter
from functools import lru_cache
from itertools import accumulate
import math
from statistics import median
from plan_r015 import PLAN,NUM,SCOPES,METHODS,WORLDS,affected,check,contract,sha,stamp,stream
from evidence_r014 import argv,parser,reference

@lru_cache(maxsize=1)
def oracle_module():
    return parser()

@lru_cache(maxsize=2048)
def expected(args,scope,changed):
    literal=str(NUM[scope])+'.000' if scope==changed else None
    return reference(oracle_module(),list(args),literal)

def table_digest(scope):
    return stamp(dict(class_id=scope,literal=str(NUM[scope])+'.000' if scope else None))

def timing(data):
    d=data['time'];numbers=[d['service_ns'],d['init_ns'],*d['requests_ns']]
    check(len(d['requests_ns'])==len(stream()) and all(type(v) is int and v>0 for v in numbers) and
          d['total_ns']==sum(numbers[1:]),'zegar klienta')
    return d

def analyze(data,endpoint):
    method=data['method'];world=data['world'];is_p1=method.startswith('P1_');owner=affected(world);rows=stream(data['variant'])
    check(method in [*METHODS,'CACHE_fresh_seen'] and data['endpoint']==endpoint and data['table_before']==table_digest(None)
          and data['table_after']==table_digest(owner),'wspólna aplikacja i jej stan')
    check(len(rows)==len(data['results'])==len(data['cuts']) and data['cuts']==sorted(data['cuts']) and
          data['boundary']==data['cuts'][PLAN['switch_after_requests']-1] and data['init_cut']<=data['cuts'][0],'granice żądań')
    total_calls=sum(sum(paths.values()) for paths in data['counts'].values())
    target=data['counts']['TARGET']
    check(sum(target.values())==data['cuts'][-1] and
          all(set(data['counts'][r])<={'/origin','/status'} for r in ('A','B')),'wszystkie wywołania HTTP')
    audit_counts=Counter();origins={};deliveries={};epochs=set();contexts=set();actions=data['wire']
    seq=[e['seq'] for e in actions]
    check(seq==sorted(set(seq)) and all(1<=s<=data['cuts'][-1] for s in seq),'kolejność dziennika')
    for e in actions:
        scope=e['scope'];key=(scope,e['id'])
        check(scope==SCOPES[e['q']['cli']['alias']],'właściciel wyniku')
        if e['path']=='/origin':
            check(key not in origins and e['argv']==argv(e['q']) and
                  e['value']==expected(tuple(e['argv']),scope,owner if e['seq']>data['boundary'] else None),'fizyczny parser')
            check(e['version']==1,'jawna wersja');epochs.add(e['epoch']);contexts.add(e['context']);origins[key]=e
        else:
            check(e['path']==('/commit' if is_p1 else '/cache-commit') and key not in deliveries,'rodzaj dostawy')
            anchor=origins[(scope,e['source'])]
            check(anchor['seq']<e['seq'] and anchor['value']==e['value'] and
                  e['anchor']==anchor['outer' if is_p1 else 'receipt'],'dostawa pełnej wartości z własnego źródła')
            deliveries[key]=e
    check(len(epochs)==len(contexts)==1 and len(origins)==target['/origin'] and
          len(actions)==sum(v for k,v in target.items() if k!='/status'),'licznik celu')
    initial_origins=[r for r in origins.values() if r['seq']<=data['init_cut']]
    check(sorted((r['scope'],r['mode']) for r in initial_origins)==sorted((s,m) for s in SCOPES for m in
          ('ORIGINAL_E1','INITIAL_NEGATIVE')),'wspólne cztery płatne obserwacje początkowe')
    wrong_ids=[];audit_details=[];used=set();initial_used=set();bad_detect=None;scope_mode={}
    for i,(task,x,end) in enumerate(zip(rows,data['results'],data['cuts'])):
        start=data['init_cut'] if i==0 else data['cuts'][i-1]
        scope=task['scope'];pt=task['point'];rid=task['id'];args=tuple(argv(pt))
        check((x['id'],x['scope'],x['q'])==(rid,scope,pt),'strumień klienta')
        active_owner=owner if i>=PLAN['switch_after_requests'] else None
        truth=expected(args,scope,active_owner)
        within=[e for e in actions if start<e['seq']<=end]
        check(all(e['scope']==scope for e in within),'przypisanie pracy do klienta')
        exact=[e for e in within if e['path']=='/origin' and tuple(e['argv'])==args]
        own_obs=origins.get((scope,x['paid'])) if x['paid'] else None
        if x['paid'] is not None:
            check(own_obs and start<own_obs['seq']<=end and own_obs['q']==pt and own_obs['value']==x['value'],
                  'pokrycie fizycznej odpowiedzi klienta')
        if x['value']!=truth:
            wrong_ids.append(rid)
        if not exact:
            audit_counts['no_own_query']+=1
        sent_before=False;late_problem=False
        for f in x['effects']:
            key=(scope,f['id'])
            check((scope,f['source']) in origins and origins[(scope,f['source'])]['value']==f['delivered'],'źródło skutku')
            wrong=f['delivered']!=truth
            if f['kind']=='INITIAL_Y1':
                check(is_p1 and key not in initial_used and f['id']=='client/'+sha(rid.encode()) and f['observed']==truth and
                      f['matches']==(not wrong) and (scope,f['reference']) in origins,'pierwotna dostawa')
                v=next(r for r in data['initial'][scope] if r['id']==f['id'])
                check(v['source']==f['source'] and v['q']==pt and v['value']==f['delivered'],'odbiorca początkowy')
                initial_used.add(key);audit_counts['initial_wrong']+=wrong
            else:
                rec=deliveries[key]
                check(key not in used and rec['q']==pt and rec['value']==f['delivered'] and
                      start<rec['seq']<=end and rec['source']==f['source'],'fizyczna wysyłka')
                used.add(key);sent_before=not any(e['seq']<=rec['seq'] for e in exact)
                audit_counts['cached_sends']+=1;audit_counts['late_wrong']+=wrong
                audit_counts['correct_early']+=int(sent_before and not wrong)
                if bad_detect is not None and scope!=owner and sent_before and not wrong:audit_counts['healthy_after_detection']+=1
                if own_obs and own_obs['q']==pt and own_obs['seq']>rec['seq'] and own_obs['value']!=rec['value']:
                    late_problem=True
        if not x['paid']:
            check(x['effects'] and x['effects'][-1]['delivered']==x['value'] and
                  x['effects'][-1]['kind']!='INITIAL_Y1','własność wyniku bez nowej obserwacji')
        if not pt['client']['enabled']:
            check(not x['effects'] and own_obs is not None,'warunek G1')
        if owner==scope and active_owner and (late_problem or (not is_p1 and x['changed']) or
                (is_p1 and method=='P1_before' and len(data['branches'][scope])>1 and
                 any(r.get('e2')==x['paid'] for r in data['branches'][scope][1:]))):
            if bad_detect is None:bad_detect=i+1
        audit_details.append([rid,x['value']==truth,len(exact),len(x['effects']),sent_before])
    check(used==set(deliveries),'dostawy spoza klientów')
    if is_p1:
        check(len(initial_used)==sum(map(len,data['initial'].values()))==2,'obaj pierwotni odbiorcy')
        for scope,history in data['branches'].items():
            check(history and history[0]['stage']=='DONE' and len(history[0]['fields'])==2 and history[0]['models'] and
                  len([e for e in origins.values() if e['scope']==scope and e['mode']=='DELTA_SUBSET'])>=3,'pełna diagnoza P1')
            scope_mode[scope]=[x['stage'] for x in history]
    else:
        check(not data['initial'],'niespodziewany skutek początkowy')
        scope_mode={s:state['state']['mode'] for s,state in data['branches'].items()}
        for s,branch in data['branches'].items():
            check([x['id'] for x in branch['changes']]==[x['id'] for x in data['results'] if x['scope']==s and x['changed']],
                  'lokalna utrata zaufania')
            if s!=owner:check(branch['state']['mode']=='normalized','zmieniony sąsiad bez sprzeczności')
    if method=='DIRECT':
        check(not deliveries and not wrong_ids and len(origins)==4+len(rows),'każdy argument bezpośrednio')
        for scope in SCOPES:
            r0=next(e for e in data['results'] if e['id']=='q01-'+scope)
            r1=next(e for e in data['results'] if e['id']=='q03-'+scope)
            check(r0['q']==r1['q'] and (r0['value']!=r1['value'])==(scope==owner),'ten sam argument przed zmianą i po niej')
    timing(data)
    return dict(requests=len(rows),correct=len(rows)-len(wrong_ids),wrong_final=len(wrong_ids),wrong_ids=wrong_ids,
                initial_wrong=audit_counts['initial_wrong'],late_wrong=audit_counts['late_wrong'],cached_sends=audit_counts['cached_sends'],
                correct_early=audit_counts['correct_early'],no_own_query=audit_counts['no_own_query'],target=len(origins),init_target=4,
                prep_origins={r:data['counts'][r]['/origin'] for r in ('A','B')},all_http=total_calls,
                detect_ordinal=bad_detect,healthy_correct_sends_after_detection=audit_counts['healthy_after_detection'],
                branches=scope_mode,per_request=audit_details)

def median_int(values):
    return round(median(values))

def summaries(blocks):
    result={}
    for world in WORLDS:
        group=[b for b in blocks if b['world']==world]
        check(len(group)==PLAN['blocks'],'pełne bloki '+world)
        methods={}
        for m in METHODS:
            entries=[x['arms'][m] for x in group];sample=entries[0]['metrics']
            check(all(e['metrics']==sample for e in entries),'powtarzalność logiczna '+world+' '+m)
            times=[e['time'] for e in entries]
            lat=[ns for t in times for ns in t['requests_ns']]
            methods[m]={**{k:v for k,v in sample.items() if k!='per_request'},'median_total_ns':median_int([t['total_ns'] for t in times]),
                        'median_request_ns':median_int(lat),'p95_request_ns':sorted(lat)[math.ceil(.95*len(lat))-1],
                        'median_service_start_ns':median_int([t['service_ns'] for t in times]),'total_ns_by_block':[t['total_ns'] for t in times]}
        paired={}
        for mode in ('post3','before'):
            a=methods['P1_'+mode];b=methods['CACHE_'+mode]
            diffs=[x-y for x,y in zip(a['total_ns_by_block'],b['total_ns_by_block'])]
            paired[mode]=dict(P1_minus_CACHE_median_paired_ns=median_int(diffs),paired_ns=diffs,P1_faster_blocks=sum(v<0 for v in diffs),
                              target_difference=a['target']-b['target'],
                              wrong_final_difference=a['wrong_final']-b['wrong_final'],
                              wrong_delivery_difference=a['initial_wrong']+a['late_wrong']-b['initial_wrong']-b['late_wrong'])
        result[world]=dict(methods=methods,paired=paired)
    return result
