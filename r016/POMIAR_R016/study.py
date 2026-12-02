"""Reconcile physical observations, actual deliveries and the local repair in the R015 streams."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'POROWNANIE_R015'))
from plan_r015 import SCOPES, contract, sha, stamp, check
from measure_r015 import run_arm
from audit_r015 import analyze
from evidence_r014 import query
from SCHEMA_C70 import Schema

CASES={
    'staly':('staly','P1_post3','fixed'),
    'opcja_dluga':('zmiana_long','P1_post3','fixed'),
    'opcja_krotka':('zmiana_short','P1_post3','fixed'),
    'pierwszy_raz':('zmiana_long','P1_post3','unseen'),
    'kontrola_przed':('zmiana_long','P1_before','fixed'),
}
FIXTURE_SHA='9e53b8572c4c0ef40bdbfa8365b87f03b6f547086a7b47783b93c6010e3fd604'

def local_checks(work):
    checks=[]
    for scope in SCOPES:
        db=work/'klasy'/scope/'MACHINE.sqlite'
        for entry in query(db,"SELECT payload FROM events WHERE op='R016_KNOWN_PHYSICAL_CHECK' ORDER BY seq"):
            item=json.loads(entry['payload'])
            cert=query(db,'SELECT id,source,revision,label,box,proof FROM certificates WHERE id=?',(item['certificate'],))[0]
            item.update(scope=scope,rule=cert)
            checks.append(item)
    return checks

def measure(name,code,work):
    world,method,variant=CASES[name]
    raw=run_arm(code,FIXTURE_SHA,work,world,method,variant)
    rules={s:query(work/'klasy'/s/'MACHINE.sqlite',
                   "SELECT id,revision,source,box,proof FROM certificates WHERE domain='JOINT' AND revision=2 AND label='ALLOW'")[0]
           for s in SCOPES}
    return dict(trace=raw,checks=local_checks(work),first_rules=rules)

def assess(name,data):
    world,method,variant=CASES[name]
    d=data['trace']
    check((d['world'],d['method'],d['variant'])==(world,method,variant),'strumień R016')
    metrics=analyze(d,FIXTURE_SHA)
    origins={(e['scope'],e['id']):e for e in d['wire'] if e['path']=='/origin'}
    schema=Schema(contract(method,Path('.'))[0]['schema'])
    seen=set()
    mismatches=[]
    for item in data['checks']:
        scope=item['scope'];rid=item['request'];cert=item['rule']
        obs=origins[(scope,item['observation'])];anchor=origins[(scope,item['source'])]
        client=next(r for r in d['results'] if 'client/'+sha(r['id'].encode())==rid)
        idx=d['results'].index(client)
        check((scope,rid) not in seen and client['scope']==scope and client['q']==obs['q'] and
              not client['effects'] and client['paid']==obs['id']==rid+':FALLBACK' and
              client['mode']=='PHYSICAL_FALLBACK' and client['value']==obs['value'],'powiązanie wyniku z odczytem')
        seen.add((scope,rid))
        start=d['init_cut'] if not idx else d['cuts'][idx-1]
        here=[e for e in origins.values() if e['scope']==scope and e['q']==obs['q']]
        check(any(e['seq']<obs['seq'] for e in here) and
              len([e for e in here if start<e['seq']<=d['cuts'][idx] and e['mode']=='PAID_FALLBACK'])==1,'jeden odczyt zastępczy')
        proof=json.loads(cert['proof'])
        check((cert['id'],cert['source'],cert['revision'])==(item['certificate'],item['source'],item['revision']) and
              cert['label']=='ALLOW' and proof['full_result']['authorizes_cached_value'] is True and
              proof['full_result']['anchor_sha']==stamp(anchor['value']) and
              schema.contains(obs['q'],json.loads(cert['box'])) and proof['local_class']['class_id']==scope and
              anchor['seq']<obs['seq'] and all(anchor[k]==obs[k] for k in ('epoch','version','context')) and
              item['comparable'] is True,'ważna reguła i wersja')
        different=anchor['value']!=obs['value']
        check(item['label']==('DENY' if different else 'ALLOW'),'pełna wartość odczytana i zapisana')
        if different:
            mismatches.append(client['id'])
            branch=d['branches'][scope]
            check(len(branch)==2 and branch[1]['e2']==obs['id'] and branch[1]['stage']=='OFF_FINAL','fizyczna podstawa wyłączenia')
            later=d['results'][idx+1:]
            check(all(not r['effects'] and r['paid'] for r in later if r['scope']==scope),'późniejszy stan uszkodzonej klasy')
    required=set()
    for scope in SCOPES:
        rule=data['first_rules'][scope]
        anchor=origins[(scope,rule['source'])]
        proof=json.loads(rule['proof'])
        check(proof['full_result']['anchor_sha']==stamp(anchor['value']) and proof['local_class']['class_id']==scope and
              proof['box']==json.loads(rule['box']) and proof['revision']==rule['revision']==2,'pierwotny zakres')
        repairs=d['branches'][scope]
        ending=repairs[1]['e2'] if len(repairs)>1 else None
        for r in d['results']:
            if r['scope']!=scope:
                continue
            if method=='P1_post3' and r['mode']=='PHYSICAL_FALLBACK' and not r['effects'] and r['paid']:
                physical=origins[(scope,r['paid'])]
                if (anchor['seq']<physical['seq'] and schema.contains(r['q'],json.loads(rule['box'])) and
                    any(x['scope']==scope and x['q']==r['q'] and x['seq']<physical['seq'] for x in origins.values())):
                    required.add((scope,'client/'+sha(r['id'].encode())))
            if ending is not None and r['paid']==ending:
                break
    check(seen==required,'pełna lista porównań odtworzona z opłaconych odczytów')
    expected={'opcja_dluga':'q03-long','opcja_krotka':'q03-short'}
    check(mismatches==([expected[name]] if name in expected else []),'pierwsza sprzeczność znanego zapisu')
    if name=='staly':
        check(seen and all(len(v)==1 for v in d['branches'].values()),'stabilna kontrola')
    if name=='kontrola_przed':
        check(not seen,'zachowanie trybu sprawdzania przed wysłaniem')
    check(metrics['correct']==(23 if name=='pierwszy_raz' else 24) and metrics['initial_wrong']==2 and
          metrics['late_wrong']==(2 if name=='pierwszy_raz' else 0),'historia rzeczywistych błędów')
    return dict(target=metrics['target'],correct=metrics['correct'],requests=metrics['requests'],initial=metrics['initial_wrong'],
                late=metrics['late_wrong'],known_checks=len(seen),mismatches=mismatches,branches=metrics['branches'],
                early=metrics['correct_early'],all_http=metrics['all_http'])
