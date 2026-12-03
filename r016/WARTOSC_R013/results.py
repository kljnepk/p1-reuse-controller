"""Recompute comparable client, downstream and target costs from independent per-request data."""
from design import check

MAIN=('liczba','blad')
CONTROLS=('wyjatek','wyjatek_pominiety','wyjatek_kazdy','wyjatek_przed_wydaniem')
PROFILES=MAIN+CONTROLS
LEGACY=('legacy_podkreslenie','legacy_zwykly')
REGRESSIONS=('r010_pliki','r010_parser')
PHASES=PROFILES+('bramy',)+LEGACY+REGRESSIONS

def panel(data):
    rows=data['rows']
    early=[r for r in rows if r['early']]
    initial=[(e,r) for r in rows for e in r['effects'] if e['kind']=='INITIAL_Y1']
    return dict(requests=len(rows),correct_final=sum(r['expected']==r['result'] for r in rows),
                wrong_initial=sum(e['delivered']!=r['expected'] for e,r in initial),
                before=len(early),correct_before=sum(r['early']['value']==r['expected'] for r in early),
                wrong_after_repair=sum(r['early']['value']!=r['expected'] for r in early),
                postchecked=sum(r['slot']['selected'] for r in early),omitted=sum(r['first_parse'] is None for r in early),
                physical_target=data['total_reads'],training_target=data['training_reads'],
                direct=data['baselines']['direct_calls'],normalised=data['baselines']['normalised_calls'],
                normalised_errors=data['baselines']['normalised_errors'])

def summary(phases):
    per={n:panel(phases[n]) for n in PROFILES}
    totals={k:sum(per[n][k] for n in MAIN) for k in per[MAIN[0]]}
    return dict(primary=totals,profiles=per,real_sigkills=phases['bramy']['real_sigkills'],legacy_parser_panels=2,
                file_regression_cases=len(phases['r010_pliki']),prior_parser_profiles=len(phases['r010_parser']),
                independent_preparation_domains=['PREP_A','PREP_B'],target_class_domains=['JOINT'])

def semantic_check(name,data):
    if name=='bramy':
        check(data['real_sigkills']==10 and data['flow']['old_publication_intact'] and data['generation']['repairs']==0 and
              data['migration']['refused_reinterpretation'] and data['precheck']['retired'] and data['postcheck']['retired']
              and data['distinct_signed_zero'] and data['rejected_payloads']==4,'przerwania i wznowienie')
        return
    if name in LEGACY:
        check(data['profile']==name.removeprefix('legacy_') and len(data['results'])==49,'regresja R012')
        return
    if name=='r010_pliki':
        active=data['active'];replacement=data['replacement']
        check(len(data)==8 and active['model_counts']==[8,4,2,1] and active['children']==0 and
              active['verified']==28 and active['preserved'] and
              active['relation']=={'file.extent':1,'range.offset':-1,'range.length':-1} and
              replacement['old_revoked_before_new'] and replacement['families']==[1,8,4],
              'wybór próby, relacja trzech pól i wymiana rewizji')
        return
    if name=='r010_parser':
        check(set(data)=={'rectangle','relation','relation_unrestricted'} and
              all(v['verified']==41 and v['subsets']==15 and v['wrong_after']==0 for v in data.values()),
              'trzy profile historycznego parsera')
        return
    s=panel(data)
    check(data['profile']==name and data['initial_consumer']==1 and s['wrong_initial']==1 and
          s['physical_target']==len(data['origins'])==data['wire']['TARGET']['/origin'] and
          s['requests']==s['direct'] and data['target_local_domains']==['JOINT'] and
          data['preparation_domains_unchanged']==['PREP_A','PREP_B'],'wywołania i ich kolejność '+name)
    check(len(data['delta_evidence']['physical_subsets'])==(7 if name=='blad' else 3) and
          bool(data['delta_evidence']['checkpoints']) and data['repairs'][0]['stage']=='DONE','diagnoza '+name)
    if name in MAIN:
        check(s['correct_final']==s['requests'] and s['before']==s['correct_before']==3 and s['omitted']==2 and
              s['postchecked']==1 and s['normalised_errors']==0 and all(r['early'] is None for r in data['rows'] if r['group']=='poza'),
              'pełne wyniki '+name)
        return
    hidden=next(r for r in data['rows'] if r['id']==('z2-m40-n0' if name=='wyjatek' else 'z3-m40-n0'))
    check(hidden['expected']=={'kind':'number','binary64':float(41).hex()},'rzeczywisty wyjątek')
    if name=='wyjatek_pominiety':
        check(hidden['result']!=hidden['expected'] and hidden['status']=='CACHED_UNCHECKED' and
              not hidden['slot']['selected'] and len(data['repairs'])==1,'pominięta kontrola')
    elif name=='wyjatek_przed_wydaniem':
        check(not hidden['effects'] and hidden['result']==hidden['expected'] and hidden['status']=='PHYSICAL_RESULT' and
              s['wrong_after_repair']==0 and data['prechecks']==[dict(id='z2-m40-n0',matched=True),dict(id='z3-m40-n0',matched=False)] and
              data['repairs'][-1]['stage']=='OFF_FINAL','kontrola przed wydaniem')
    else:
        check(hidden['status']=='EFFECT_CONTRADICTED' and hidden['early']['value']!=hidden['expected'] and
              hidden['result']==hidden['expected'] and s['wrong_after_repair']==1 and data['repairs'][-1]['stage']=='OFF_FINAL',
              'późne wyłączenie')
