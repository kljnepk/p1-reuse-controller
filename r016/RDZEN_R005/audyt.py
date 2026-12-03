"""Independent checks on physical service logs, the stored class conditions, and their chronology."""
from collections import Counter
from contextlib import closing
import itertools
import json
import sqlite3
from protokol import contract, coord, encode, sha


def must(ok, message):
    if not ok:
        raise ValueError('R005_AUDIT '+message)


def rows(path, query):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        return [dict(r) for r in db.execute(query)]


def digest(value):
    return sha(encode(value).encode())


def field(q, path):
    for name in path.split('.'):
        q=q[name]
    return q


def label(model, point):
    def expr(terms):
        return sum(t['coefficient']*field(point,t['field']) for t in terms)
    if expr(model['g1']['terms'])!=model['g1']['value']:
        return 'DENY'
    if model['kind']=='INITIAL_G1':
        return 'ALLOW'
    must(model['kind']=='RELATIONAL_LINEAR' and model['op'] in ('<=','>='),'model language')
    n=expr(model['terms'])
    yes=n<=model['threshold'] if model['op']=='<=' else n>=model['threshold']
    return 'ALLOW' if yes else 'DENY'


def direct_read(bank, q):
    f=q['file']; step=q['range']
    name='sample-{}-{}.bin'.format(f['copy'],f['extent']) if q['input']['present']==1 else 'absent.bin'
    try:
        with (bank/name).open('rb') as stream:
            stream.seek(step['offset'])
            data=stream.read(step['length'])
    except FileNotFoundError:
        data=b''
        state='missing'
    else:
        state='complete' if len(data)==step['length'] else 'short'
    return ('ALLOW' if state=='complete' else 'DENY',
            dict(file=name,offset=step['offset'],requested=step['length'],returned=len(data),bytes_sha256=sha(data),outcome=state))


def audit(work, name, run):
    db=work/'MACHINE.sqlite'; target=work/'LIVE_TARGET'/'PHYSICAL.sqlite'; bank=work/'PRIVATE'/'pliki'
    cfg=contract(name); schema=cfg['schema']
    by_id={}; published_by_id={o['id']:o for o in run['outputs']}
    physical=[]
    for row in rows(target,'select * from origins order by seq'):
        r=json.loads(row['receipt'])
        expected,value=direct_read(bank,r['coord'])
        must(row['id']==r['id'] and sha(row['request'].encode())==row['request_sha'] and
             expected==r['label'] and value==r['read_evidence'],'physical bytes '+r['id'])
        by_id[r['id']]=r
        physical.append(dict(id=r['id'],point=r['coord'],mode=r['mode'],label=r['label'],read=value,
                             stage=r.get('replay',{}).get('stage')))
    paid={r['id']:r for r in rows(db,"select * from paid where domain='JOINT'")}
    must(paid.keys()==by_id.keys(),'paid/external identities')
    for ident,p in paid.items():
        local=json.loads(p['receipt'])
        must(digest(local)==p['receipt_sha'] and local['join_receipt']==by_id[ident],'receipt binding '+ident)
    for o in run['outputs']:
        r=by_id[o['paid_id']]
        must((o['point'],o['label'],o['read'])==(r['coord'],r['label'],r['read_evidence']),'public result '+o['id'])
    wire=rows(target,'select seq,path,body,status,reply from wire order by seq')
    wire=[{**r,'body':json.loads(r['body']),'reply':json.loads(r['reply'])} for r in wire]
    first_read={};commit={};post={}
    for r in wire:
        if r['status']!=200:
            continue
        b=r['body']
        if r['path']=='/origin':
            first_read.setdefault(encode(b['coord']),r['seq'])
            post[b['id']]=r['seq']
        if r['path']=='/commit':
            commit.setdefault(b['id'],r['seq'])
    effects=rows(target,'select * from effects order by rowid')
    children=[o for o in run['outputs'] if o['mode']=='YCHILD_REUSE']
    must({r['id'] for r in effects}=={o['id'] for o in children}==set(commit),'unique external effects')
    for row in effects:
        o=published_by_id[row['id']]
        b=json.loads(row['payload']);confirm=json.loads(row['receipt'])
        e=next(e for e in o['effects'] if e['kind']=='YCHILD')
        must(b['coord']==o['point'] and confirm['status']=='COMMITTED' and b['label']==confirm['label']==e['historical_label']
             and e['committed'] and (e['historical_label']==o['label'])==e['matches_verification']
             and commit[o['id']]<first_read[encode(o['point'])]==post[o['paid_id']],'pre-target reuse '+o['id'])
    jobs=[{**r,'data':json.loads(r['data'])} for r in rows(db,'select * from l_repairs order by rowid')]
    original=json.loads(rows(db,'select body from c70_original')[0]['body'])
    def eligible(cp,s,patch):
        c=cp['body']
        return c['context']==schema['context'] and set(patch)<=set(c['mutable']) and all(
            s[k]['role']==k and s[k]['version']==v and s[k]['epoch']==c['epochs'][k] and s[k]['context']==c['context']
            and s[k]['schema_sha']==c['schema_sha'] for k,v in c['versions'].items())
    replay=[]
    for row in rows(db,'select id,body,digest from c70_replays order by rowid'):
        p=json.loads(row['body']); r=by_id[p['id']]
        allowed=[cp['body']['stage'] for cp in original['checkpoints'] if eligible(cp,p['versions_checked'],p['patch'])]
        must(row['digest']==digest(p) and max(allowed)==p['stage']==r['replay']['stage'] and
             r['replay']['checkpoint']==p['checkpoint'] and r['replay']['patch']==p['patch'] and
             p['trial_state']['request']==r['coord']==p['coord'],'legal checkpoint '+p['id'])
        expected={e['path']:field(p['coord'],e['path'])*e['multiplier']+e['offset']
                  for e in schema['fields'] if p['stage']==2 or e['role']=='A'}
        must(p['trial_state']['prepared']==expected,'reconstructed prepared fields')
        replay.append([r['id'],r['replay']['stage']])
    subsets=rows(db,'select * from l_subsets order by rowid')
    delta=('file.extent','range.length','range.offset')
    all_masks={tuple(v) for k in (1,2,3) for v in itertools.combinations(delta,k)}
    measured=set()
    for s in subsets:
        r=by_id[s['paid_id']]; mask=tuple(json.loads(s['mask']));q=r['coord']
        must(r['mode']=='DELTA_SUBSET' and set(r['replay']['patch'])==set(mask) and
             all(field(q,path)==field(coord(2,3,2) if path in mask else cfg['e1'],path) for path in delta),'subset physical')
        measured.add(mask)
    stop=rows(db,'select body,digest from c77_checkpoint_refusals')
    if name in ('no_context','no_version'):
        must(len(stop)==1 and not subsets and not replay,'no legal checkpoint')
        d=json.loads(stop[0]['body'])
        must(stop[0]['digest']==digest(d) and d['reason']=='NO_LEGAL_ORIGINAL_CHECKPOINT' and d['hypotheses_exhausted'] is False
             and not any(eligible(cp,d['statuses'],d['updates']) for cp in original['checkpoints']) and d['planned_id'] not in by_id,'false stop')
    else:
        must(not stop and len(subsets)==7 and measured==all_masks,'missing physical subset')
    retired=[]
    rejects=[r for r in wire if r['path']=='/origin' and r['status']!=200]
    for z in rows(db,'select * from r005_retired_replays order by event_seq'):
        b=json.loads(z['body']); receipt=[r for r in rejects if r['body']==b['call'] and r['reply']==b['refusal']]
        must(z['digest']==digest(b) and len(receipt)==1 and b['no_target_observation'] and
             z['id']==b['id'] and b['call']['checkpoint']==b['replay']['checkpoint'],'retired attempt binding')
        retired.append({'id':z['id'],'stage':b['replay']['stage'],'reason':b['refusal']['error']})
    must(len(retired)==len(rejects),'unexplained refusals')
    subset0='REPAIR:1/SUBSET/0'
    attempts=[r for r in wire if r['path']=='/origin' and r['body']['id']==subset0]
    expected_stage={'active':[2]*7,'replacement':[2]*7,'older_version':[1]*7,'no_version':[],
                    'late_context':[1]*7,'no_context':[],'fresh_b_changed':[1]*7,'already_read':[2]+[1]*6}
    must([s for ident,s in replay if '/SUBSET/' in ident]==expected_stage[name],'incorrect stage sequence')
    expected_wire={'active':[200],'replacement':[200],'older_version':[200],'no_version':[],
                   'late_context':[409,200],'no_context':[409],'fresh_b_changed':[409,200],'already_read':[200,200]}
    must([r['status'] for r in attempts]==expected_wire[name],'checkpoint race sequence')
    if name in ('late_context','no_context','fresh_b_changed','already_read'):
        first=run['faults'][0]['snapshot']
        must(first['active_plans']==1 and first['local_paid']==0 and first['target_origins']==int(name=='already_read'),'actual crash boundary')
        if name=='already_read':
            must(attempts[0]['body']==attempts[1]['body'] and attempts[0]['reply']==attempts[1]['reply'] and not retired,'uncertain result changed')
        else:
            second=run['faults'][1]['snapshot']
            must(second['retired_plans']==1 and second['active_plans']==second['target_origins']==second['local_paid']==0,'archive restart')
    if name=='fresh_b_changed':
        old,new=[r['body']['fresh_b'] for r in attempts]
        must(old['id']!=new['id'] and old['context']!=new['context'] and old['version']==new['version'] and
             [r['reason'] for r in retired]==['KERNEL_C6D_R005_FRESH_B_CONTEXT'],'fresh B not recomputed')
    if name in ('late_context','no_context'):
        must([r['reason'] for r in retired]==['KERNEL_C6D_70_CHECKPOINT_VERSION_CONTEXT'],'context refusal')
    if name not in ('active','replacement'):
        must(run['final']['mode']=='SAFE_FALLBACK' and not children and run['outputs'][-1]['mode']=='PHYSICAL_FALLBACK','context fallback')
    fam={r['revision']:json.loads(r['models']) for r in rows(db,"select revision,models from family where domain='JOINT'")}
    events=[(r['seq'],r['op'],json.loads(r['payload'])) for r in rows(db,"select seq,op,payload from events where domain='JOINT' order by seq")]
    plans=rows(db,'select * from c78_active_plans order by event_seq')
    answers={r['id']:r for r in rows(db,'select * from c78_active_answers')}
    probes=[]
    for plan in plans:
        k=plan['id']; p=json.loads(plan['body']); ans=answers[k]; a=json.loads(ans['body'])
        models=p['before_h']; old={encode(by_id[i]['coord']) for i in p['evidence_before']}
        must(models and all(all(label(h,by_id[i]['coord'])==by_id[i]['label'] for i in p['evidence_before']) for h in models),'unaligned prior models')
        choices=[]
        for o,n,ext in itertools.product(range(3),(1,2,3),(2,3,4)):
            q=coord(o,n,ext)
            labels=Counter(label(h,q) for h in models)
            if len(labels)==2 and encode(q) not in old:
                choices.append((-min(labels.values()),encode(q),labels))
        _, selected, votes=min(choices,key=lambda pair:pair[:2]); r=by_id[k]
        remaining=[h for h in models if label(h,r['coord'])==r['label']]
        paid_seq=next(seq for seq,op,v in events if op=='PAID' and v.get('id')==k)
        must(plan['event_seq']<paid_seq<ans['event_seq'] and all(
            any(seq<plan['event_seq'] and op=='PAID' and b.get('id')==row['paid_id'] for seq,op,b in events) for row in subsets),'probe before subsets or after answer')
        must(plan['digest']==digest(p)==a['plan_sha'] and ans['digest']==digest(a) and
             p['before_h_sha']==digest(models)==a['before_h_sha'] and selected==encode(r['coord'])==encode(p['coord']) and
             p['allow_votes']==votes['ALLOW'] and p['deny_votes']==votes['DENY'] and
             r['mode']=='ACTIVE_CHECKPOINT' and r['replay']['stage']==2 and a['label']==r['label'] and
             a['after_h']==remaining and 0<len(remaining)<len(models) and
             a['receipt_sha']==paid[k]['receipt_sha'],'discriminating observation')
        if probes:
            must(models==probes[-1]['remaining'],'model continuity')
        probes.append(dict(id=k,point=r['coord'],votes=dict(votes),label=r['label'],before=models,remaining=remaining))
    if name=='active':
        must(len(probes)==3 and jobs[0]['data']['model_counts']==[8,4,2,1] and fam[2]==probes[-1]['remaining'],'active result')
        h,=fam[2]
        must(h['op']=='>=' and h['threshold']==0 and {t['field']:t['coefficient'] for t in h['terms']}==
             {'file.extent':1,'range.length':-1,'range.offset':-1},'non-equivalent linear inequality')
        must(len(children)==27 and all(o['ok'] and label(h,o['point'])==o['label'] for o in children),'heldout complete grid')
    else:
        must(not plans and not answers,'unexpected adaptive probe')
    revocation={}
    if name=='replacement':
        v=rows(db,'select * from v_clarifications');must(len(v)==1,'family change count'); v=v[0]
        prior,after=json.loads(v['before_h']),json.loads(v['after_h'])
        o=published_by_id['dispute']
        must(v['paid_id']==o['paid_id'] and o['mode']=='PHYSICAL_FALLBACK' and not o['effects'] and
             family_filter(prior,o)==after and len({label(h,o['point']) for h in prior})==2 and prior==fam[2] and after==fam[3] and
             len(prior)==8 and len(after)==4,'replacement on actual disagreement')
        state=run['faults'][0]['snapshot']
        oldids=sorted(r['id'] for r in state['certificates'] if r['revision']==2)
        must(len(oldids)==2 and all(r['status']=='REVOKED' and r['revision']==2 for r in state['certificates']) and
             not state['pending'] and state['mode']=='REPAIR','old classes still active at barrier')
        retired_event=next((s,b) for s,op,b in events if op=='V_FAMILY_REVOKED')
        publication=next(s for s,op,b in events if op=='FAMILY_PUBLISHED' and b['rev']==3)
        new_cert=[s for s,op,b in events if op=='CERTIFIED' and b['revision']==3]
        must(retired_event[0]==v['event_seq']<publication<min(new_cert) and len(new_cert)==2 and
             sorted(retired_event[1]['revoked'])==oldids,'release order')
        wrong=published_by_id['short-copy']; end=jobs[-1]['data']
        must(wrong['read']['outcome']=='short' and wrong['read']['requested']==2 and wrong['read']['returned']==1 and
             not wrong['ok'] and len(wrong['effects'])==1 and not wrong['effects'][0]['matches_verification'] and
             not wrong['effects'][0]['compensated'] and family_filter(after,wrong)==[] and end['models']==[] and
             end['off_reason']=='EMPTY_SURVIVING_H_AFTER_LATE_OBSERVATION','empty family or wrong effect lost')
        off=run['faults'][1]['snapshot']
        must(off['mode']==run['final']['mode']=='SAFE_FALLBACK' and not any(r['status']=='ACTIVE' for r in off['certificates'])
             and not off['pending'] and len(run['outputs'][-3:])==3 and all(o['ok'] and o['mode']=='PHYSICAL_FALLBACK' and not o['effects']
             and by_id[o['paid_id']]['mode']=='PAID_FALLBACK' for o in run['outputs'][-3:]),'unsafe empty-family fallback')
        issue={r['id']:r for r in rows(db,"select id,revision,status from issues where domain='JOINT'")}
        must(issue['v2-valid']['revision']==2 and issue['v3-valid']['revision']==issue['short-copy']['revision']==3,'wrong revision used')
        revocation={'prior':prior,'after':after,'empty':end['models'],'revoked':oldids,'intermediate_mode':state['mode'],
                    'revision_order':['old_classes_revoked','new_family_published','two_new_classes_certified'],
                    'post_empty_physical':3,'short_read':wrong['read'],'historical_effect':wrong['effects'][0]}
    initial=published_by_id['training']
    must(len(initial['effects'])==1 and initial['effects'][0]['kind']=='INITIAL_Y1' and not initial['ok']
         and not initial['effects'][0]['matches_verification'],'missing initial error')
    all_errors=[o['id'] for o in run['outputs'] if any(not e['matches_verification'] for e in o['effects'])]
    must(all_errors==(['training','short-copy'] if name=='replacement' else ['training']),'unaccounted error')
    return dict(target_calls=len(physical),by_mode=dict(Counter(r['mode'] for r in physical)),target_ledger=physical,
                first_attempts=[[r['status'],r['body']['checkpoint']['id'].split('/')[-1]] for r in attempts],
                history=retired,replay=replay,subset_count=len(subsets),active_probes=probes,
                child_calls_before_first_read=len(children),final_models=fam.get(2,[]),replacement=revocation,
                initial_and_late_errors=all_errors,verified_outputs=len(run['outputs']),no_checkpoint=bool(stop))


def family_filter(models, output):
    return [h for h in models if label(h,output['point'])==output['label']]
