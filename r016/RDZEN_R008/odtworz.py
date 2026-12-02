"""Diagnose first use and count the transport cost on the pinned R007B release."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile

MANIFEST_SHA='45cb56931c1fbef02dd490e1f60ff7a971b6e3462f9d1383cbb3a84193c41419'
THIS=Path(__file__).resolve()
KINDS=('GUARD_CANARY','AFTER_DURABLE_EFFECT')
ROLES=('A','B','TARGET')


def require(condition,reason):
    if not condition:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def saved(path,data):
    path.write_text(json.dumps(data,sort_keys=True,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def rows(path,statement,params=()):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        return [dict(r) for r in db.execute(statement,params)]


def verify_release(root):
    manifest=(root/'MANIFEST.json').read_bytes()
    require(sha(manifest)==MANIFEST_SHA,'potrzebny katalog wydania P1_RDZEN_R007B')
    m=json.loads(manifest)
    require(m['release']=='P1_RDZEN_R007B' and m['active_files']==652,'wydanie')
    for name,expected in m['files'].items():
        require(sha((root/name).read_bytes())==expected,'niezgodny plik '+name)


def child(root,code,work,action,items):
    sys.path[:0]=[str(code),str(root/'POMIAR_R006')]
    if action=='client':
        import client
        items_list=json.loads(items.read_text())
        client.requests=lambda:items_list
        client.serve(code,work,'P1',json.loads((work/'PUBLIC_CONTRACT.json').read_text())['schema']['schema_id'].split('GTFS_WINDOW_R006_',1)[1])
        return
    from CONTROLLER_C81 import Controller
    from RUNTIME_C71 import NoCheckpoint
    c=Controller(str(code),str(work))
    try:
        if action=='source_denied':
            try:
                c.init()
            except AssertionError as err:
                require(str(err)=='KERNEL_C6D_70_SOURCE_ALLOW_REQUIRED','inna odmowa '+str(err))
            else:
                raise ValueError('oczekiwano odmowy pierwszego wyniku DENY w R007B')
            return
        c.init()
        for rid,q,mode in json.loads(items.read_text()):
            if action=='refusal':
                try:
                    c.paid(rid,q,mode)
                except NoCheckpoint:
                    continue
                raise ValueError('przyjęto nieaktualny punkt')
            c.paid(rid,q,mode)
    finally:
        c.close()


def run_child(root,code,work,action,items):
    file=work/'audit-input.json'
    saved(file,items)
    result=subprocess.run([sys.executable,'-I','-B','-S',str(THIS),'_child',str(root),str(code),str(work),action,str(file)],
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=900)
    require(result.returncode==0,result.stdout[-2500:])


def initial_use(work,rid,question,oracle):
    db=work/'MACHINE.sqlite'
    original=json.loads(rows(db,'SELECT body FROM c70_original')[0]['body'])
    consumed,=rows(work/'INITIAL_DOWNSTREAM.sqlite','SELECT * FROM effects WHERE op_id=?',(rid,))
    stage,=rows(db,'SELECT * FROM c70_initial WHERE id=?',(rid,))
    signed=json.loads(stage['receipt'])
    effect=dict(op_id=consumed['op_id'],source=consumed['source'],source_receipt=consumed['source_receipt'],
                request=json.loads(consumed['request']),reused_y1=consumed['reused_y1'],downstream_output=json.loads(consumed['downstream_output']))
    require(signed['status']=='COMMITTED' and effect==signed['effect'] and
            sha(canonical(effect).encode())==consumed['committed_sha']==signed['sha256'] and
            effect['source']==original['id'] and effect['source_receipt']==original['receipt_sha'],'real downstream receipt')
    target=work/'LIVE_TARGET/PHYSICAL.sqlite'
    physically=lambda k:json.loads(rows(target,'SELECT receipt FROM origins WHERE id=?',(k,))[0]['receipt'])
    orig=physically(original['id'])
    ref=physically(stage['physical_id'])
    q=effect['request']
    label,window=oracle(question,q)
    require(ref['coord']==q and ref['label']==label and ref['window']==window and
            all(orig[k]==ref[k] for k in ('epoch','version','context','schema_sha')),'independent rows and same context')
    body=json.loads(rows(db,'SELECT body FROM c76_results WHERE request_id=?',(rid,))[0]['body'])
    require(body['verified_label']==label and body['effects'][0]['effect_receipt_sha']==signed['sha256']
            and body['effects'][0]['compensated'] is False,'preserved history')
    ops=[(r['seq'],r['op'],json.loads(r['payload'])) for r in rows(db,'SELECT seq,op,payload FROM events ORDER BY seq')]
    def event_no(op,key,value):
        found=[s for s,o,p in ops if o==op and p.get(key)==value]
        require(len(found)==1,'unique event '+op+'/'+value)
        return found[0]
    used=event_no('70_ORIGINAL_Y1_CONSUMED','id',rid)
    read=event_no('PAID','id',ref['id'])
    observed=event_no('BLIND_MONITOR_OBSERVED','ticket',rid+'/REFERENCE')
    finished=event_no('76_RESULT_COMMITTED','request_id',rid)
    is_mismatch=label!=effect['reused_y1']
    require(used<read<observed<finished and (stage['stage']=='REPAIR_STARTED')==is_mismatch,'causal order')
    revocation=None
    if is_mismatch:
        revocation=event_no('U_BRANCH_REVOKED','ticket',rid+'/REFERENCE')
        require(observed<revocation<finished,'branch revoked before output')
    def wire_position(url,key):
        seen=rows(target,'SELECT seq,status,reply FROM wire WHERE path=? ORDER BY seq',(url,))
        values=[v['seq'] for v in seen if v['status']==200 and json.loads(v['reply']).get('id')==key]
        require(len(values)==1,'wire identity')
        return values[0]
    final=rid+'/R006_FINAL'
    ack=json.loads(rows(target,'SELECT receipt FROM effects WHERE id=?',(final,))[0]['receipt'])
    require(ack['status']=='COMMITTED' and ack['label']==label and ack['coord']==q and
            wire_position('/origin',body['verified_observation']['paid_id'])<wire_position('/commit',final),'verified external delivery')
    require(not rows(target,'SELECT id FROM effects WHERE id=?',(rid,)),'initial consumer separate from target publication')
    return dict(source=original['coord'],source_label=orig['label'],request=q,used=effect['reused_y1'],local_effect=effect['downstream_output'],
                reference_rows=window['rows'],reference_label=label,final_label=ack['label'],same_context=True,
                effect_status=body['status'],compensation=False,events=dict(initial_used=used,reference=read,comparison=observed,
                branch_revoked=revocation,outcome=finished),target_publication_id=final,stage=stage['stage'])


def full_runs(root,base,codes,oracle,inventory,native):
    from common import QUESTIONS,OLD_HARNESS,workdir,workers
    from audit import audit
    report={}
    for question in QUESTIONS:
        group={}
        for arm in ('P1','INDEX'):
            code=codes['R007' if arm=='P1' else 'INDEX']
            work=base/(question+'_'+arm)
            cfg,job=workdir(work,question)
            with workers(code,work,cfg['schema'],job):
                done=subprocess.run([sys.executable,'-I','-B','-S',str(OLD_HARNESS/'client.py'),str(code),str(work),arm,question],
                                    stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=900)
                require(done.returncode==0,done.stdout[-2400:])
            sem,_,trace=audit(work,arm,question,oracle,inventory)
            expected=native['questions'][question]
            require(sem==expected['semantics'][arm] and trace==expected['traces'][arm],'full semantic history versus iMac R006')
            result={k:sem[k] for k in ('verified','early_after_training','wrong_effects','origins','target_modes','remote_effects','final_mode','repairs')}
            if arm=='P1':
                result['initial']=initial_use(work,'training',question,oracle)
                result['post_training_wrong']=sum(w[0]!='training' for w in sem['wrong_effects'])
                prepared={}
                for role in ('A','B'):
                    receipts=[json.loads(r['receipt']) for r in rows(work/('LIVE_'+role)/'PHYSICAL.sqlite','SELECT receipt FROM origins')]
                    selected=[r for r in receipts if r['mode'] in KINDS]
                    prepared[role]=dict(calls=len(selected),new_builds=sum(bool(r['created']) for r in selected))
                result['preparation_for_checks']=prepared
            group[arm]=result
            print('Pełny przebieg',question,arm,sem['verified'],flush=True)
        report[question]=group
    return report


def controls(root,base,code,oracle):
    from common import QUESTIONS,workdir,workers
    from protocol import point,requests
    result={}
    same_id=('training',point(9,3,14))
    other_id=('probe-second',requests()[0][1])
    for question in QUESTIONS:
        work=base/('control_'+question)
        config,job=workdir(work,question)
        with workers(code,work,config['schema'],job):
            run_child(root,code,work,'client',[same_id,other_id])
        first=initial_use(work,same_id[0],question,oracle)
        second=initial_use(work,other_id[0],question,oracle)
        require(first['stage']=='MATCHED' and second['stage']=='REPAIR_STARTED','outcome follows data, not request id')
        reject=base/('deny_source_'+question)
        cfg,job=workdir(reject,question)
        cfg['e1']=other_id[1]
        (reject/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
        require(oracle(question,cfg['e1'])[0]=='DENY','independent oracle for first source')
        with workers(code,reject,cfg['schema'],job):
            run_child(root,code,reject,'source_denied',[])
        at=reject/'LIVE_TARGET/PHYSICAL.sqlite'
        only,=rows(at,'SELECT receipt FROM origins')
        observed=json.loads(only['receipt'])
        require((observed['label'],observed['window'])==oracle(question,cfg['e1']) and observed['mode']=='ORIGINAL_E1' and
                not rows(at,'SELECT id FROM effects') and not rows(reject/'MACHINE.sqlite','SELECT id FROM c70_original'),'stopped at source label')
        result[question]=dict(matching=first,contradicting=second,negative_source=dict(label=observed['label'],rows=observed['window']['rows'],
               source_sealed=False,code='KERNEL_C6D_70_SOURCE_ALLOW_REQUIRED',business_results=0))
    return result


def transport_counts(work):
    values=Counter()
    for role in ROLES:
        db=work/('LIVE_'+role)/'PHYSICAL.sqlite'
        for r in rows(db,'SELECT path,status,count(*) AS n FROM wire GROUP BY path,status'):
            require(r['status']==200,'worker HTTP response')
            values[role+r['path']]=r['n']
    return values


def verify_read(work,rid,q,oracle,baseline,stage):
    target=work/'LIVE_TARGET/PHYSICAL.sqlite'
    raw,=rows(target,'SELECT receipt FROM origins WHERE id=?',(rid,))
    t=json.loads(raw['receipt'])
    machine,=rows(work/'MACHINE.sqlite','SELECT receipt,receipt_sha FROM paid WHERE id=?',(rid,))
    require(sha(machine['receipt'].encode())==machine['receipt_sha'] and json.loads(machine['receipt'])['join_receipt']==t and
            t['coord']==q and (t['label'],t['window'])==oracle('all_stops',q) and
            t['label']==baseline[3] and t['window']==baseline[4] and t.get('replay',{}).get('stage')==stage,'target returned the original real rows')
    return {k:t[k] for k in ('phase','version','epoch','context','schema_sha','prepared_sha')}


def transport(root,base,code,oracle,native):
    from common import workdir,workers
    work=base/'transport'
    cfg,job=workdir(work,'all_stops')
    samples=[r for r in native['questions']['all_stops']['traces']['P1'] if r[2] in KINDS]
    require(Counter(s[2] for s in samples)==dict(zip(KINDS,(55,54))),'109 recorded requests')
    result={'FULL':Counter(),'ACTIVE_CHECKPOINT':Counter()}
    generation={}
    with workers(code,work,cfg['schema'],job) as (ready,tokens):
        run_child(root,code,work,'reads',[])
        initial=transport_counts(work)
        run_child(root,code,work,'reads',[])
        require(initial==transport_counts(work),'empty batch has zero requests')
        for chunk,(start,end) in enumerate(((0,55),(55,len(samples)))):
            for name in (('FULL','ACTIVE_CHECKPOINT') if chunk==0 else ('ACTIVE_CHECKPOINT','FULL')):
                items=[('probe-'+name+'-'+str(n),samples[n][1],name) for n in range(start,end)]
                before=transport_counts(work)
                run_child(root,code,work,'reads',items)
                result[name].update(transport_counts(work)-before)
                for n,(rid,q,_) in enumerate(items,start):
                    g=verify_read(work,rid,q,oracle,samples[n],None if name=='FULL' else 2)
                    if n in generation:
                        require(g==generation[n],'paired generation and prepared state match')
                    else:
                        generation[n]=g
        ordinary=result['FULL']
        replay=result['ACTIVE_CHECKPOINT']
        require(ordinary['TARGET/origin']==replay['TARGET/origin']==len(samples) and len(generation)==len(samples),'all pairs physically evaluated')
        from http.client import HTTPConnection
        def advance(role):
            c=HTTPConnection('127.0.0.1',ready[role]['port'],timeout=20)
            try:
                c.request('POST','/advance',canonical({'token':tokens[role]}).encode(),{'Content-Type':'application/json'})
                response=c.getresponse()
                reply=json.loads(response.read())
                require(response.status==200 and reply['new']==reply['old']+1,'real version change')
            finally:
                c.close()
        q=samples[-1][1]
        advance('B')
        before=transport_counts(work)
        run_child(root,code,work,'reads',[('change-B',q,'ACTIVE_CHECKPOINT')])
        b_counts=transport_counts(work)-before
        verify_read(work,'change-B',q,oracle,samples[-1],1)
        advance('A')
        before=transport_counts(work)
        run_child(root,code,work,'refusal',[('change-both',q,'ACTIVE_CHECKPOINT')])
        refused=transport_counts(work)-before
        require(refused['TARGET/origin']==0 and not rows(work/'MACHINE.sqlite','SELECT id FROM paid WHERE id=?',('change-both',)),'stale original declined without node execution')
        before=transport_counts(work)
        run_child(root,code,work,'reads',[('fresh-full',q,'FULL')])
        fresh=transport_counts(work)-before
        verify_read(work,'fresh-full',q,oracle,samples[-1],None)
    return dict(samples=len(samples),purposes=dict(Counter(x[2] for x in samples)),trace_sample_sha256=sha(canonical(samples).encode()),pairs_same_generation_and_rows=len(generation),
                modes={k:dict(requests=dict(v),http_total=sum(v.values())) for k,v in result.items()},
                version_controls=dict(B_changed_stage=1,B_changed_requests=dict(b_counts),A_and_B_changed='no legal checkpoint',
                                      refused_requests=dict(refused),physical_fallback=dict(fresh)))


def run(root):
    verify_release(root)
    sys.path.insert(0,str(root/'RDZEN_R007'))
    from common import versions,parent_result,OLD_HARNESS,IMAC_SHA
    from audit import read_source
    native=parent_result()
    oracle,inventory=read_source(OLD_HARNESS/'GTFS.zip')
    require(native['inventory']==inventory,'raw CSV vs iMac R006')
    with tempfile.TemporaryDirectory(prefix='p1-diagnosis-') as tmp:
        base=Path(tmp)
        codes,_=versions(base)
        return dict(release='P1_RDZEN_R007B',host=platform.system(),python=platform.python_version(),manifest_sha256=MANIFEST_SHA,
                    imac_reference='P1_POMIAR_R006',imac_zip_sha256=IMAC_SHA,
                    full=full_runs(root,base,codes,oracle,inventory,native),first_use_controls=controls(root,base,codes['R007'],oracle),
                    transport_probe=transport(root,base,codes['R007'],oracle,native))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_child':
        child(Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]),sys.argv[5],Path(sys.argv[6]))
    else:
        parser=argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--wydanie',type=Path,default=Path.home()/'implementacja_p1/dla_programisty/wydania/P1_RDZEN_R007B')
        parser.add_argument('--wynik',type=Path,default=Path('P1_R007B_DIAGNOZA.json'))
        args=parser.parse_args()
        result=run(args.wydanie.resolve())
        saved(args.wynik,result)
        print('DIAGNOZA_ZAKONCZONA='+str(args.wynik.absolute()),flush=True)
