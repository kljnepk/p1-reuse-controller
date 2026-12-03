"""Odtworzenie audytu technicznego P1 R009. Python 3.10+, tylko biblioteka standardowa."""
import argparse
import hashlib
import itertools
import json
import math
import platform
import sqlite3
import subprocess
import sys
import tempfile
from collections import Counter
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

PACKAGE_SHA = 'f7b9dd3f77d074bf8017506d3af6db40c04e30d174cd0eed28fc00fcb022e0ee'
MANIFEST_SHA = 'df87b2571a9723e2a78f9eda193380083c57e9aba2cecacb921fcfdc28a73edb'
AS_FILED_SHA = '283db905751748974ea6e13bf8546972fe2d0ce9b34fc51fa11ef8a7c76b8e5e'
RESULT_ZIP_SHA = '1fee78fe541ba7283d90b29ddd123dbd248d29e8fb9d9644aee30d916e415fbc'
CONTROLLED = ('jedno_pole', 'dwa_pola', 'dwa_pola_zakres')
PROFILE_NAMES = ('stare_postoje', 'kontrast') + CONTROLLED


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + '\n', encoding='utf-8')


def require(ok, why):
    if not ok:
        raise ValueError(why)


def bind(root):
    sys.path.insert(0, str(root/'RDZEN_R009'))
    import proby
    return proby


def input_case(p, name):
    if name not in CONTROLLED:
        cfg, items = p.protocol(name)
        return p.question(name), cfg, items
    cfg = p.contract('pickup')
    single = name == 'jedno_pole'
    initial_offset, changed_offset = (9, 9) if single else (8, 10)
    for item in cfg['schema']['fields']:
        if item['path'] == 'trip.size':
            item['values'] = [14]
        if single and item['path'] == 'range.offset':
            item['values'] = [9]
        if name == 'dwa_pola_zakres' and item['path'] == 'trip.member':
            item['certificate_requires_validated_value'] = True
    cfg['schema']['point_budget'] = math.prod(len(f['values']) for f in cfg['schema']['fields'])
    cfg['schema']['schema_id'] += '_audit_same_trip'
    cfg['schema']['context'] += '_audit_same_trip'
    cfg['e1'] = p.point(initial_offset, 3, 14, 2)
    cfg['seed_negative'] = p.point(initial_offset, 3, 14, 2, present=0)
    items = [('training', p.point(changed_offset, 5, 14, 2)), ('pierwszy_obcy', p.point(9, 4, 14, 0)),
             ('drugi_obcy', p.point(9, 3, 14, 1)), ('po_kontroli', p.point(9, 4, 14, 1))]
    return 'pickup', cfg, items


def child(root, name, code, work, arm):
    p = bind(root)
    import client
    task, cfg, items = input_case(p, name)
    require(json.loads((work/'PUBLIC_CONTRACT.json').read_text()) == cfg, 'contract')
    with patch.object(client, 'requests', return_value=items):
        client.serve(code, work, arm, task)


def inside(point, fields):
    return tuple(point[f.split('.')[0]][f.split('.')[1]] for f in fields)


def trial_evidence(db, work, cfg, raw):
    fields = cfg['schema']['fields']
    names = [f['path'] for f in fields]
    receipts = {ident: (q, mode, label, stage) for ident, q, mode, label, window, stage in raw}
    source = json.loads(db.execute('SELECT body FROM c70_original').fetchone()[0])
    jobs = {ident: json.loads(body) for ident,body in db.execute('SELECT id,data FROM l_repairs')}
    upstream = {}
    for role in ('A','B'):
        with closing(sqlite3.connect(work/('LIVE_'+role)/'PHYSICAL.sqlite')) as physical:
            upstream[role] = {i for (i,) in physical.execute('SELECT id FROM origins')}
    trials = []
    for job, mask, ident, coord, saved in db.execute('SELECT job,mask,paid_id,coord,record FROM l_subsets ORDER BY rowid'):
        mask, coord, plan = json.loads(mask), json.loads(coord), json.loads(saved)
        require(ident in receipts and receipts[ident][0]==coord and receipts[ident][1]=='DELTA_SUBSET','physical subset')
        info = jobs[job]
        before = dict(zip(names, inside(info['source']['coord'],names)))
        after = dict(zip(names, inside(info['e2'],names)))
        expected = [after[k] if k in mask else before[k] for k in names]
        require(tuple(expected)==inside(coord,names), 'subset complement')
        require(plan['source']==source['id'] and set(plan['patch'])==set(mask),'bound subset')
        status = plan['versions_checked']
        admissible = []
        for cp in source['checkpoints']:
            stamp = cp['body']
            if stamp['context']!=cfg['schema']['context'] or not set(mask)<=set(stamp['mutable']):
                continue
            if all(status[role]['version']==version and status[role]['epoch']==stamp['epochs'][role]
                   and status[role]['context']==stamp['context'] for role,version in stamp['versions'].items()):
                admissible.append(cp)
        latest=max(admissible,key=lambda cp:cp['body']['stage'])
        stage = plan['stage']
        require(latest['digest']==plan['checkpoint']['digest'] and latest['body']['stage']==stage==receipts[ident][3],
                'latest permitted checkpoint')
        trial = plan['trial_state']
        require(trial['request']==coord,'trial request')
        prepared = {f['path']: value*f['multiplier']+f['offset'] for f,value in zip(fields,expected)
                    if stage==2 or f['role']=='A'}
        require(trial['prepared']==prepared,'prepared fields after substitution')
        skipped = [role for role in ('A','B') if not any(x.startswith(ident+'/') or x==ident for x in upstream[role])]
        require('A' in skipped and (stage!=2 or 'B' in skipped),'replayed upstream call')
        trials.append(dict(id=ident,mask=mask,coord=coord,label=receipts[ident][2],stage=stage,
                           admissible_stages=sorted(c['body']['stage'] for c in admissible),
                           skipped=skipped,prepared=prepared))
    parents={}
    for role in ('PREP_A','PREP_B'):
        touched=[(seq,op) for seq,op in db.execute('SELECT seq,op FROM events WHERE domain=? ORDER BY seq',(role,))]
        parents[role]=[list(row) for row in touched]
    if jobs:
        outset = db.execute("SELECT min(seq) FROM events WHERE op='C6L_LOCAL_QUARANTINE'").fetchone()[0]
        require(outset and all(ops and max(seq for seq,op in ops)<outset for ops in parents.values()),'other local domains')
    return dict(source_id=source['id'],source_label=source['label'],checkpoints=[
        dict(stage=cp['body']['stage'],mutable=cp['body']['mutable']) for cp in source['checkpoints']],
        physical_subsets=trials,other_domains_events=parents)


def replacement_check(root, work, output):
    sys.path.insert(0,str(root/'RDZEN_R009'))
    import regresja
    from audyt import label
    summary=regresja.replacement(work)
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        fam={rev:json.loads(raw) for rev,raw in db.execute("SELECT revision,models FROM family WHERE domain='JOINT'")}
        before,after,old,rid,paid_id,revocation=db.execute(
            'SELECT before_h,after_h,old_revision,request_id,paid_id,event_seq FROM v_clarifications').fetchone()
        before,after=json.loads(before),json.loads(after)
        q,truth=db.execute('SELECT coord,label FROM paid WHERE id=?',(paid_id,)).fetchone()
        q=json.loads(q)
        votes=dict(Counter(label(h,q) for h in before))
        require(before==fam[old] and set(votes)=={'ALLOW','DENY'} and
                [h for h in before if label(h,q)==truth]==after==fam[old+1], 'disagreement and physical update')
        req=json.loads(db.execute('SELECT body FROM c76_results WHERE request_id=?',(rid,)).fetchone()[0])
        require(req['status']=='PHYSICAL_RESULT' and not req['effects'], 'previous result issued during disagreement')
        seq_revoked,updated,certified=None,None,[]
        for i,op,raw in db.execute("SELECT seq,op,payload FROM events WHERE domain='JOINT' ORDER BY seq"):
            b=json.loads(raw)
            if op=='V_FAMILY_REVOKED' and b['old_revision']==old:
                seq_revoked=i
                require(len(b['revoked'])==2,'revoked old children')
            if op=='FAMILY_PUBLISHED' and b['rev']==old+1:
                updated=i
            if op=='CERTIFIED' and b['revision']==old+1:
                certified.append(i)
        require(seq_revoked==revocation and seq_revoked<updated<min(certified) and len(certified)==2,'revision order')
        example=json.loads(db.execute("SELECT body FROM c76_results WHERE request_id='v2-valid'").fetchone()[0])
        with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as target:
            coord=json.loads(db.execute("SELECT coord FROM l_inbox WHERE id='v2-valid'").fetchone()[0])
            obs_seq=None
            effect_seq=None
            for i,path,reply in target.execute("SELECT seq,path,reply FROM wire WHERE path IN ('/origin','/commit') AND status=200 ORDER BY seq"):
                record=json.loads(reply)
                if path=='/origin' and record['coord']==coord and obs_seq is None:
                    obs_seq=i
                if path=='/commit' and record['id']=='v2-valid':
                    effect_seq=i
        predictions=[label(h,coord) for h in before]
        require(set(predictions)=={example['verified_label']} and example['status']=='EFFECT_CONFIRMED' and
                effect_seq<obs_seq,'actual use under earlier unanimous family')
    write(output,dict(receipt=summary,before=len(before),after=len(after),disagreement_votes=votes,
                      physical_label=truth,disagreement_published_effects=len(req['effects']),old_revoked_seq=seq_revoked,
                      new_family_seq=updated,new_classes_seq=certified,earlier_unanimous_votes=predictions,
                      earlier_effect_seq=effect_seq,earlier_first_read_seq=obs_seq))


def evidence(work, cfg, sem, raw):
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        ev = [(i, d, op, json.loads(v)) for i, d, op, v in db.execute(
            'SELECT seq,domain,op,payload FROM events ORDER BY seq')]
        fields = [f['path'] for f in cfg['schema']['fields']]
        cells = list(itertools.product(*(f['values'] for f in cfg['schema']['fields'])))
        coord_of = {ident: inside(q,fields) for ident,q,*_ in raw}
        audited = trial_evidence(db,work,cfg,raw)
        issued = []
        for ident, rev, label, box in db.execute(
                "SELECT id,revision,label,box FROM certificates WHERE domain='JOINT' ORDER BY revision,label"):
            reg = json.loads(box)
            require('cells' in reg, 'unhandled certificate geometry')
            pts = {cells[i] for i in reg['cells']}
            cert_seq = next(i for i, d, op, item in ev if d == 'JOINT' and op == 'CERTIFIED' and item['id'] == ident)
            known = {coord_of[item['id']] for i, d, op, item in ev if i < cert_seq and d == 'JOINT' and op == 'PAID'}
            issued.append(dict(revision=rev, label=label, seq=cert_seq, cells=len(pts),
                               already_read=len(pts & known), still_unread=len(pts - known)))
        repairs = []
        for stage, body in db.execute('SELECT stage,data FROM l_repairs ORDER BY rowid'):
            data = json.loads(body)
            repairs.append(dict(stage=stage, source=data['source']['id'], e1=data['source']['coord'], e2=data['e2'],
                                delta=data['delta_fields'], models=data['models'], model_counts=data['model_counts'],
                                reason=data.get('off_reason'), sides=sorted(data.get('r009_sides',{}))))
        modes = Counter()
        for _, _, op, _ in ev:
            modes[op] += 1
        subsets = [[job, json.loads(mask), pay] for job,mask,pay in db.execute(
            'SELECT job,mask,paid_id FROM l_subsets ORDER BY rowid')]
        sample = []
        key_ops = ('70_ORIGINAL_E1_SEALED','70_ORIGINAL_Y1_CONSUMED','FAMILY_PUBLISHED','CERTIFIED',
                   'R009_SIDE_OBSERVED','C6L_LOCAL_QUARANTINE','70_REPAIR_USES_ORIGINAL_E1',
                   '70_LANGUAGE_FROM_PHYSICAL_CONTRASTS','78_ACTIVE_RESOLVED','71_TERMINAL_EMPTY','CROSS_PENDING')
        for i,d,op,item in ev:
            if d == 'JOINT' and op in key_ops and (op != 'CROSS_PENDING' or sum(r['op'] == op for r in sample)<2):
                sample.append(dict(seq=i,op=op,id=item.get('id'),request=item.get('request_id'),
                                   revision=item.get('revision',item.get('rev')),label=item.get('label')))
    with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as target:
        first = {}
        commits = {}
        for i, path, body in target.execute("SELECT seq,path,reply FROM wire WHERE path IN ('/origin','/commit') ORDER BY seq"):
            ack=json.loads(body)
            if path == '/origin':
                first.setdefault(inside(ack['coord'],fields),i)
            else:
                commits[ack['id']] = i
    outcomes=[]
    for r in sem['results']:
        effects=[(e['kind'],e['historical_label'],e['matches_verification']) for e in r['effects']]
        child_commits=[commits[e['effect_id']] for e in r['effects'] if e['kind']=='YCHILD']
        origin=first[inside(r['q'],fields)]
        outcomes.append(dict(id=r['id'],coord=r['q'],status=r['status'],label=r['label'],effects=effects,
                             target_first_read_seq=origin,child_commit_seq=child_commits))
    return dict(trial_audit=audited, certificates=issued, repairs=repairs, subset_masks=subsets, event_counts=dict(modes),
                selected_events=sample, responses=outcomes)


def run_case(p, root, code, base, name, arm, oracle, inventory):
    work=base/(name+'_'+arm)
    work.mkdir()
    task,cfg,items=input_case(p,name)
    (work/'PUBLIC_CONTRACT.json').write_text(p.canonical(cfg))
    job=dict(profile='gtfs_R006',question=task,feed=str(root/'POMIAR_R006/GTFS.zip'),folder=str(work/'PRIVATE'))
    with p.workers(code,work,cfg['schema'],job):
        subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_client',
                        str(root),name,str(code),str(work),arm], check=True,timeout=1200,stdout=subprocess.DEVNULL)
    with patch.object(p.audit,'requests',return_value=items):
        sem,_,raw=p.audit.audit(work,arm,task,oracle,inventory)
    keys=('verified','early_after_training','wrong_effects','origins','wire','target_modes','labels_digest','final_mode')
    native_fields={k:sem[k] for k in keys}
    native_fields.update(p.ledger(work,sem,items))
    return dict(task=task,physical=native_fields,trace_sha256=sem['trace_sha256'],
                inspection=evidence(work,cfg,sem,raw))


def verify_release(root, native_zip):
    manifest=(root/'MANIFEST.json').read_bytes()
    require(sha(manifest)==MANIFEST_SHA,'R009 manifest hash')
    files=json.loads(manifest)['files']
    require(all(sha((root/k).read_bytes())==h for k,h in files.items()),'release contents')
    require(sha((root/'KOD/AS_FILED_SOURCE_C6L.txt').read_bytes())==AS_FILED_SHA,'claim text')
    require(sha(native_zip.read_bytes())==RESULT_ZIP_SHA,'native result ZIP')
    with ZipFile(native_zip) as z:
        require(z.testzip() is None and len(z.namelist())==len(set(z.namelist()))==2,'native archive')
        receipt=json.loads(z.read('ODBIOR_NATYWNY.json'))
        data=z.read('WYNIK_NATYWNY.json')
        require(sha(data)==receipt['native_sha256'] and receipt['package_sha256']==PACKAGE_SHA,'native receipt')
    with tempfile.TemporaryDirectory() as td:
        result=Path(td)/'native.json'
        result.write_bytes(data)
        subprocess.run([sys.executable,'-I','-B','-S',str(root/'RDZEN_R009/run.py'),'--sprawdz',str(result)],check=True)
    return json.loads(data), dict(release=receipt['release'],expected_package_sha256=PACKAGE_SHA,
                                as_filed_sha256=AS_FILED_SHA,manifest_sha256=MANIFEST_SHA,files=len(files),
                                core_files=sum(n.startswith('KOD/') for n in files),
                                result_zip_sha256=RESULT_ZIP_SHA,native_json_sha256=sha(data),environment=receipt['environment'])


def qualify_controls(runs):
    for name in CONTROLLED:
        direct = runs[name+'_INDEX']['physical']
        candidate = runs[name+'_P1']['physical']
        require(candidate['verified']==direct['verified']==4 and candidate['labels_digest']==direct['labels_digest'],
                'four equal CSV-verified final answers')
        require(not direct['wrong_effects'] and direct['origins']['TARGET']==6, 'direct comparison')
    single, dual, limited = [runs[name+'_P1'] for name in CONTROLLED]
    for item, number in [(single,1),(dual,2)]:
        e = item['inspection']
        first, last = e['repairs']
        require(len(first['models'])==1 and len({t['field'] for t in first['models'][0]['terms'] if t['coefficient']})==number,
                'published predicate arity')
        require([v['id'] for v in e['responses']]==['training','pierwszy_obcy','drugi_obcy','po_kontroli'],
                'ordered controlled requests')
        wrong = item['physical']['wrong_effects']
        require(wrong==[['training','INITIAL_Y1','ALLOW','DENY'],['drugi_obcy','YCHILD','ALLOW','DENY']],
                'committed errors in unrestricted case')
        late=e['responses'][2]
        require(late['child_commit_seq'][0]<late['target_first_read_seq'] and
                last['reason']=='EMPTY_SURVIVING_H_AFTER_LATE_OBSERVATION'
                and e['responses'][-1]['status']=='PHYSICAL_RESULT', 'late error, deactivation and fallback')
    require(dual['inspection']['repairs'][0]['models']==limited['inspection']['repairs'][0]['models'] and
            dual['physical']['labels_digest']==limited['physical']['labels_digest'],'same two-field rule and client inputs')
    require(limited['physical']['wrong_effects']==[['training','INITIAL_Y1','ALLOW','DENY']]
            and limited['physical']['early_after_training']==0,'range restriction')
    coverage=lambda r: (sum(c['already_read'] for c in r['inspection']['certificates']),
                        sum(c['still_unread'] for c in r['inspection']['certificates']))
    require(coverage(dual)==(9,18) and coverage(limited)==(9,0),'same-trip and cross-trip scope')
    require(coverage(runs['kontrast_P1'])==(6,0) and coverage(runs['stare_postoje_P1'])==(27,54),
            'read coordinates at issuance')
    require(runs['stare_postoje_P1']['physical']['early_after_training']==54 and
            runs['kontrast_P1']['physical']['early_after_training']==0,'live pre-read routing')


def native_metrics(native):
    def arm_metrics(values):
        row = {'answers':values['verified']}
        if 'aborted' in values:
            row['abort']=values['aborted']
            return row
        effects=values['wrong_effects']
        row.update(target=values['origins']['TARGET'],early=values['early_after_training'],
                   wrong_initial=sum(e[1]=='INITIAL_Y1' for e in effects),
                   wrong_later=sum(e[1]=='YCHILD' for e in effects))
        return row
    phases=native['phases']
    return {name: {k:arm_metrics(a) for k,a in phase['arms'].items()} for name,phase in phases.items() if 'arms' in phase}


def run(root, native_zip, base, dest):
    native,identity=verify_release(root,native_zip)
    base.mkdir(parents=True,exist_ok=True)
    p=bind(root)
    code=base/'kod_gtfs'
    p.materialize(root/'KOD',code)
    oracle,inventory=p.audit.read_source(root/'POMIAR_R006/GTFS.zip')
    results={}
    for name,arm in [(n,'P1') for n in PROFILE_NAMES] + [(n,'INDEX') for n in CONTROLLED]:
        print('Próba',name,arm,flush=True)
        result=run_case(p,root,code,base,name,arm,oracle,inventory)
        if name in p.PROFILES:
            # The historical JSON has arrays; allow tuples produced by the local auditor.
            current=json.loads(json.dumps(result['physical']))
            require(current==native['phases'][name]['arms']['R009'],'native profile mismatch '+name)
        results[name+'_'+arm]=result
    qualify_controls(results)
    revision=base/'rewizja.json'
    subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_revision',
                    str(root),str(base/'rewizje'),str(revision)],check=True,timeout=1200)
    write(dest,dict(identity=identity, native_metrics=native_metrics(native), revision=json.loads(revision.read_text()),replay_host=platform.system(),python=platform.python_version(),
                    sqlite=sqlite3.sqlite_version,source_feed_sha256=p.FEED,runs=results))


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_client':
        _,_,root,name,code,work,arm=sys.argv
        child(Path(root),name,Path(code),Path(work),arm)
    elif len(sys.argv)>1 and sys.argv[1]=='_revision':
        replacement_check(*(Path(v) for v in sys.argv[2:]))
    else:
        ap=argparse.ArgumentParser(description=__doc__)
        ap.add_argument('--wydanie',type=Path,required=True)
        ap.add_argument('--wynik-imac',type=Path,required=True)
        ap.add_argument('--zapis',type=Path,required=True)
        ap.add_argument('--praca',type=Path,help='Nowy katalog na robocze bazy. Domyślnie tymczasowy.')
        a=ap.parse_args()
        if a.praca:
            require(not a.praca.exists(),'Wskaż nowy katalog roboczy.')
            run(a.wydanie.resolve(),a.wynik_imac.resolve(),a.praca.resolve(),a.zapis.resolve())
        else:
            with tempfile.TemporaryDirectory(prefix='p1-audyt-r009-') as temp:
                run(a.wydanie.resolve(),a.wynik_imac.resolve(),Path(temp),a.zapis.resolve())
