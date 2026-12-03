"""Compare the active R010 controller, its exact predecessor and direct SQL on identical GTFS inputs."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
EVIDENCE=ROOT/'POMIARY/RDZEN_R010'
sys.path[:0]=[str(ROOT/'RDZEN_R009'),str(EVIDENCE/'P1_R009_AUDYT_1-15.zip')]
import proby as gtfs
from odtworz import input_case
from protocol import canonical, digest

SPEC=json.loads((EVIDENCE/'PROTOKOL.json').read_text())
PROFILES=tuple(SPEC['profiles'])
HELD=dict(zip(('nowe_10_12','nowe_13_15'), (3,4)))


def check(condition, reason):
    if not condition:
        raise ValueError('R010 '+reason)


def inputs(name):
    return input_case(gtfs, 'dwa_pola' if name in HELD else name)


def client_run(code,work,arm,name):
    import client
    question,config,items=inputs(name)
    check(config==json.loads((work/'PUBLIC_CONTRACT.json').read_text()),'client contract')
    with patch.object(client,'requests',return_value=items):
        client.serve(code,work,'INDEX' if arm=='INDEX' else 'P1',question)


def early_and_scope(work,sem,arm):
    with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as db:
        first={}
        effects={}
        for seq,path,raw in db.execute("SELECT seq,path,reply FROM wire WHERE status=200 AND path IN ('/origin','/commit') ORDER BY seq"):
            r=json.loads(raw)
            if path=='/origin':
                first.setdefault(canonical(r['coord']),seq)
            else:
                effects[r['id']]=seq
    early=[]
    for response in sem['results']:
        for effect in response['effects']:
            if effect['kind']=='YCHILD' and response['id']!='training':
                commit=effects[effect['effect_id']]
                origin=first[canonical(response['q'])]
                if commit<origin:
                    early.append([response['id'],effect['historical_label'],response['label'],commit,origin])
    check(len(early)==sem['early_after_training'],'early physical order')
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as db:
        certs=[]
        for rev,label,box,proof in db.execute("SELECT revision,label,box,proof FROM certificates WHERE domain='JOINT' ORDER BY revision,label"):
            proof=json.loads(proof)
            rows=json.loads(box)['cells']
            accepted=proof.get('r010_scope')
            if arm=='R010':
                check(accepted and accepted['contract']=='R010_RELATION_AND_SCOPE_V1' and accepted['context'],
                      'active proof contract')
                models=json.loads(db.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0])
                check(models and all(len({t['field'] for t in m['terms'] if t['coefficient']})>=2 for m in models),'rule arity')
            certs.append(dict(revision=rev,label=label,cells=len(rows),scope=accepted))
    return early,certs


def run(name,parent,root):
    question,cfg,items=inputs(name)
    cohort=HELD.get(name,0)
    feed=ROOT/'POMIAR_R006/GTFS.zip'
    check(digest(feed.read_bytes())==SPEC['feed_sha256'],'source feed')
    calc,inventory=gtfs.oracle_for_next(feed,cohort) if cohort else gtfs.audit.read_source(feed)
    if cohort:
        prior=set()
        # The older competition cohorts are frozen in the R009 acceptance.
        legacy=ROOT/'POMIARY/RDZEN_R009/LINUX'
        for old in ('kontrast','inne_kursy','kontrast_nowy'):
            prior.update(v['trip'] for v in json.loads((legacy/(old+'.json')).read_text())['catalog'])
        check(not prior.intersection(x['trip'] for x in inventory['catalog']),'independent trips')
    arms={}
    for role,source in [('R009',parent),('R010',ROOT/'KOD')]:
        gtfs.cohort_code(source,root/('kod_'+role),cohort)
    for arm in ('R009','R010','INDEX'):
        code=root/('kod_'+('R009' if arm=='R009' else 'R010'))
        work=root/arm
        work.mkdir()
        (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
        job=dict(profile='gtfs_R006',question=question,feed=str(feed),folder=str(work/'PRIVATE'))
        with gtfs.workers(code,work,cfg['schema'],job):
            subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_client',
                            str(code),str(work),arm,name],check=True,stdout=subprocess.DEVNULL,timeout=1200)
        with patch.object(gtfs.audit,'requests',return_value=items):
            sem,_,_=gtfs.audit.audit(work,'INDEX' if arm=='INDEX' else 'P1',question,calc,inventory)
        early,certs=early_and_scope(work,sem,arm)
        ledger=gtfs.ledger(work,sem,items)
        arms[arm]=dict(verified=sem['verified'],wrong_initial=sum(e[1]=='INITIAL_Y1' for e in sem['wrong_effects']),
                       wrong_after=sum(e[1]=='YCHILD' for e in sem['wrong_effects']),wrong_effects=sem['wrong_effects'],
                       early_correct=sum(a==b for _,a,b,_,_ in early),early_wrong=sum(a!=b for _,a,b,_,_ in early),
                       early=early,origins=sem['origins'],wire=sem['wire'],target_modes=sem['target_modes'],
                       labels_sha256=sem['labels_digest'],final_mode=sem['final_mode'],certificates=certs,
                       repairs=ledger['repairs'],outcomes=[[r['id'],r['label'],r['status']] for r in sem['results']])
    check(len({a['labels_sha256'] for a in arms.values()})==1 and all(a['verified']==len(items) for a in arms.values()),
          'same complete client answers')
    check(arms['INDEX']['wrong_effects']==[],'direct index correctness')
    if name in ('jedno_pole','dwa_pola'):
        check(arms['R009']['wrong_after']==1 and arms['R010']['wrong_after']==0,'audited historical failure')
    if name=='jedno_pole':
        check(arms['R010']['repairs'][0]['reason']=='R010_RELATION_REQUIRES_TWO_FIELDS' and
              not arms['R010']['certificates'],'single-field repair refused')
    if name=='dwa_pola':
        check(all(c['scope']['representatives']==[[2,1]] for c in arms['R010']['certificates']) and
              len(arms['R010']['certificates'])==2,'actual same-trip scope')
    if name in gtfs.PROFILES:
        reference=json.loads((ROOT/'POMIARY/RDZEN_R009/LINUX'/(name+'.json')).read_text())['arms']['R009']
        check(arms['R009']['wrong_effects']==reference['wrong_effects'] and arms['R009']['origins']==reference['origins']
              and arms['R009']['labels_sha256']==reference['labels_digest'],'original R009 evidence')
    return dict(profile=name,question=question,rank_group=SPEC['unused_rank_groups'][cohort-3] if cohort else SPEC['base_ranks'],
                catalog=inventory['catalog'],requests=len(items),source=gtfs.FEED,arms=arms)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_client':
        client_run(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],sys.argv[5])
    else:
        parser=argparse.ArgumentParser()
        parser.add_argument('--profil',choices=PROFILES,required=True)
        parser.add_argument('--rodzic',type=Path,required=True)
        parser.add_argument('--wynik',type=Path,required=True)
        args=parser.parse_args()
        with tempfile.TemporaryDirectory(prefix='p1-r010-profil-') as td:
            result=run(args.profil,args.rodzic.resolve(),Path(td))
        gtfs.save(args.wynik,result)
        print(args.profil, [(k,a['verified'],a['wrong_initial'],a['wrong_after'],a['early_correct'],a['origins']['TARGET'])
                            for k,a in result['arms'].items()],flush=True)
