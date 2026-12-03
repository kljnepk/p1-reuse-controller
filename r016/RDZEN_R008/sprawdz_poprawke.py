"""Exercise both initial labels in a fresh copy of the real R007B runtime."""
import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from odtworz import canonical,initial_use,rows,run_child,saved,sha,transport_counts,verify_release,require


def resume(code,work):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    with_ids=rows(work/'client.sqlite','SELECT id,body FROM delivered ORDER BY rowid')
    c=Controller(str(code),str(work))
    try:
        c.init()
        c.drain()
        for v in with_ids:
            answer=json.loads(v['body'])
            result=c.result(v['id'])
            require((result['verified_label'],result['status'])==(answer['label'],answer['status']),'restart changed answer')
    finally:
        c.close()


def after_restart(code,work):
    before=transport_counts(work)
    db=work/'MACHINE.sqlite'
    local=work/'INITIAL_DOWNSTREAM.sqlite'
    def state():
        return (rows(db,'SELECT request_id,body,digest,event_seq FROM c76_results ORDER BY request_id'),
                rows(local,'SELECT op_id,committed_sha FROM effects ORDER BY op_id'),
                rows(db,"SELECT seq,payload FROM events WHERE op='76_RESULT_COMMITTED' ORDER BY seq"))
    old=state()
    result=subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'_resume',str(code),str(work)],
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=600)
    require(result.returncode==0,result.stdout[-2600:])
    require(before==transport_counts(work) and state()==old,'restart duplicated or changed effects/results')


def run(root,active):
    verify_release(root)
    sys.path.insert(0,str(root/'RDZEN_R007'))
    from common import versions,parent_result,OLD_HARNESS,workdir,workers,QUESTIONS
    from protocol import point,requests
    import audit
    parent=parent_result()
    oracle,inventory=audit.read_source(OLD_HARNESS/'GTFS.zip')
    require(inventory==parent['inventory'],'independent source inventory')
    report={}
    sums=json.loads((HERE/'sumy.json').read_text())
    with tempfile.TemporaryDirectory(prefix='p1-e1-test-') as td:
        base=Path(td)
        from overlay import materialize
        code=base/'R008'
        materialize(active,code)
        for name,h in sums.items():
            prior=root/'KOD'/name
            old=sha(prior.read_bytes()) if prior.is_file() else None
            require(old==h['previous'] and sha((code/name).read_bytes())==h['candidate'],'actual tested core files')
        for question in QUESTIONS:
            by_case={}
            for case in ('positive_regression','negative_source','match_and_outside'):
                work=base/(question+'_'+case)
                cfg,job=workdir(work,question)
                plan=requests()
                if case=='negative_source':
                    cfg['e1']=point(10,5,12)
                    plan=[('training',point(8,3,14))]+plan[1:]
                elif case=='match_and_outside':
                    cfg['e1']=point(10,5,12)
                    plan=[('training',point(10,4,12)),('outside',point(8,3,14,present=0)),('second',point(8,3,14))]
                (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg))
                with workers(code,work,cfg['schema'],job):
                    if case=='positive_regression':
                        done=subprocess.run([sys.executable,'-I','-B','-S',str(OLD_HARNESS/'client.py'),str(code),str(work),'P1',question],
                                            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=900)
                        require(done.returncode==0,done.stdout[-2300:])
                    else:
                        run_child(root,code,work,'client',plan)
                    after_restart(code,work)
                with patch.object(audit,'requests',return_value=plan):
                    sem,_,trace=audit.audit(work,'P1',question,oracle,inventory)
                entry={k:sem[k] for k in ('verified','early_after_training','wrong_effects','final_mode','repairs','origins')}
                entry['first']=initial_use(work,'training',question,oracle)
                entry['restart_same_results_no_new_http']=True
                source_for_model=sem['final_families'][0]['models'][0].get('source_label','ALLOW')
                require(source_for_model==oracle(question,cfg['e1'])[0],'root class agrees with observed source')
                if case=='positive_regression':
                    require(sem==parent['questions'][question]['semantics']['P1'] and
                            trace==parent['questions'][question]['traces']['P1'],'complete canonical legacy history changed')
                    entry['same_whole_trace_as_imac_R006']=True
                elif case=='negative_source':
                    require(entry['first']['source_label']=='DENY' and entry['first']['local_effect']['status']=='DECLINED'
                            and entry['first']['final_label']=='ALLOW' and entry['first']['stage']=='REPAIR_STARTED','negative source was not actually used')
                    require(sem['wrong_effects']==[['training','INITIAL_Y1','DENY','ALLOW']],'later wrong effect on this sample')
                    require(sem['target_modes']['DELTA_SUBSET']==7,'all genuine substitution probes')
                else:
                    require(entry['first']['stage']=='MATCHED' and entry['first']['used']=='DENY','matching negative')
                    by_id={v['id']:v for v in sem['results']}
                    require(by_id['outside']['effects']==[] and by_id['outside']['status']=='PHYSICAL_RESULT' and
                            not rows(work/'MACHINE.sqlite','SELECT id FROM c70_initial WHERE id=?',('outside',)),'outside G1 must read')
                    entry['outside_g1_status']=by_id['outside']['status']
                    entry['second']=initial_use(work,'second',question,oracle)
                    require(entry['second']['stage']=='REPAIR_STARTED' and entry['second']['final_label']=='ALLOW','second mismatch')
                by_case[case]=entry
                print('Poprawka',question,case,sem['verified'],sem['wrong_effects'],flush=True)
            report[question]=by_case
    return dict(host=platform.system(),python=platform.python_version(),parent='P1_RDZEN_R007B',sources=sums,profiles=report,
                scope='TWO_BINARY_LABELS_FRESH_DATABASES_AND_RESTART')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='_resume':
        resume(Path(sys.argv[2]),Path(sys.argv[3]))
    else:
        p=argparse.ArgumentParser(description=__doc__)
        p.add_argument('--wydanie',type=Path,default=Path.home()/'implementacja_p1/dla_programisty/wydania/P1_RDZEN_R007B')
        p.add_argument('--wynik',type=Path,default=Path('P1_POPRAWKA_E1.json'))
        args=p.parse_args()
        saved(args.wynik,run(args.wydanie.resolve(),HERE.parent/'KOD'))
        print('POPRAWKA_PRZETESTOWANA='+str(args.wynik.absolute()))
