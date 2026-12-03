"""Exercise a real, interrupted upgrade while signed R007B workers remain online."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from odtworz import canonical,rows,run_child,sha,transport_counts,require


def snapshot(work):
    db=work/'MACHINE.sqlite'
    source={t:rows(db,'SELECT body,digest FROM '+t+' WHERE id=1') for t in ('c70_binding','c71_binding','c77_binding')}
    history={t:rows(db,'SELECT * FROM '+t+' ORDER BY rowid') for t in ('c70_original','c70_initial','c76_results','paid','checkpoints','l_inbox')}
    history['effects']=rows(work/'INITIAL_DOWNSTREAM.sqlite','SELECT * FROM effects ORDER BY op_id')
    history['remote']=rows(work/'LIVE_TARGET/PHYSICAL.sqlite','SELECT * FROM effects ORDER BY id')
    return source,sha(canonical(history).encode()),rows(db,'SELECT * FROM events ORDER BY seq')


def cli(code,work,fault=None):
    args=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work)]
    return args+(['--fault',fault] if fault else [])


def run(root,active):
    sys.path.insert(0,str(root/'RDZEN_R007'))
    from common import workdir,workers,versions
    from overlay import materialize
    from protocol import point
    with tempfile.TemporaryDirectory(prefix='p1-e1-migration-') as tmp:
        b=Path(tmp)
        parent=versions(b)[0]['R007']
        candidate=b/'R008'
        materialize(active,candidate)
        work=b/'work'
        cfg,job=workdir(work,'all_stops')
        with workers(parent,work,cfg['schema'],job):
            run_child(root,parent,work,'client',[('training',point(9,3,14))])
            db=work/'MACHINE.sqlite'
            bindings,history,events=snapshot(work)
            start_http=transport_counts(work)
            fault='R008_E1_UPGRADE_BEFORE_COMMIT'
            with (work/'upgrade.log').open('w') as log:
                p=subprocess.Popen(cli(candidate,work,fault),stdout=log,stderr=subprocess.STDOUT)
                try:
                    deadline=time.monotonic()+45
                    marker=work/('FAULT_'+fault+'.json')
                    while not marker.exists():
                        require(p.poll() is None and time.monotonic()<deadline,'migration pause '+(work/'upgrade.log').read_text()[-800:])
                        time.sleep(.02)
                    require(json.loads(marker.read_text())['pid']==p.pid,'fault PID')
                    cut_bind,cut_history,cut_events=snapshot(work)
                    require(cut_bind==bindings and cut_history==history and cut_events==events,'uncommitted binding leaked')
                    p.send_signal(signal.SIGKILL)
                    require(p.wait(timeout=10)==-signal.SIGKILL,'actual fault')
                finally:
                    if p.poll() is None:
                        p.kill();p.wait()
            require(snapshot(work)==(bindings,history,events),'rollback after SIGKILL')
            # Rehashed alteration of a different dependency must fail without a partial migration.
            table='c77_binding'
            row=bindings[table][0]
            forged=json.loads(row['body']);forged['RUNTIME_C71.py']='0'*64
            with closing(sqlite3.connect(db)) as c,c:
                c.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',(canonical(forged),sha(canonical(forged).encode())))
            bad=subprocess.run(cli(candidate,work),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=50)
            require(bad.returncode!=0 and 'R008_PRIOR_BINDING_c77_binding' in bad.stdout,'unrelated change was not refused')
            bbad,hbad,ebad=snapshot(work)
            require(bbad['c70_binding']==bindings['c70_binding'] and bbad['c71_binding']==bindings['c71_binding'] and hbad==history and ebad==events,'failed upgrade mutated data')
            with closing(sqlite3.connect(db)) as c,c:
                c.execute('UPDATE c77_binding SET body=?,digest=? WHERE id=1',(row['body'],row['digest']))
            for _ in range(2):
                z=subprocess.run(cli(candidate,work),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=90)
                require(z.returncode==0,z.stdout[-1600:])
            after,newhistory,all_events=snapshot(work)
            require(newhistory==history and all_events[:len(events)]==events and all(after[t]!=bindings[t] for t in bindings),'immutable observations and ordered event prefix')
            require(len([e for e in all_events if e['op']=='R008_VERIFIED_SOURCE_UPGRADE'])==1 and
                    transport_counts(work)==start_http,'upgrade only once with no worker calls')
            remaining=[('next',point(10,5,12))]
            # Existing durable client sink is external. Continue through the normal inbox on the same machine ledger.
            q=remaining[0][1]
            with closing(sqlite3.connect(db)) as c,c:
                c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",('next',canonical(q)))
            z=subprocess.run(cli(candidate,work),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=180)
            require(z.returncode==0,z.stdout[-1700:])
            out=json.loads(rows(db,"SELECT body FROM c76_results WHERE request_id='next'")[0]['body'])
            require(out['status']=='EFFECT_CONTRADICTED' and out['verified_label']=='DENY' and out['effects'][0]['historical_label']=='ALLOW','resume work after upgrade')
        return dict(rollback_after_sigkill=True,uncommitted_invisible=True,rehashed_other_change_refused=True,unaffected_records_preserved=True,
                    upgraded_binding_tables=sorted(bindings),upgrade_events=1,preexisting_event_prefix_preserved=True,worker_calls_for_upgrade=0,
                    continued_verified_label=out['verified_label'])
