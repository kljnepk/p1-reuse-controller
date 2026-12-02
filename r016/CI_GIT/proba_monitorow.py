"""Controlled comparison. The test-only controller is never selected by the CI client."""
from contextlib import closing
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run_ci as ci
from git_stages import must, git, read, encode


def experimental_step(code,work):
    must((work/'PROBA_POMINIECIA').read_bytes()==b'OUTSIDE_CERTIFICATE\n','requires an explicit experimental work directory')
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    from KERNEL_C6D import event,txn
    from RUNTIME_C6L import get

    class ControlWithoutOutsideCanary(Controller):
        def _fresh_monitor(self,row):
            rev=get(self.c,'revision')
            available=self.c.execute("select box from certificates where domain='JOINT' and revision=? and status='ACTIVE'",(rev,))
            found=any(self.j.contains(json.loads(row['coord']),json.loads(r[0])) for r in available)
            opened=self.c.execute("select 1 from c81_monitors where request_id=? and state='OPEN'",(row['id'],)).fetchone()
            if rev<=1 or found or opened:
                return super()._fresh_monitor(row)
            def fallback():
                self.c.execute("update l_inbox set state='FALLBACK' where id=? and state='NEW'",(row['id'],))
                event(self.c,'JOINT','TEST_GUARD_SKIPPED',{'request':row['id'],'reason':'OUTSIDE_CERTIFICATE'})
            txn(self.c,fallback)
            return False

    app=ControlWithoutOutsideCanary(code,work)
    try:
        app.drain()
    finally:
        app.close()


class ComparisonController:
    def __init__(self,reference,skip):
        self.reference=reference
        self.skip=skip
        self.rpc=reference.rpc

    def run_controller(self,code,work,rid):
        if not self.skip:
            return self.reference.run_controller(code,work,rid)
        (work/'PROBA_POMINIECIA').write_bytes(b'OUTSIDE_CERTIFICATE\n')
        cmd=[sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'--eksperymentalny-krok',str(code),str(work)]
        log=work/'controller.log'
        with log.open('ab') as out:
            p=subprocess.run(cmd,stdout=out,stderr=subprocess.STDOUT,timeout=300)
        must(p.returncode==0,'experimental controller '+rid+' '+log.read_text()[-1400:])


def observations(arm):
    return [[x[k] for k in ('request','generation','git_label','head','version_name','decision','mode','internal_status')]
            for x in arm['outputs']]


def moved_tag_fixture(conf,path):
    mirror=path/'zmieniona-historia.git'
    git('clone','--quiet','--mirror',conf['bundle'],mirror)
    refs=dict(conf['refs'])
    refs['ci-2-0']=refs['ci-2-1']
    git('--git-dir',mirror,'update-ref','refs/heads/ci-2-0',refs['ci-2-0'])
    bundle=path/'zmieniona-historia.bundle'
    git('--git-dir',mirror,'bundle','create',bundle,'--branches','--tags')
    return {**conf,'refs':refs,'bundle':str(bundle),'bundle_sha256':sha256(bundle.read_bytes()).hexdigest()}


def interrupt_after_monitor(code,work,rid):
    marker=work/'FAULT_C81_MONITOR_PAID.json'
    command=[sys.executable,'-I','-B','-S',str(code/'CONTROLLER_C81.py'),'--code',str(code),'--work',str(work),
             '--fault','C81_MONITOR_PAID']
    with (work/'controller.log').open('ab') as log:
        p=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT)
        try:
            until=time.monotonic()+90
            while not marker.exists():
                must(p.poll() is None and time.monotonic()<until,'controller did not pause after real monitor')
                time.sleep(.035)
            pause=read(marker)
            must(pause['pid']==p.pid and pause['paid_id']==rid+':MON:1:PAID','paused at wrong monitor')
            p.kill()
            must(p.wait(timeout=15)==-9,'expected SIGKILL in disposable test')
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=15)
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c:
        plan=c.execute("select state from c81_monitors where request_id=?",(rid,)).fetchone()
        stored=c.execute("select receipt_sha from paid where id=?",(pause['paid_id'],)).fetchone()
        must(plan==('OPEN',) and stored and not c.execute('select 1 from c76_results where request_id=?',(rid,)).fetchone(),
             'interrupted monitor boundary')
        return stored[0]


def contrast(code,work,runner,conf):
    work.mkdir()
    contract=ci.contract()
    ci.save(work/'PUBLIC_CONTRACT.json',contract)
    job={**conf,'objects':str(work/'PRIVATE'/'artifacts'),'stage_cache':True,'checkout_cache':True}
    state=[]
    recovery=None
    calls=[('q1-001',1,ci.coord(1,1)),('q1-002',1,ci.coord(4,0,12)),
           ('outside',2,ci.coord(4,1,12)),('next',2,ci.coord(2,0,12))]
    with ci.workers(code,work,contract['schema'],job) as (ready,tokens):
        runner.run_controller(code,work,'init')
        for rid,version,q in calls:
            if rid=='outside':
                must(runner.rpc(ready['TARGET'],'/advance',{'token':tokens['TARGET']})=={'old':1,'new':2},'change generation')
            with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c,c:
                c.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,encode(q)))
            pinned=interrupt_after_monitor(code,work,rid) if rid=='q1-002' and not runner.skip else None
            runner.run_controller(code,work,rid)
            result=ci.publish(work,rid,q,version)
            must(result and result['head']==conf['refs']['ci-%d-%d'%(version,q['source']['revision'])],'actual release identity')
            with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c:
                certs=c.execute("select count(*) from certificates where domain='JOINT' and status='ACTIVE'").fetchone()[0]
                state.append({'request':rid,'git':result['git_label'],'client':result['decision'],'active_certificates':certs})
                if pinned:
                    plans=c.execute('select ticket,state from c81_monitors where request_id=?',(rid,)).fetchall()
                    ack=c.execute("select count(*) from l_outbox where request_id=? and state='ACKED'",(rid,)).fetchone()[0]
                    monitor=c.execute('select receipt_sha,state from blind_monitor where ticket=?',(rid+':MON:1',)).fetchone()
                    origins=ci.sqlrows(work/'LIVE_TARGET'/'PHYSICAL.sqlite','select receipt from origins')
                    actual=[json.loads(r[0]) for r in origins if json.loads(r[0])['id']==rid+':MON:1:PAID']
                    must(plans==[(rid+':MON:1','COMPLETE')] and monitor==(pinned,'PASS') and ack==1 and
                         len(actual)==1 and actual[0]['checkout_state']=='REUSED','duplicate monitor or downstream effect')
                    recovery={'signal':'SIGKILL','point':'C81_MONITOR_PAID','same_receipt':True,
                              'monitor_plans':len(plans),'target_monitor_origins':len(actual),'child_acknowledgements':ack}
        with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c:
            mismatches=[(ticket,expected,actual) for ticket,expected,actual in c.execute(
                "select ticket,expected,actual from blind_monitor where state='QUARANTINED' and expected<>actual and reason='CONTROLLER_CHOSEN_MONITOR' order by rowid")]
            skipped=[json.loads(x[0])['request'] for x in c.execute("select payload from events where op='TEST_GUARD_SKIPPED' order by seq")]
        phys=ci.sqlrows(work/'LIVE_TARGET'/'PHYSICAL.sqlite',"select receipt from origins order by seq")
        evidence=[json.loads(r[0]) for r in phys]
        guard=[{'ticket':r['id'],'coord':r['coord'],'gen':r['version'],'label':r['label'],'git_rc':r['git_rc']}
               for r in evidence if r['mode']=='GUARD_CANARY' and r['version']==2]
        must(len(guard)==1 and guard[0]['coord']==ci.coord(1,0) and guard[0]['git_rc']==128
             and guard[0]['label']=='DENY','real Git failure at sentinel')
        must(state[2]['git']==state[3]['git']=='ALLOW' and state[2]['client']==state[3]['client']=='RELEASE','physical client on changed generation')
    return {'states':state,'guard_mismatches':mismatches,'skipped':skipped,'physical_guard':guard,'recovery':recovery}


def measure(code,temp,reference,conf,normal):
    runner=ComparisonController(reference,True)
    alt=ci.run_arm(code,temp/'bez-osmiu',runner,conf,ci.inputs(),True,True)
    must(observations(alt)==observations(normal) and alt['wrong_internal_effects']==normal['wrong_internal_effects'],
         'different labels or effects in simple stream')
    db=temp/'bez-osmiu'/'MACHINE.sqlite'
    removed=[json.loads(p)['request'] for p, in ci.sqlrows(db,"select payload from events where op='TEST_GUARD_SKIPPED' order by seq")]
    actual=[r['id'] for r in normal['monitor_audit'] if r['category']=='OUTSIDE_CERTIFICATE']
    must(removed==actual and len(removed)==8,'which controls are omitted')
    changed=moved_tag_fixture(conf,temp)
    base=contrast(code,temp/'zmiana-pelny',ComparisonController(reference,False),changed)
    experiment=contrast(code,temp/'zmiana-pominiecie',runner,changed)
    must(base['guard_mismatches']==[('outside:MON:1','ALLOW','DENY')]
         and experiment['guard_mismatches']==[('next:MON:1','ALLOW','DENY')],'monitor detection ordering')
    must(base['states'][2]['active_certificates']==0 and experiment['states'][2]['active_certificates']==2
         and experiment['states'][3]['active_certificates']==0,'duration of obsolete authority')
    must(base['skipped']==[] and experiment['skipped']==['outside'],'counterfactual branch')
    return {'confirmed_imac_r001_stream':{'skipped':removed,'client_agreement':len(alt['outputs']),
                'guard_calls':alt['measured']['TARGET']['by_mode']['GUARD_CANARY'],'target_calls':alt['measured']['TARGET']['origins'],
                'wrong_internal_effects':alt['wrong_internal_effects'],'context_fences':alt['context_fences']},
            'other_git_history':{'original':base,'test_only_skip':experiment,
                                 'changed_ref':'ci-2-0','new_commit':changed['refs']['ci-2-0']}}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--eksperymentalny-krok',nargs=2,type=Path,required=True)
    a=p.parse_args()
    experimental_step(*(path.resolve() for path in a.eksperymentalny_krok))
