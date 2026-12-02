"""Read-only independent audit of real C81 recovery boundaries and outcomes."""
import argparse
import json
import sys
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from AUDIT_CHECKPOINTS_C77 import db, read, ck, js, dg, sha, audit_events, audit_paid, audit_original
from AUDIT_PHYSICAL_RECOVERY_C81 import audit_physical
from AUDIT_OUTCOMES_C81 import audit_results


def audit_case(work, code):
    work, code = Path(work), Path(code)
    report, contract = read(work / 'RUN_RECOVERY_C81.json'), read(work / 'PUBLIC_CONTRACT.json')
    with ExitStack() as stack:
        c = stack.enter_context(db(work / 'MACHINE.sqlite'))
        services = {role: stack.enter_context(db(work / ('LIVE_' + role) / 'PHYSICAL.sqlite')) for role in ('A', 'B', 'TARGET')}
        events, byop = audit_events(c)
        configs, ready, origins, wire, transitions = audit_physical(work, contract, services)
        paid, calls, paid_events = audit_paid(c, origins, byop)
        binding = {n: sha((code / n).read_bytes()) for n in ('CONTROLLER_C81.py', 'RUNTIME_C81.py', 'OUTCOMES_C81.py', 'CONTROLLER_C78.py', 'INIT_C78.py', 'SERVICE_C71.py')}
        bound = c.execute('SELECT * FROM c81_binding').fetchall()
        ck(len(bound) == 1 and bound[0]['body'] == js(binding) and bound[0]['digest'] == dg(binding), '81_FROZEN_CURRENT_BINDING')
        ck(report['controller_entrypoint'] == 'CONTROLLER_C81.py' and report['current_controller_sha256'] == binding['CONTROLLER_C81.py'], '81_ACTUAL_ENTRYPOINT')
        boots = {r['pid']: dict(r) for r in c.execute('SELECT * FROM c81_boots')}
        ck(set(boots) == {r['pid'] for r in report['controller_runs']}, '81_EVERY_ACTUAL_PROCESS')
        for r in report['controller_runs']:
            ck(boots[r['pid']]['source_sha'] == binding['CONTROLLER_C81.py'] and
               boots[r['pid']]['state'] == ('OPEN' if r['returncode'] == -9 else 'CLOSED'), '81_BOOT_STATE')
            ck(r['returncode'] in (0, -9) or (r['tag']=='MONITOR_TIMEOUT' and r['timeout_expected'] and 'TimeoutError' in (work/'MONITOR_TIMEOUT.log').read_text()), '81_CLASSIFIED_PROCESS_EXIT')
        original = json.loads(c.execute('SELECT body FROM c70_original').fetchone()[0])
        ck(original['coord'] == contract['e1'] and original['id'] == contract['source_id'], '81_ORIGINAL_RETAINED')
        first = c.execute("SELECT * FROM l_repairs WHERE id='REPAIR:1'").fetchone()
        data = json.loads(first['data'])
        subsets = list(c.execute('SELECT * FROM l_subsets'))
        ck(first['stage']=='DONE' and not data['remaining'] and len(subsets)==15, '81_REPAIR_COMPLETES')
        for row in subsets:
            ident = row['paid_id']
            ck(ident in paid and ident in origins['TARGET'] and data['evidence'].count(ident)==1 and paid[ident]['coord']==row['coord'], '81_ONE_SUBSET_OBSERVATION_AND_EVIDENCE')
        ck({r['paid_id'] for r in subsets} == {'REPAIR:1/SUBSET/'+str(n) for n in range(15)}, '81_STABLE_SUBSET_IDS')
        plans = list(c.execute("SELECT * FROM c81_monitors WHERE request_id='monitor/probe'"))
        ck(len(plans)==1 and plans[0]['state']=='COMPLETE', '81_SINGLE_RESUMED_MONITOR')
        plan = json.loads(plans[0]['body'])
        ck(plans[0]['digest']==dg(plan) and plan['ticket']=='monitor/probe:MON:1' and plan['attempt']==1 and plan['epoch']==ready['TARGET']['epoch'], '81_MONITOR_IDENTITY')
        monitor = c.execute('SELECT * FROM blind_monitor WHERE ticket=?', (plan['ticket'],)).fetchone()
        request = c.execute("SELECT * FROM l_inbox WHERE id='monitor/probe'").fetchone()
        ck(monitor['state']=='PASS' and monitor['physical_id']==plan['paid_id'] and request['attempt']==1 and request['state']=='DONE', '81_MONITOR_PROGRESS_NO_NEW_TICKET')
        ck(sum(r['id']==plan['paid_id'] for r in origins['TARGET'].values())==1, '81_REMOTE_ORIGIN_ONCE')
        outs = {r['id']: dict(r) for r in c.execute('SELECT * FROM l_outbox')}
        ck(outs['monitor/probe']['state']=='ACKED' and outs['stale/unsent']['state']=='DENIED', '81_SEPARATE_COMMIT_AND_REFUSAL')
        ck(set(r[0] for r in services['TARGET'].execute('SELECT id FROM effects'))=={'monitor/probe'}, '81_NO_STALE_OR_DUPLICATE_EFFECT')
        ck(set(r[0] for r in c.execute('SELECT id FROM receiver'))=={'monitor/probe'}, '81_NO_FAKE_ACK')
        ck(c.execute('SELECT count(*) FROM c81_refusals').fetchone()[0]==1, '81_ONE_REFUSAL')
        ck(c.execute("SELECT count(*) FROM l_inbox WHERE state!='DONE'").fetchone()[0]==0 and
           c.execute("SELECT count(*) FROM c81_monitors WHERE state!='COMPLETE'").fetchone()[0]==0, '81_NO_BLOCKED_REQUEST')
        results = audit_results(work, code)  # Different result vocabulary only for actual refusals.
        ck(results['counts']['results']==results['counts']['verified_labels_correct']==3 and
           results['counts']['EFFECT_CONTRADICTED']==results['counts']['initial_contradictions']==1, '81_HISTORY_AND_LABELS')
        faults = read(work / 'FAULT_EVIDENCE.json')
        ck(len(faults)==report['real_sigkills']==15 and all(f['returncode']==-9 for f in faults), '81_FIFTEEN_REAL_KILLS')
        for fault in faults:
            with db(work / ('SNAPSHOT_' + fault['tag'] + '.sqlite')) as snap:
                history, _ = audit_events(snap)
                ck(history==events[:len(history)], '81_CRASH_COMMITTED_EVENT_PREFIX')
                if 'UNCOMMITTED' not in fault['where']:
                    ck(len(history)==fault['events_count'] and dg([list(e.values()) for e in history])==fault['events_digest'], '81_COMMITTED_SNAPSHOT_BOUND')
                tag = fault['tag']
                if tag.startswith('SUBSET_'):
                    r = snap.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()
                    b = json.loads(r[0]); n = snap.execute('SELECT count(*) FROM l_subsets').fetchone()[0]
                    ck(n==int(tag=='SUBSET_AFTER') and len(b['remaining'])==15-n and
                       b['evidence'].count('REPAIR:1/SUBSET/0')==n, '81_SUBSET_ATOMIC_BOUNDARY')
                    ck(snap.execute("SELECT count(*) FROM paid WHERE id='REPAIR:1/SUBSET/0'").fetchone()[0]==1, '81_PAID_REUSED_AFTER_ROLLBACK')
                if tag in ('MONITOR_BEFORE','MONITOR_ARM_INSIDE'):
                    ck(snap.execute("SELECT attempt FROM l_inbox WHERE id='monitor/probe'").fetchone()[0]==0 and
                       not snap.execute("SELECT 1 FROM c81_monitors WHERE request_id='monitor/probe'").fetchone(), '81_ARM_AND_ATTEMPT_ATOMIC')
                if tag in ('MONITOR_ARMED','MONITOR_PAID','MONITOR_OBSERVED_INSIDE'):
                    m = snap.execute("SELECT state FROM blind_monitor WHERE ticket='monitor/probe:MON:1'").fetchone()
                    ck(m and m[0]=='AWAITING', '81_MONITOR_PENDING_BOUNDARY')
                if tag=='MONITOR_FINISHED':
                    ck(snap.execute("SELECT state FROM l_inbox WHERE id='monitor/probe'").fetchone()[0]=='READY' and
                       snap.execute("SELECT state FROM c81_monitors WHERE request_id='monitor/probe'").fetchone()[0]=='COMPLETE', '81_MONITOR_COMPLETE_AND_READY_ATOMIC')
                if tag.startswith('REFUSAL_'):
                    committed = tag=='REFUSAL_AFTER'
                    ck(snap.execute('SELECT count(*) FROM c81_refusals').fetchone()[0]==int(committed) and
                       snap.execute("SELECT state FROM l_outbox WHERE id='stale/unsent'").fetchone()[0]==('DENIED' if committed else 'SENDING') and
                       snap.execute("SELECT state FROM l_inbox WHERE id='stale/unsent'").fetchone()[0]==('FALLBACK' if committed else 'OUTBOX'), '81_ATOMIC_NO_EFFECT_REFUSAL')
                if tag.startswith('RESULT_'):
                    ck(snap.execute("SELECT count(*) FROM c76_results WHERE request_id='stale/unsent'").fetchone()[0]==int(tag=='RESULT_AFTER'), '81_DURABLE_REFUSAL_RESULT')
        with db(work/'SNAPSHOT_MONITOR_TIMEOUT.sqlite') as snap:
            ck(snap.execute("SELECT state FROM blind_monitor WHERE ticket='monitor/probe:MON:1'").fetchone()[0]=='AWAITING' and
               not snap.execute("SELECT 1 FROM paid WHERE id='monitor/probe:MON:1:PAID'").fetchone(), '81_TIMEOUT_REAL_UNRESOLVED_TICKET')
        tables = ('events','paid','l_subsets','l_repairs','family','certificates','l_inbox','l_outbox','receiver','c76_results','blind_monitor','c81_monitors','c81_refusals')
        view = {t:[list(r) for r in c.execute('SELECT * FROM '+t+' ORDER BY rowid')] for t in tables}
        ck(dg(view)==report['idempotent_view_sha256'], '81_TWO_RESTARTS_STABLE')
        return {'status':'PASS_C81_THREE_RECOVERY_FIXES','mode':contract['hypothesis_mode'], 'real_sigkills':15,
                'real_monitor_timeouts':1,'recovered_defects':['B01','B02','B03'],
                'verified_results':3,'retained_initial_wrong_effects':1,'new_wrong_effects':0,
                'committed_child_effects':1,'definite_no_effect_refusals':1,'duplicate_effects':0,
                'events':len(events),'target_origins':len(origins['TARGET']), 'host':report['host']}


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
    args=p.parse_args();r=audit_case(args.work,args.code)
    (Path(args.work)/'AUDIT_RECOVERY_C81.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print(js(r))
