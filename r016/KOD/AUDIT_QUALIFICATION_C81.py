"""Current C81 binding, inherited regression, new recovery proofs, source freeze."""
import argparse
import json
import platform
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_CHECKPOINTS_C77 import db,read,sha,js,dg,ck
from AUDIT_RECOVERY_C81 import audit_case


def audit(work,code):
    work,code=Path(work),Path(code)
    freeze=read(code/'SOURCE_FREEZE_C81.json')
    ck(freeze['parent_zip_sha256']=='d77ea69d81526f91957b296a3d03c8933cd5b8bbbffa27a934d2b02514f1a0fc' and len(freeze['parent_files_sha256'])==617,'81_PARENT_NATIVE_IDENTITY')
    for name,pin in {**freeze['parent_files_sha256'],**freeze['new_files_sha256']}.items():
        ck(sha((code/name).read_bytes())==pin,'81_SOURCE_FREEZE_'+name)
    inherited=read(work/'AUDIT_RESULT_C81_REGRESSION.json')
    ck(inherited['status']=='PASS_C81_INHERITED_26_SCENARIO_REGRESSION' and inherited['current_scenarios']==26 and inherited['real_sigkills']==42,'81_INHERITED_SCOPE')
    binding={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C81.py','RUNTIME_C81.py','OUTCOMES_C81.py','CONTROLLER_C78.py','INIT_C78.py','SERVICE_C71.py')}
    for row in inherited['rows']:
        with db(work/row['path']/'MACHINE.sqlite') as c:
            b=c.execute('SELECT * FROM c81_binding').fetchall()
            ck(len(b)==1 and b[0]['body']==js(binding) and b[0]['digest']==dg(binding),'81_REGRESSION_ACTUALLY_CURRENT_CODE')
            current={r['pid']:r for r in c.execute('SELECT * FROM c81_boots')}
            previous={r['pid']:r for r in c.execute('SELECT * FROM c78_boots')}
            ck(set(current)==set(previous) and len(current)==row['boots'],'81_SAME_PROCESS_SET')
            ck(all(r['source_sha']==binding['CONTROLLER_C81.py'] and r['state']==previous[pid]['state'] for pid,r in current.items()),'81_CURRENT_PROCESS_SOURCE')
    recoveries=[audit_case(work/'RECOVERY'/mode,code) for mode in ('CONSENSUS','ACTIVE')]
    negative=read(work/'RECOVERY/NEGATIVES_RECOVERY_C81.json');gates=read(work/'RECOVERY/SELFTEST_RECOVERY_C81.json')
    ck(negative['status']=='PASS_C81_RECOVERY_EVIDENCE_FALSIFICATIONS' and negative['count']==10 and all(c['rejected'] for c in negative['cases']),'81_NEW_NEGATIVES')
    ck(gates['status']=='PASS_C81_OFFLINE_RUNTIME_GATES' and gates['count']==13 and gates['network_calls']==0,'81_NEW_RUNTIME_GATES')
    result={'status':'PASS_C81_THREE_RECOVERY_FIXES_AND_UNCHANGED_C78_REGRESSION','host':platform.system(),
            'parent_sources_preserved':617,'current_production_sha256':freeze['current_production_sha256'],
            'inherited_scenarios':26,'new_recovery_scenarios':2,'defect_mode_pairs':6,
            'real_sigkills':72,'new_recovery_sigkills':30,'real_monitor_timeouts':2,
            'falsifications':69,'runtime_gates':43,
            'regression_verified_labels':inherited['consensus_regression_counts']['verified_labels_correct'],
            'regression_wrong_effects_retained':14,
            'regression_physical_history':inherited['consensus_physical_history_unchanged'],
            'recovery':recoveries,'learning_policy_changes':0,'monitoring_frequency_changes':0,
            'cost_or_capability_advantage_claimed':False,'all_possible_failure_boundaries_covered':False,
            'limits':['KNOWN_SYNTHETIC_SINGLE_HOST_TRUSTED_SERVICE_PROFILE','NO_PREVENTION_OF_HISTORICAL_EFFECT_ERRORS',
                      'NO_GENERALIZATION_OR_COST_ADVANTAGE_CLAIM','NEW_WORKSPACE_NO_IN_PLACE_MIGRATION',
                      'UNCLASSIFIED_OR_UNCERTAIN_COMMIT_FAILURE_STAYS_UNRESOLVED','NOT_EXHAUSTIVE_CRASH_COVERAGE']}
    ck(sum(r['real_sigkills'] for r in recoveries)==30 and sum(r['real_monitor_timeouts'] for r in recoveries)==2,'81_NEW_FAULT_COUNTS')
    ck(inherited['falsifications']+negative['count']==result['falsifications'] and inherited['runtime_gates']+gates['count']==result['runtime_gates'],'81_TOTAL_CHECK_COUNTS')
    (work/'AUDIT_RESULT_C81.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(js(result));return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True)
    a=p.parse_args();audit(a.work,a.code)
