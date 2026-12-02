"""Current C76 result contract plus unchanged physical and causal C74 behavior."""
import argparse,collections,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RUN_C76 import check
from PROTOCOL_C75 import read,write,js,sha,ck
from AUDIT_C72 import audit_arm
from AUDIT_C73 import projection
from AUDIT_EVIDENCE_C74 import audit_grid
from AUDIT_OUTCOMES_C76 import audit_results

def audit(work,code):
    work=Path(work);code=Path(code);challenge,freeze=check(code);ref=read(code/'EXPECTED_C75_C76.json')
    ck(ref['parent_zip_sha256']==freeze['parent_zip_sha256'] and ref['challenge_sha256']==freeze['challenge_c75_sha256'],'76_REFERENCE_BIND')
    ck(read(work/'CHALLENGE_C75.json')==challenge,'76_INPUT_BIND')
    rows=[];outcomes=[];totals=collections.Counter();cost=collections.Counter()
    for dataset in challenge['datasets']:
        ck(read(work/'INPUTS'/(dataset['id']+'.json'))==dataset['challenge'],'76_EXACT_DATASET')
        for world in dataset['challenge']['worlds']:
            path=work/dataset['id']/world['id']/'P1';key=dataset['id']+'/'+world['id'];rep=read(path/'RUN_C72.json')
            row=audit_arm(path,code,world,'P1');ck(row['status']=='COMPLETE' and row['completed']==24 and rep['client_timeout_seconds']==180,'76_COMPLETE_24')
            ck(rep['controller_entrypoint']=='CONTROLLER_C76.py' and rep['current_controller_sha256']==freeze['current_production_sha256']['CONTROLLER_C76.py'],'76_ENTRYPOINT')
            ck(projection(path)==ref['worlds'][key]['projection'],'76_SAME_PHYSICAL_AND_CAUSAL_HISTORY_'+key)
            for field in ('target_origins','all_http_calls','initial_wrong_effects','later_wrong_effects','wrong_returned_labels'):
                ck(row[field]==ref['worlds'][key]['counts'][field],'76_SAME_'+field);cost[field]+=row[field]
            grid=audit_grid(path,code,rep['runs']);result=audit_results(path,code,rep['runs'],True)
            totals.update(result['counts']);row['dataset']=dataset['id'];row['grid_audit']=grid;rows.append(row);outcomes.append({'dataset':dataset['id'],'world':world['id'],**result})
    ck(totals['results']==totals['verified_labels_correct']==288 and totals['initial_contradictions']==12 and totals['late_contradictions']==2 and totals['EFFECT_CONTRADICTED']==14 and totals['historical_wrong_final_labels']==2,'76_FULL_SCOPE_WITHOUT_ERASING_ERRORS')
    return {'status':'PASS_C76_EXPLICIT_VERIFIED_OUTCOMES_HISTORY_RETAINED','host':read(work/'SEED_0/WORLD_0/P1/RUN_C72.json')['host'],
        'worlds':12,'complete_arms':12,'requests':288,'parent_files_preserved':553,'same_physical_and_causal_history_pairs':12,
        'counts':dict(totals),'physical_cost_and_historical_errors':dict(cost),'original_c75_correctness_gate_passed':False,
        'effect_errors_prevented':0,'effects_compensated':0,'physical_query_reduction_vs_c74':0,
        'rows':rows,'outcomes':outcomes,'limits':['OUTPUT_CONTRACT_CORRECTION_NOT_PREVENTION_OF_WRONG_EFFECTS',
        'C75_HISTORICAL_FINAL_LABEL_ERRORS_REMAIN_RECORDED','INITIAL_ERRORS_INCLUDED_IN_EXPLICIT_FAILURES',
        'SAME_SYNTHETIC_INPUTS_USED_FOR_REPAIR_NOT_NEW_HELDOUT','NO_COST_ADVANTAGE_OR_REAL_WORKLOAD_CLAIM',
        'PYTHON_GUARD_TRUSTED_SERVICES_SINGLE_HOST','NO_AUTOMATIC_COMPENSATION_OR_HISTORY_REWRITE']}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--verify-summary',action='store_true');a=p.parse_args();r=audit(a.work,a.code);out=Path(a.work)/'AUDIT_RESULT_C76.json'
    if a.verify_summary:ck(read(out)==r,'76_SAVED_SUMMARY')
    else:write(out,r)
    print(js({k:v for k,v in r.items() if k not in ('rows','outcomes')}))
