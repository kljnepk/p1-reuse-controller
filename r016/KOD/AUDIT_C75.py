"""Independent physical audit and paired non-grid behavior on every fresh world."""
import argparse, collections, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from PROTOCOL_C75 import challenge_check,location,read,write,sha,js,ck,VARIANTS
from AUDIT_C72 import audit_arm
from AUDIT_C73 import guard_audit
from AUDIT_C74 import behavior
from AUDIT_EVIDENCE_C74 import audit_grid

def audit(work,code):
    work=Path(work);code=Path(code);challenge,freeze=challenge_check(code)
    ck(read(work/'CHALLENGE_C75.json')==challenge,'WORK_INPUTS_BIND')
    rows=[];pairs=[];grids=[]
    for d in challenge['datasets']:
        ck(read(work/'FROZEN_INPUTS'/(d['id']+'.json'))==d['challenge'],'FROZEN_DATASET')
        for w in d['challenge']['worlds']:
            pair={};paths={};grid={}
            for variant in VARIANTS:
                path,arm,revision=location(work,d['id'],w['id'],variant)
                r=audit_arm(path,code,w,arm);rep=read(path/'RUN_C72.json')
                expected='CONTROLLER_'+revision+'.py'
                ck(rep['controller_entrypoint']==(expected if arm.startswith('P1') else 'BASELINE_C72.py') and
                    rep['current_controller_sha256']==sha((code/expected).read_bytes()) and
                    rep['guard_sha256']==sha((code/'GUARD_C73.py').read_bytes()) and rep['client_timeout_seconds']==180,
                    'ACTUAL_FROZEN_ENTRYPOINT')
                if arm.startswith('P1'):
                    guard_audit(path,code,rep['runs'])
                    if revision=='C74':
                        g=audit_grid(path,code,rep['runs']);grid[variant]=g
                        grids.append({'dataset':d['id'],'world':w['id'],'variant':variant,**g})
                r.update(dataset=d['id'],kind=w['kind'],variant=variant)
                rows.append(r);pair[variant]=r;paths[variant]=path
            old=pair['C73_P1'];new=pair['C74_P1']
            complete=all(r['status']=='COMPLETE' and r['completed']==r['requested'] for r in pair.values())
            same=behavior(paths['C73_P1'])==behavior(paths['C74_P1']) if complete else None
            if complete:
                ck(same,'NON_GRID_BEHAVIOR_DIFFERENCE_'+d['id']+'_'+w['id'])
                saved=grid['C74_P1']['reused_grid_observations'];contexts=grid['C74_P1']['context_checks']
                ck(old['target_origins']-new['target_origins']==saved,'PAIRED_PHYSICAL_REDUCTION')
                ck(new['all_http_calls']==old['all_http_calls']-3*saved+3*contexts,'PAIRED_ALL_HTTP_COSTS')
            else:saved=None
            pairs.append({'dataset':d['id'],'world':w['id'],'kind':w['kind'],'complete':complete,
                'same_non_grid_behavior':same,'c73_target':old['target_origins'],'c74_target':new['target_origins'],
                'saved_target':saved,'full_target':pair['FULL']['target_origins'],'exact_target':pair['EXACT']['target_origins']})
    totals={}
    keys=['requested','submitted','completed','wrong_returned_labels','initial_committed_effects','initial_wrong_effects',
        'later_committed_effects','later_wrong_effects','late_errors_detected','exact_hits','target_origins','all_http_calls',
        'failed_http_calls','total_wall_seconds','total_children_cpu_seconds']
    for v in VARIANTS:
        rr=[r for r in rows if r['variant']==v]
        modes=collections.Counter()
        for r in rr:modes.update(r['origin_modes']['TARGET'])
        totals[v]={k:sum(r[k] for r in rr) for k in keys}
        totals[v].update(complete_arms=sum(r['status']=='COMPLETE' for r in rr),target_modes=dict(sorted(modes.items())))
    complete=all(p['complete'] for p in pairs);correct=all(t['wrong_returned_labels']==0 for t in totals.values())
    saved=totals['C73_P1']['target_origins']-totals['C74_P1']['target_origins']
    result={'status':'PASS_C75_FRESH_INPUT_MEASUREMENT' if complete and correct else 'INCOMPLETE_OR_WRONG_FINAL_RESULTS_NOT_ACCEPTED',
        'host':read(location(work,'SEED_0','WORLD_0','C73_P1')[0]/'RUN_C72.json')['host'],
        'parent_files_preserved':len(freeze['parent_files_sha256']),'engine_changes':0,
        'seeds':3,'worlds':12,'arms':60,'complete_arms':sum(r['status']=='COMPLETE' for r in rows),
        'engine_execution_complete':complete,'all_final_labels_correct':correct,
        'paired_same_non_grid_behavior':sum(p['same_non_grid_behavior'] is True for p in pairs),
        'target_saved':saved,'reduction_fraction':saved/totals['C73_P1']['target_origins'],
        'cost_advantage_over_full':totals['C74_P1']['target_origins']<totals['FULL']['target_origins'],
        'cost_advantage_over_exact':totals['C74_P1']['target_origins']<totals['EXACT']['target_origins'],
        'totals':totals,'pairs':pairs,'rows':rows,'grid_audits':grids,
        'limits':['THREE_NEW_UNSCREENED_SEEDS_SAME_SYNTHETIC_GENERATOR',
            'NOT_EXTERNAL_PRIVATE_BENCHMARK_OR_REAL_WORKLOAD','NO_STATISTICAL_GENERALIZATION',
            'LABEL_BASELINES_DO_NOT_IMPLEMENT_DURABLE_P1_EFFECT_PROTOCOL',
            'ALL_SETUP_DIAGNOSIS_VALIDATION_MONITOR_POST_FALLBACK_COSTS_INCLUDED',
            'EMPIRICAL_INITIAL_AND_LATE_WRONG_EFFECTS_RETAINED',
            'TRUSTED_SERVICE_GENERATION_AND_PYTHON_GUARD_NOT_OS_ISOLATION',
            'SINGLE_HOST_SEQUENTIAL_TIMING_NOT_REPEATED_LATENCY_BENCHMARK',
            'NO_NEW_FAULT_INJECTION_ENGINE_UNCHANGED_PARENT_REAUDITED']}
    return result

def verify(work,code):
    r=audit(work,code);ck(read(Path(work)/'AUDIT_RESULT_C75.json')==r,'SAVED_SUMMARY_RECOMPUTATION');return r

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--verify-summary',action='store_true');a=p.parse_args()
    r=verify(a.work,a.code) if a.verify_summary else audit(a.work,a.code)
    if not a.verify_summary:write(Path(a.work)/'AUDIT_RESULT_C75.json',r)
    print(js({k:v for k,v in r.items() if k not in ('rows','pairs','grid_audits')}))
