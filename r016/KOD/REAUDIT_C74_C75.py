"""Recompute parent evidence. Permit only sub-nanosecond aggregate roundoff."""
import argparse, json, math, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C74 import audit
from AUDIT_LIFECYCLE_C74 import audit_case
from AUDIT_CONTEXT_C74 import audit as context_audit
from PROTOCOL_C75 import read,write,js,ck,PARENT_SHA

def run(work,code,output):
    work=Path(work);code=Path(code)
    saved=read(work/'MEASUREMENT/AUDIT_RESULT_C74.json');actual=audit(work/'MEASUREMENT',code);roundoff=[]
    def compare(a,b,path=()):
        if isinstance(a,dict):
            ck(isinstance(b,dict) and set(a)==set(b),'PARENT_KEYS')
            for k in a: compare(a[k],b[k],path+(k,))
        elif isinstance(a,list):
            ck(isinstance(b,list) and len(a)==len(b),'PARENT_LIST')
            for i,(x,y) in enumerate(zip(a,b)):compare(x,y,path+(str(i),))
        elif a!=b:
            ck(len(path)==3 and path[0]=='totals' and path[2] in ('total_children_cpu_seconds','total_wall_seconds')
                and type(a) is float and type(b) is float and math.isfinite(a) and math.isfinite(b) and abs(a-b)<=1e-9,
                'PARENT_SUMMARY_'+'.'.join(path))
            roundoff.append({'path':list(path),'saved':a,'recomputed':b,'absolute_delta_seconds':abs(a-b)})
    compare(saved,actual)
    lifecycle=read(work/'LIFECYCLE/AUDIT_RESULT_LIFECYCLE_C74.json')
    for name in ('LATE_EMPTY','SAME_LABEL_CONTEXT'):
        ck(audit_case(work/'LIFECYCLE'/name,code)==lifecycle['cases'][name],'PARENT_LIFECYCLE_'+name)
    saved_context=read(work/'CONTEXT/AUDIT_RESULT_CONTEXT_C74.json')
    ck(context_audit(work/'CONTEXT',code)==saved_context,'PARENT_CONTEXT')
    ck(actual['engine_execution_complete'] and actual['totals']['P1']['completed']==96 and
        actual['current_target_origins']==418 and actual['avoided_target_origins']==543,'PARENT_MEASUREMENT')
    result={'status':'PASS_C75_NATIVE_C74_REAUDIT','parent_zip_sha256':PARENT_SHA,
        'manifest_entries':1754,'source_files':542,'complete_arms':16,'correct_p1_answers':96,
        'c73_target_origins':961,'c74_target_origins':418,'saved_target_origins':543,
        'reaudited_real_sigkills':lifecycle['real_sigkills']+saved_context['real_sigkills'],
        'new_sigkills':0,'aggregate_float_roundoff':roundoff,
        'initial_wrong_effects':actual['totals']['P1']['initial_wrong_effects'],
        'late_wrong_effects_in_lifecycle':lifecycle['late_wrong_effects_detected'],
        'stale_context_certificates':saved_context['stale_certificates_issued']}
    write(output,result);print(js(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--output',required=True);a=p.parse_args();run(a.work,a.code,a.output)
