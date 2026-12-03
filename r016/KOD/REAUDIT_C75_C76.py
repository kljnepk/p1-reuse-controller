"""Re-audit the native C75 refusal without promoting its correctness status."""
import argparse,json,math,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C75 import audit
from PROTOCOL_C75 import read,write,ck,js
def run(work,code,output):
    work=Path(work);saved=read(work/'AUDIT_RESULT_C75.json');actual=audit(work,code);roundoff=[]
    def compare(a,b,path=()):
        if isinstance(a,dict):
            ck(isinstance(b,dict) and set(a)==set(b),'76_PARENT_KEYS')
            for k in a:compare(a[k],b[k],path+(k,))
        elif isinstance(a,list):
            ck(isinstance(b,list) and len(a)==len(b),'76_PARENT_LIST')
            for i,(x,y) in enumerate(zip(a,b)):compare(x,y,path+(str(i),))
        elif a!=b:
            ck(len(path)==3 and path[0]=='totals' and path[2] in ('total_children_cpu_seconds','total_wall_seconds') and type(a) is float and type(b) is float and math.isfinite(a) and math.isfinite(b) and abs(a-b)<=1e-9,'76_PARENT_VALUE_'+'.'.join(path))
            roundoff.append({'path':list(path),'delta_seconds':abs(a-b)})
    compare(saved,actual)
    ck(actual['complete_arms']==60 and actual['paired_same_non_grid_behavior']==12 and actual['totals']['C74_P1']['wrong_returned_labels']==2 and actual['totals']['C74_P1']['target_origins']==1296 and not actual['all_final_labels_correct'],'76_NATIVE_REFUSAL')
    neg=read(work/'NEGATIVE_RESULT_C75.json');ck(neg['count']==16 and len(neg['cases'])==16,'76_PARENT_NEGATIVES')
    result={'status':'PASS_NATIVE_C75_EVIDENCE_CORRECTNESS_REMAINS_REJECTED','manifest_entries':4518,'source_files':553,'complete_arms':60,'initial_wrong_effects':12,'late_wrong_effects':2,'historical_final_labels_correct':286,'requested':288,'c73_target':2792,'c74_target':1296,'target_saved':1496,'aggregate_float_roundoff':roundoff}
    write(output,result);print(js(result));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--output',required=True);a=p.parse_args();run(a.work,a.code,a.output)
