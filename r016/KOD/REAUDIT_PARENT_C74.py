"""Cross-Python re-audit: exact evidence, <=1 ns aggregate timing roundoff only."""
import argparse,json,math,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C73 import audit
from AUDIT_C72 import ck,js

def run(work,code):
 work=Path(work);saved=json.loads((work/'AUDIT_RESULT_C73.json').read_text());actual=audit(work,code);roundoff=[]
 def compare(a,b,path=()):
  if isinstance(a,dict):
   ck(isinstance(b,dict) and set(a)==set(b),'74_PARENT_KEYS')
   for k in a:compare(a[k],b[k],path+(k,))
  elif isinstance(a,list):
   ck(isinstance(b,list) and len(a)==len(b),'74_PARENT_LIST')
   for i,(x,y) in enumerate(zip(a,b)):compare(x,y,path+(str(i),))
  elif a!=b:
   ck(len(path)==3 and path[0]=='totals' and path[2] in ('total_children_cpu_seconds','total_wall_seconds') and type(a) is float and type(b) is float and math.isfinite(a) and math.isfinite(b) and abs(a-b)<=1e-9,'74_PARENT_SUMMARY_'+'.'.join(path))
   roundoff.append({'path':list(path),'saved':a,'recomputed':b,'absolute_delta_seconds':abs(a-b)})
 compare(saved,actual);ck(actual['engine_execution_complete'] and actual['totals']['P1']['completed']==96 and actual['totals']['P1']['target_origins']==961,'74_PARENT_COMPLETE_961')
 r={'status':'PASS_C74_NATIVE_C73_REAUDIT','complete_arms':16,'parent_target_origins':961,'aggregate_float_roundoff':roundoff};print(js(r));return r
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
