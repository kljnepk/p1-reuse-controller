import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C71 import run as parent_audit
from AUDIT_C73 import guard_audit
from AUDIT_C72 import read,ck,sha

def run(work,code):
 work=Path(work);code=Path(code);parent=parent_audit(work,code);guards={}
 for name in ('LATE_EMPTY','SAME_LABEL_CONTEXT'):
  path=work/name;report=read(path/'RUN_REPORT_C71.json');ck(report['current_controller_sha256']==sha((code/'CONTROLLER_C73.py').read_bytes()),'73_CURRENT_LIFECYCLE_CONTROLLER');guards[name]=guard_audit(path,code,report['controller_runs'])
 result={'status':'PASS_C73_CURRENT_GUARD_LIFECYCLE','parent_invariants':parent,'current_guard_boots':guards,'real_sigkills':parent['real_sigkills'],'cancelled_actual_pending':parent['cancelled_actual_pending'],'retained_effects':parent['retained_effects'],'late_wrong_effects_detected':parent['late_wrong_effects_detected']};(work/'AUDIT_RESULT_LIFECYCLE_C73.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ('parent_invariants','current_guard_boots')},sort_keys=True))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
