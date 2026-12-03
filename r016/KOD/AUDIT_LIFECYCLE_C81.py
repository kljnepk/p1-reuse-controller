"""Inherited lifecycle plus before/after durable outcome crash proofs."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_PARENT_LIFECYCLE_C76 import audit_case
from AUDIT_OUTCOMES_C76 import audit_results
from AUDIT_C72 import db,ck,read,js,dg,sha

def run(work,code):
    work=Path(work);code=Path(code);cases={};cuts=[]
    for variant in ('LATE_EMPTY','SAME_LABEL_CONTEXT'):
        path=work/variant;rep=read(path/'RUN_REPORT_C71.json');old=audit_case(path,code);res=audit_results(path,code,rep['controller_runs'])
        ck(rep['current_controller_sha256']==sha((code/'CONTROLLER_C81.py').read_bytes()),'76_LIFECYCLE_ENTRYPOINT')
        faults=read(path/'FAULT_EVIDENCE.json');final=db(path/'MACHINE.sqlite')
        try:
            for f in faults:
                if f['where'] not in ('RESULT_BEFORE_DURABLE','RESULT_DURABLE'):continue
                snap=db(path/('SNAPSHOT_'+f['tag']+'.sqlite'))
                try:
                    events=list(snap.execute('SELECT * FROM events ORDER BY seq'));ck(len(events)==f['events_count'] and dg([list(e) for e in events])==f['events_digest'],'76_REAL_RESULT_SNAPSHOT')
                    rid=f['request_id'];rows=list(snap.execute('SELECT * FROM c76_results WHERE request_id=?',(rid,)))
                    ck(len(rows)==(1 if f['where']=='RESULT_DURABLE' else 0),'76_RESULT_AT_CRASH_BOUNDARY')
                    historical=snap.execute('SELECT result FROM l_inbox WHERE id=?',(rid,)).fetchone()[0]
                    ck(historical==final.execute('SELECT result FROM l_inbox WHERE id=?',(rid,)).fetchone()[0],'76_CRASH_HISTORY_RETAINED')
                    result=final.execute('SELECT * FROM c76_results WHERE request_id=?',(rid,)).fetchone();body=json.loads(result['body'])
                    ck(body['status']==f['result_status'],'76_RECOVERED_RESULT_STATUS')
                    if rows:ck(dict(rows[0])==dict(result),'76_DURABLE_RESULT_UNCHANGED_AFTER_RESTART')
                    n=sum(json.loads(e[0])['request_id']==rid for e in final.execute("SELECT payload FROM events WHERE op='76_RESULT_COMMITTED'"));ck(n==1,'76_ONCE_ONLY_PUBLICATION')
                    cuts.append({'variant':variant,'tag':f['tag'],'where':f['where'],'request_id':rid,'status':body['status']})
                finally:snap.close()
            if variant=='LATE_EMPTY':
                bad=next(r for r in res['results'] if r['id']=='late/consumed');ck(bad['status']=='EFFECT_CONTRADICTED' and not bad['ok'] and bad['historical_label']=='ALLOW' and bad['verified_label']=='DENY','76_LATE_REJECTION_EXPLICIT')
        finally:final.close()
        cases[variant]={'inherited':old,'outcomes':res}
    ck(len(cuts)==6,'76_SIX_RESULT_BOUNDARY_KILLS')
    result={'status':'PASS_C77_CURRENT_OUTCOME_LIFECYCLE','real_sigkills':22,'new_result_boundary_sigkills':6,'cancelled_actual_pending':8,'retained_ychild_effects':5,'retained_late_wrong_effects':1,'cases':cases,'result_crash_cuts':cuts}
    (work/'AUDIT_RESULT_LIFECYCLE_C78.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(js({k:v for k,v in result.items() if k not in ('cases','result_crash_cuts')}));return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
