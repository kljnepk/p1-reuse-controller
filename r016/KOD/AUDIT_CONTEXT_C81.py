import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_EVIDENCE_C74 import audit_grid
from AUDIT_C71 import ck,db,js,dg,sha
from AUDIT_OUTCOMES_C76 import audit_results

def audit(work,code):
 work=Path(work);code=Path(code);w=work/'VALIDATION_CONTEXT';r=json.loads((w/'RUN_CONTEXT_C74.json').read_text());g=audit_grid(w,code,r['controller_runs']);c=db(w/'MACHINE.sqlite');p=db(w/'LIVE_TARGET/PHYSICAL.sqlite')
 try:
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
  for e in events:ck(e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'74_CONTEXT_EVENT_CHAIN');prev=e['digest']
  faults=json.loads((w/'FAULT_EVIDENCE.json').read_text());ck(len(faults)==4 and all(f['returncode']==-9 and f['events_digest']==dg([list(e) for e in events[:f['events_count']]]) for f in faults),'74_CONTEXT_REAL_CRASH_PREFIX')
  ck(sum(f['where']=='REUSED_GRID_DURABLE' for f in faults)==1 and g['reused_grid_observations']==1,'74_ONE_REUSE_BEFORE_TRANSITION')
  ck([tuple(x)[1:] for x in p.execute('SELECT * FROM transitions')]==[(1,2)],'74_LIVE_TRANSITION')
  row=c.execute("SELECT * FROM l_repairs WHERE id='REPAIR:2'").fetchone();d=json.loads(row['data']);ck(row['stage']=='OFF_CONTEXT' and d['off_reason']=='VALIDATION_CONTEXT_CHANGED' and d['models'],'74_CONTEXT_NOT_EMPTY_H')
  refusal=[e for e in events if e['op']=='74_CONTEXT_REUSE_REFUSED'];ck(len(refusal)==1,'74_ONE_REFUSAL');b=json.loads(refusal[0]['payload']);ctx=c.execute('SELECT * FROM c74_context WHERE id=?',(b['context_id'],)).fetchone();ck(json.loads(ctx['body'])['TARGET']['version']==2 and ctx['event_seq']<refusal[0]['seq'] and b['h_sha']==dg(d['models']),'74_ACTUAL_CHANGED_GENERATION_CAUSE')
  ck(c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND revision=3").fetchone()[0]==0 and c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND status='ACTIVE'").fetchone()[0]==0,'74_NO_STALE_REPUBLICATION')
  ck(c.execute('SELECT count(*) FROM u_terminal').fetchone()[0]==0 and not any(e['op']=='71_TERMINAL_EMPTY' for e in events),'74_NO_FALSE_EMPTY_CLAIM')
  ck(p.execute('SELECT count(*) FROM effects').fetchone()[0]==c.execute('SELECT count(*) FROM receiver').fetchone()[0]==0,'74_NO_EFFECT_AFTER_INVALIDATION')
  q=c.execute("SELECT * FROM l_inbox WHERE id='after/context/fallback'").fetchone();result=json.loads(q['result']);paid=c.execute('SELECT * FROM paid WHERE id=?',(result['physical_id'],)).fetchone();rec=json.loads(paid['receipt'])['join_receipt'];remote=p.execute('SELECT receipt FROM origins WHERE id=?',(paid['id'],)).fetchone();ck(q['state']=='DONE' and result['mode']=='PHYSICAL_FALLBACK' and paid['coord']==q['coord'] and rec['phase']==2 and rec==json.loads(remote[0]),'74_REAL_POST_CHANGE_FALLBACK')
  ck(r['current_controller_sha256']==sha((code/'CONTROLLER_C81.py').read_bytes()) and r['real_sigkills']==4 and r['models_retained']==len(d['models']) and r['rev3_certificates']==0 and r['later_effects']==0,'74_CONTEXT_REPORT')
  outcomes=audit_results(w,code,r['controller_runs'])
  result={'status':'PASS_C77_PHYSICAL_CONTEXT_REFUSAL','real_sigkills':4,'models_retained':len(d['models']),'reused_before_change':1,'stale_certificates_issued':0,'post_change_physical_fallback':True,'outcome_counts':outcomes['counts']};(work/'AUDIT_RESULT_CONTEXT_C78.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');return result
 finally:c.close();p.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();print(js(audit(a.work,a.code)))
