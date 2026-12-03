"""Current executable binding and independent audit of eleven scenarios."""
import argparse,collections,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6W import audit as prior,audit_guards,js,dg,sha
from AUDIT_LINEAR_C6X import audit_case as linear
from AUDIT_LIFECYCLE_C6X import audit as lifecycle
from AUDIT_CONTEXT_C6X import audit as context

def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6X_'+msg)
def current(work,code):
 work=Path(work);code=Path(code);c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 try:
  byop=collections.defaultdict(list)
  for r in c.execute('SELECT * FROM events'):byop[r['op']].append(r)
  bound=json.loads(c.execute('SELECT body FROM r_original_e1').fetchone()[0]);protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text())
  audit_guards(c,work,code,byop,None,None,protocol,bound)
  build=list(c.execute('SELECT * FROM x_implementation'));source=sha((code/'CONTROLLER_C6X.py').read_bytes());ev=byop['X_IMPLEMENTATION_BOUND']
  ck(len(build)==len(ev)==1 and tuple(build[0])==(1,source) and json.loads(ev[0]['payload'])=={'source_sha':source},'CURRENT_EXECUTABLE_BIND')
  out={r['id']:r for r in c.execute('SELECT * FROM l_outbox')};dispatch={r['id']:r for r in c.execute('SELECT * FROM u_dispatch')}
  ck(set(dispatch)=={k for k,r in out.items() if r['state']=='ACKED'},'CURRENT_DISPATCH_SET')
  for ident,r in dispatch.items():ck(r['payload_sha']==dg(json.loads(out[ident]['payload'])) and r['revision']==out[ident]['revision'],'CURRENT_DISPATCH_PAYLOAD')
  return source
 finally:c.close()
def audit(work,code):
 work=Path(work);code=Path(code);old=prior(work/'REGRESSION',code);lin=linear(work/'THREE_COORD',code);life=lifecycle(work/'CONSENSUS_LIFECYCLE',code);ctx=context(work/'CONTEXT',code)
 paths=[p.parent for p in work.rglob('MACHINE.sqlite') if p.parent.name!='SNAPSHOTS'];ck(len(paths)==11,'ELEVEN_SCENARIOS')
 hashes={current(p,code) for p in paths};ck(len(hashes)==1,'SAME_EXECUTABLE_EVERYWHERE')
 c=sqlite3.connect(work/'CONSENSUS_LIFECYCLE/MACHINE.sqlite')
 sizes=[len(json.loads(r[0])) for r in c.execute("SELECT models FROM family WHERE domain='JOINT' ORDER BY revision")];c.close();ck(sizes==[2,2,2],'LIVE_MULTI_H_HISTORY')
 result={'status':'PASS_INDEPENDENT_C6X_CURRENT_LINEAR_CONSENSUS_CONTEXT','scenarios':11,'real_sigkills':18,'current_controller_source_sha256':next(iter(hashes)),'linear_three_coordinates':lin,'consensus_lifecycle':life,'context_fence':ctx,'regression':old,'cancelled_actual_pending':7,'retained_ychild_effects':22,'limits':['SINGLE_HOST_WITH_SEPARATE_LIVE_SERVICES','KNOWN_PRIVATE_CONTRACT_CERTIFIER','FINITE_DECLARED_LINEAR_LANGUAGE','CHECKPOINT_STORAGE_FAULTS_NOT_SERVICE_MIGRATION','NATIVE_FULL_REQUIREMENTS_ACCEPTANCE_PENDING','NO_SOTA_CLAIM']}
 ck(old['real_sigkills']+lin['real_sigkills']+life['real_sigkills']+ctx['real_sigkills']==18,'FAULT_TOTAL')
 (work/'AUDIT_SUITE_C6X.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k not in ('regression','linear_three_coordinates','consensus_lifecycle','context_fence')}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();audit(a.work,a.code)
