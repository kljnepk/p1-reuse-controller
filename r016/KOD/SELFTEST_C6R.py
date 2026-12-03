"""Behavioral checks of the real source gate against copies of live state.
No network. Every negative must fail with the expected source-gate assertion.
"""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SOURCE_C6R import validate,require_job
from KERNEL_C6D import js,dg

def run(work):
 work=Path(work);passed=[]
 def clone():
  origin=sqlite3.connect('file:'+str((work/'A/MACHINE.sqlite').resolve())+'?mode=ro',uri=True)
  c=sqlite3.connect(':memory:');origin.backup(c);origin.close();c.row_factory=sqlite3.Row;return c
 c=clone();bound=validate(c);data=json.loads(c.execute("SELECT data FROM l_repairs WHERE id='REPAIR:1'").fetchone()[0]);require_job(c,data)
 passed+=['ORIGINAL_BINDING_ACCEPTED','ORIGINAL_REPAIR_ACCEPTED'];c.close()
 for name in ['NEW_SOURCE_ID_SAME_COORD','NEW_BRIDGE_SAME_COORD','NEW_CP_ID_SAME_STATE','NEW_GRAPH_REQUEST_ID','NEW_SQL_SOURCE_ID','OTHER_REFERENCE']:
  c=clone();d=json.loads(js(data))
  if name=='NEW_SOURCE_ID_SAME_COORD':d['source']['id']='RECONSTRUCTED_E1'
  elif name=='NEW_BRIDGE_SAME_COORD':d['source']['bridge']['tag']='NEW_SNAPSHOT'
  elif name=='NEW_CP_ID_SAME_STATE':d['source']['bridge']['src']['graph_catalog'][2]['checkpoint_id']='NEW_CP3'
  elif name=='NEW_GRAPH_REQUEST_ID':d['source']['bridge']['src']['graph_source']['source_id']='NEW_GRAPH'
  elif name=='NEW_SQL_SOURCE_ID':d['source']['bridge']['src']['sql_source']['source_id']='NEW_SQL'
  else:d['e2_id']='OTHER_PHYSICAL_REFERENCE'
  expected='KERNEL_C6D_R_REPAIR_CAUSAL_BIND' if name=='OTHER_REFERENCE' else 'KERNEL_C6D_R_REPAIR_MUST_USE_ORIGINAL_E1'
  try:require_job(c,d)
  except AssertionError as e:
   if str(e)!=expected:raise
   passed.append(name)
  else:raise AssertionError('R_GATE_ACCEPTED_'+name)
  finally:c.close()
 for name,expected in [('K1_SOURCE','R_K1_BIND'),('SOURCE_LABEL','R_SOURCE_PAID_BIND'),('CP_STATE_REHASH','R_CP_ORIGINAL_STATE'),('SOURCE_EVENT','R_SOURCE_EVENT')]:
  c=clone();b=json.loads(js(bound))
  if name=='K1_SOURCE':c.execute("UPDATE p1_k1 SET e1_id='OTHER_SOURCE'")
  elif name=='SOURCE_LABEL':b['y1']='DENY'
  elif name=='CP_STATE_REHASH':
   cp=b['bridge']['src']['graph_catalog'][2];cp['state']['request']['amount']+=1;cp['state_sha256']=dg(cp['state'])
  else:b['source_event']=999
  if name!='K1_SOURCE':c.execute('UPDATE r_original_e1 SET body=?,digest=?',(js(b),dg(b)))
  try:validate(c)
  except AssertionError as e:
   if str(e)!='KERNEL_C6D_'+expected:raise
   passed.append(name)
  else:raise AssertionError('R_GATE_ACCEPTED_'+name)
  finally:c.close()
 result={'status':'PASS_C6R_RUNTIME_SOURCE_GATE','count':len(passed),'cases':passed,'network_calls':0}
 (work/'SELFTEST_RESULT_C6R.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);a=p.parse_args();run(a.work)
