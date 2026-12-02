"""Behavioral checks of the real source gate against copies of live state.
No network. Every negative must fail with the expected source-gate assertion.
"""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from SOURCE_C6R import validate,require_job
from KERNEL_C6D import js,dg

def source_tests(work):
 work=Path(work);passed=[]
 def clone():
  origin=sqlite3.connect('file:'+str((work/'ACTIVE/MACHINE.sqlite').resolve())+'?mode=ro',uri=True)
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


from CHECKPOINTS_C6S import plan,retrieved
import copy
class NoNetwork:
 def __init__(self):self.events=[]
 def call(self,*a,**k):raise AssertionError('S_UNEXPECTED_NETWORK_IN_SELECTION')

def run(work,code):
 work=Path(work);code=Path(code);old=source_tests(work);cases=list(old['cases'])
 c=sqlite3.connect(work/'ACTIVE/MACHINE.sqlite');c.row_factory=sqlite3.Row;bound=validate(c)
 source=bound['bridge']['src']['graph_source'];original=bound['bridge']['src']['graph_catalog'];protocol=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());http=NoNetwork()
 tests=[('NORMAL',3),('VERSION',2),('CONTEXT',2),('DUAL',2),('UNSAFE',2),('HASH',2),('IDENTITY',2),('TWO_BAD',1),('ALL_VERSION',None),('ALL_CONTEXT',None),('ALL_UNSAFE',None),('DERIVED_FIELD',2),('COHERENT_COORD',2),('CURRENT_VERSION_CHANGED',None),('CURRENT_CONTEXT_CHANGED',None)]
 for name,want in tests:
  cat=copy.deepcopy(original);proto=copy.deepcopy(protocol);fields=['amount']
  if name=='VERSION':cat[2]['state']['request']['node_version']='other'
  if name=='CONTEXT':cat[2]['state']['request']['execution_context']='other'
  if name=='DUAL':cat[2]['state']['opaque_payload']['amount']+=1
  if name=='UNSAFE':cat[2]['safe']=False
  if name=='IDENTITY':cat[2]['checkpoint_id']='other'
  if name=='TWO_BAD':
   cat[2]['state']['request']['execution_context']='other';cat[1]['state']['request']['node_version']='other'
  if name in ('ALL_VERSION','ALL_CONTEXT'):
   for cp in cat:cp['state']['request']['node_version' if name=='ALL_VERSION' else 'execution_context']='other'
  if name=='ALL_UNSAFE':
   for cp in cat:cp['safe']=False
  if name=='DERIVED_FIELD':fields=['credit']
  if name=='COHERENT_COORD':cat[2]['state']['request']['amount']+=1;cat[2]['state']['opaque_payload']['amount']+=1
  if name=='CURRENT_VERSION_CHANGED':proto['version']='new-service-version'
  if name=='CURRENT_CONTEXT_CHANGED':proto['profile_definitions'][proto['tenants'][source['tenant']]]['_qualification_nonce']='changed'
  for cp in cat:cp['state_sha256']=dg(cp['state'])
  if name=='HASH':cat[2]['state_sha256']='0'*64
  before=dg(cat);_,_,selected,rec=plan(proto,source,original,cat,fields,http)
  assert (selected['stage_index'] if selected else None)==want,'S_WRONG_STAGE_'+name
  assert dg(cat)==before and not http.events,'S_SELECTION_MUTATED_OR_CALLED_NETWORK'
  cases.append('CP_'+name)
 for name in ('CACHE_HASH','CACHE_BINDING','CACHE_ID_RESEALED'):
  clone=sqlite3.connect(':memory:');c.backup(clone);clone.row_factory=sqlite3.Row
  if name=='CACHE_HASH':clone.execute("UPDATE s_checkpoint_store SET digest='bad'")
  elif name=='CACHE_BINDING':clone.execute("UPDATE s_checkpoint_store SET binding_sha='bad'")
  else:
   cat=json.loads(clone.execute('SELECT body FROM s_checkpoint_store').fetchone()[0]);cat[2]['checkpoint_id']='new-id'
   clone.execute('UPDATE s_checkpoint_store SET body=?,digest=?',(js(cat),dg(cat)))
  try:retrieved(clone,bound)
  except AssertionError as e:
   assert str(e)==('KERNEL_C6D_S_STORE_IDENTITY' if name=='CACHE_ID_RESEALED' else 'KERNEL_C6D_S_STORE_SEAL');cases.append(name)
  else:raise AssertionError('S_BAD_STORE_ACCEPTED_'+name)
  finally:clone.close()
 from LANGUAGE_C6T import choose,predict,expand,fit
 row=c.execute('SELECT coord,before_h,evidence_before FROM t_queries').fetchone()
 point=json.loads(row['coord']);models=json.loads(row['before_h']);ids=json.loads(row['evidence_before'])
 obs=[(json.loads(c.execute('SELECT coord FROM paid WHERE id=?',(i,)).fetchone()[0]),c.execute('SELECT label FROM paid WHERE id=?',(i,)).fetchone()[0]) for i in ids]
 assert choose(models,obs,[point])==point;cases.append('ACTIVE_DISAGREEMENT_SELECTED')
 assert choose(models,obs+[(point,'ALLOW')],[point]) is None;cases.append('ACTIVE_OBSERVED_POINT_EXCLUDED')
 assert choose([],[],[point]) is None;cases.append('ACTIVE_EMPTY_H_NO_QUERY')
 assert choose(models[:1],[],[point]) is None;cases.append('ACTIVE_UNANIMOUS_NO_QUERY')
 c.close()
 c=sqlite3.connect(work/'THREE_COORD/MACHINE.sqlite');c.row_factory=sqlite3.Row
 data=json.loads(c.execute('SELECT data FROM l_repairs').fetchone()[0]);ids=data['legacy_empty_evidence']
 obs=[(json.loads(c.execute('SELECT coord FROM paid WHERE id=?',(i,)).fetchone()[0]),c.execute('SELECT label FROM paid WHERE id=?',(i,)).fetchone()[0]) for i in ids]
 prior=json.loads(c.execute("SELECT models FROM family WHERE domain='JOINT' AND revision=1").fetchone()[0])
 generated,derivation=expand(obs,prior,data['delta_fields'])
 assert generated==data['expanded_initial_models'] and fit(generated,obs)==generated and derivation['coefficient_vocabulary']==[-2,-1,1,2];cases.append('LINEAR_INTEGER_VOCABULARY_FROM_PAID_CONTRAST')
 c.close();result={'status':'PASS_C6T_RUNTIME_GATES' ,'count':len(cases),'cases':cases,'network_calls':0}
 (work/'SELFTEST_RESULT_C6T.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result));return result

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
