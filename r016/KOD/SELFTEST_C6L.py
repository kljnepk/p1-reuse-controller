"""New controller pure-state and SQLite tests. No physical origin calls here.
The independent live run/auditor separately exercises actual services and kills.
"""
import ast,json,sqlite3,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,event
from RUNTIME_C6L import DurableKernel,schema,get,put
from CONTROLLER_C6L import delta,intervene,subsets,select_subset,require_certain_io,generation_compatible
from GRAMMAR_C6G import old_models,synth,fit,agreement,choose

class Fixture:
 domain='JOINT'
 def physical(self,id,q,mode,source):
  label='ALLOW' if q['x']>=5 else 'DENY'
  return label,{'coord':q,'epoch':'TEST_EP','label':label,'fixture_only':True}
 def predict(self,h,q):return 'ALLOW' if q['x']>=h['t'] else 'DENY'

def run():
 tests=[]
 def ck(name,x):
  if not x:raise AssertionError('C6L_SELFTEST_'+name)
  tests.append(name)
 def deny(name,call):
  try:call()
  except AssertionError as ex:
   if not str(ex).startswith('KERNEL_C6D_'):raise
   tests.append(name)
  else:raise AssertionError('C6L_SELFTEST_NOT_REFUSED_'+name)
 e1={'graph':{'balance':68,'credit':28,'amount':28,'vip':True},'sql':{'stock':14,'reserved':1,'locked':0,'requested':5}}
 e2={'graph':{'balance':68,'credit':27,'amount':29,'vip':True},'sql':{'stock':14,'reserved':1,'locked':1,'requested':6}}
 fields=delta(e1,e2);masks=subsets(fields)
 ck('FOUR_FIELDS_DERIVED_NOT_PASSED_AS_EXPECTATION',fields==['graph.credit','graph.amount','sql.locked','sql.requested'])
 ck('FIFTEEN_SUBSETS',len(masks)==15)
 ck('ALL_COORDINATES_DISTINCT',len({dg(intervene(e1,e2,m)) for m in masks})==15)
 ck('SOURCE_IMMUTABLE',e1['graph']['credit']==28 and e1['sql']['locked']==0)
 ck('EMPTY_DELTA_NO_PROBE',subsets(delta(e1,e1))==[])
 ck('BUDGET_DECLARED',len(subsets(fields+['graph.balance']))==15)
 ck('EMPTY_INTERVENTION_E1',intervene(e1,e2,[])==e1)
 ck('ALL_INTERVENTION_E2',intervene(e1,e2,fields)==e2)
 for n,m in enumerate(masks):
  q=intervene(e1,e2,m)
  ck('UNCHANGED_COMPLEMENT_'+str(n),all(q[a][b]==(e2[a][b] if a+'.'+b in m else e1[a][b]) for a in ('graph','sql') for b in e1[a]))
 hs,_=synth([(e1,'ALLOW'),(e2,'DENY')])
 ck('OLD_H_REFUTED',fit(old_models(),[(e1,'ALLOW'),(e2,'DENY')])==[])
 ck('FOUR_CONSTRUCTED_H',len(hs)==4)
 mask,q=select_subset(hs,e1,e2,masks)
 ck('ADAPTIVE_SUBSET_VALID',mask in masks and q==intervene(e1,e2,mask))
 ck('ADAPTIVE_SUBSET_SPLITS',len({agreement([h],q) for h in hs})==2)
 ck('EMPTY_H_NO_AUTHORITY',agreement([],e1) is None)
 e3=json.loads(js(e1));e3['graph']['credit']=29
 ck('NEXT_DELTA_IS_ONE_FIELD',delta(e3,e1)==['graph.credit'])
 ck('NEXT_JOB_ONE_SUBSET',len(subsets(delta(e3,e1)))==1)
 with tempfile.TemporaryDirectory(prefix='C6L_STATE_SELFTEST_') as tmp:
  db=Path(tmp)/'one.sqlite';k=DurableKernel(db,True);schema(k.c);a=Fixture();k.epoch('JOINT','TEST_EP','0'*64)
  k.paid(a,'P0',{'x':6});k.paid(a,'N0',{'x':4})
  h=[{'t':5}];k.publish(a,1,h,['P0','N0'])
  put(k.c,'reference',{'x':6});put(k.c,'mode','READY')
  old_prefix=[list(r) for r in k.c.execute('SELECT * FROM events ORDER BY seq')]
  k.guard.arm('T1',1,'ALLOW','SELFTEST_NOT_PHYSICAL')
  deny('PRECHECK_WITHOUT_FRESH_OBSERVATION',lambda:k.guard.require_fresh('X'))
  deny('UNPAID_MONITOR_NOT_ACCEPTED',lambda:k.guard.observe('MISSING'))
  deny('HISTORICAL_MONITOR_NOT_FRESH',lambda:k.guard.observe('P0'))
  k.paid(a,'P1',{'x':6});ck('VALID_NEW_MONITOR_PASS',k.guard.observe('P1')=='PASS');k.guard.require_fresh('OK')
  ticket=k.guard.current;count=k.c.execute('SELECT count(*) FROM events').fetchone()[0];k.close()
  k=DurableKernel(db,False)
  ck('REOPEN_GUARD_TICKET',k.guard.current==ticket)
  ck('REOPEN_NOT_RESET_LEDGER',k.c.execute('SELECT count(*) FROM events').fetchone()[0]==count)
  ck('REOPEN_REFERENCE_RETAINED',get(k.c,'reference')=={'x':6})
  ck('HISTORICAL_EVENT_PREFIX_RETAINED',[list(r) for r in k.c.execute('SELECT * FROM events ORDER BY seq LIMIT ?',(len(old_prefix),))]==old_prefix)
  require_certain_io(k.c);ck('NO_PENDING_IO_SAFE_TO_ATTACH',True)
  k.c.execute('INSERT INTO l_io VALUES(?,?,?)',('UNKNOWN','STARTED','FULL'))
  deny('UNKNOWN_SENT_ORIGIN_FAILS_CLOSED',lambda:require_certain_io(k.c))
  ck('UNKNOWN_ORIGIN_NOT_AUTO_DELETED',k.c.execute("SELECT state FROM l_io WHERE id='UNKNOWN'").fetchone()[0]=='STARTED')
  k.c.execute("UPDATE l_io SET state='RECORDED' WHERE id='UNKNOWN'");require_certain_io(k.c)
  k.guard.arm('T2',1,'ALLOW','CONTRADICTION_TEST');k.paid(a,'N1',{'x':4})
  ck('PAID_CONTRADICTION_RECOGNIZED',k.guard.observe('N1')=='MISMATCH')
  deny('CONTRADICTION_PREVENTS_ISSUE',lambda:k.guard.require_fresh('BAD'))
  k.c.execute('INSERT INTO l_outbox VALUES(?,?,?,?,?,?,?)',('E','REQUEST','INTENT','{}',None,1,'P0'))
  deny('UNRESOLVED_REMOTE_CANNOT_BE_CANCELLED',lambda:k.guard.quarantine('BAD_ORDER'))
  ck('FAILED_QUARANTINE_TRANSACTION_ROLLED_BACK',k.c.execute("SELECT state FROM blind_monitor WHERE ticket='T2'").fetchone()[0]=='MISMATCH')
  k.c.execute("UPDATE l_outbox SET state='ACKED' WHERE id='E'")
  n,x=k.guard.quarantine('PAID_CONTRADICTION')
  ck('QUARANTINE_WITH_ZERO_PENDING_SUPPORTED',n==0 and x==0)
  ck('QUARANTINE_RETAINS_PHYSICAL_EVIDENCE',k.c.execute("SELECT label FROM paid WHERE id='N1'").fetchone()[0]=='DENY')
  deny('EMPTY_FAMILY_REFUSED',lambda:k.publish(a,2,[],['N1'],parent=1))
  deny('WRONG_FAMILY_REFUSED',lambda:k.publish(a,2,[{'t':7}],['P0'],parent=1))
  deny('STALE_PARENT_REFUSED',lambda:k.publish(a,2,h,['P0'],parent=9))
  k.close()
 ck('LEASE_EQUALS_PROOF_GENERATION',generation_compatible({'epoch':'e','phase':1},{'epoch':'e','phase':1},'e'))
 ck('SAME_CANARY_NEW_GENERATION_DENIES_OLD_PROOF',not generation_compatible({'epoch':'e','phase':2},{'epoch':'e','phase':1},'e'))
 ck('LEASE_WRONG_EPOCH_DENIED',not generation_compatible({'epoch':'old','phase':1},{'epoch':'e','phase':1},'e'))
 ck('BOOLEAN_NOT_A_GENERATION',not generation_compatible({'epoch':'e','phase':True},{'epoch':'e','phase':1},'e'))
 source=Path(__file__).parent/'CONTROLLER_C6L.py';tree=ast.parse(source.read_text())
 imports=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
 ck('NO_SERVICE_POLICY_IMPORT',not any(n and ('SERVICE' in n or 'ADMIN' in n or n=='RUN_C6K') for n in imports))
 ck('NO_HARNESS_REPAIR_INSTRUCTIONS','ADMIN_FIRST.json' not in source.read_text() and 'ADMIN_SECOND.json' not in source.read_text())
 result={'status':'PASS_SELFTEST_C6L','count':len(tests),'cases':tests,'physical_origin_calls':0}
 print(js(result),flush=True);return result
if __name__=='__main__':run()
