"""Generated metamorphic cases plus independent held-out evaluations.
The hidden target is confined to this test harness. The learner receives only
labelled observations, explicit G1 and public language/resource budgets.
This is reproducible generated testing, not a privately held-out benchmark.
"""
import argparse,ast,hashlib,itertools,json,random,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from RELATIONS_C6Z import synthesize,predict,fields,grow_region
from LANGUAGE_C6T import predict as adapted_t,expand as expanded_t
from LANGUAGE_C6M import predict as adapted_m

def digest(b):return hashlib.sha256(b).hexdigest()
def run(code,out):
 code=Path(code);out=Path(out);freeze=json.loads((code/'SOURCE_FREEZE_C6Z.json').read_text())
 assert all(digest((code/n).read_bytes())==h for n,h in freeze['production_sha256'].items())
 rng=random.Random(int(digest(json.dumps(freeze,sort_keys=True).encode())[:16],16));cases=[];worlds=[]
 def ok(name,condition):
  assert condition,name
  cases.append(name)
 def refuses(name,expected,fn):
  try:fn()
  except ValueError as e:ok(name,str(e)==expected)
  else:raise AssertionError('ACCEPTED_'+name)
 # Directly exercises both adapters that the live controller calls.
 for label,fn in [('T',adapted_t),('M',adapted_m)]:
  h={'kind':'LINEAR_RELATION','terms':[{'field':'graph.credit','coefficient':1},{'field':'sql.locked','coefficient':-1}],'op':'>=','threshold':0,'bridge_offset':24}
  q={'graph':{'amount':29,'credit':5},'sql':{'requested':5,'locked':2}}
  ok(label+'_SAVED_OFFSET_24_ALLOW',fn(h,q)=='ALLOW')
  q['sql']['requested']=6;ok(label+'_WRONG_OFFSET_23_DENY',fn(h,q)=='DENY')
  refuses(label+'_MISSING_G1_REFUSED','C6Z_MISSING_SAVED_G1',lambda:fn({k:v for k,v in h.items() if k!='bridge_offset'},q))
 # Four indispensable coordinates. Names, origins, units and G1 are generated
 # after production hashes have been fixed. Training = binary cube; evaluation
 # uses additional values -1 and 2, never given to the learner.
 for index in range(6):
  names=['n'+str(x) for x in rng.sample(range(100,999),4)];shift=[rng.randint(-15,15) for _ in names];scale=rng.randint(1,3);offset=rng.choice([-17,24,37,101]);signs=[1,1,-1,-1]
  g1={'terms':[{'field':'context.left','coefficient':1},{'field':'context.right','coefficient':-1}],'value':offset}
  def point(vals):return {'state':{n:scale*v+b for n,v,b in zip(names,vals,shift)},'context':{'left':offset+9,'right':9}}
  def truth(vals):return 'ALLOW' if sum(a*b for a,b in zip(signs,vals))>=0 else 'DENY'
  train=[(point(v),truth(v)) for v in itertools.product((0,1),repeat=4)]
  fs=['state.'+n for n in names];pairs,meta=synthesize(train,fs,g1,4,[-1,1],cap=2048,max_work=2000000);models=[h for _,h in pairs]
  held=[v for v in itertools.product((-1,0,1,2),repeat=4) if any(x not in (0,1) for x in v)]
  correct=sum(bool(models) and {predict(h,point(v)) for h in models}=={truth(v)} for v in held)
  ok('RENAMED_TRANSLATED_SCALED_4_FIELDS_'+str(index),len(held)==240 and correct==240 and all(len(h['terms'])==4 for h in models))
  limited,_=synthesize(train,fs,g1,3,[-1,1],max_work=2000000);ok('ABLATION_THREE_TERMS_EMPTY_'+str(index),not limited)
  worlds.append({'case':index,'fields':fs,'shift':shift,'scale':scale,'g1_offset':offset,'training_points':16,'heldout_points':240,'correct_unanimous':correct,'family_size':len(models),'models':models,'search':meta,'three_term_ablation':'EMPTY_H'})
 # Coefficient 3 must be available before answers are seen, as a public budget.
 for index in range(3):
  offset=31+index;shift=rng.randint(-9,9);g1={'terms':[{'field':'gate.x','coefficient':1},{'field':'gate.y','coefficient':-1}],'value':offset}
  def point(v):return {'measure':{'p':v[0]+shift,'q':v[1]-shift},'gate':{'x':offset+7,'y':7}}
  def truth(v):return 'ALLOW' if 3*v[0]-v[1]>=0 else 'DENY'
  train=[(point(v),truth(v)) for v in itertools.product(range(2),range(6))]
  pairs,meta=synthesize(train,['measure.p','measure.q'],g1,2,[-3,-2,-1,1,2,3],max_work=2000000);models=[h for _,h in pairs]
  held=[v for v in itertools.product(range(-2,4),range(-3,9)) if not (0<=v[0]<2 and 0<=v[1]<6)]
  ok('COEFFICIENT_THREE_'+str(index),bool(models) and all({predict(h,point(v)) for h in models}=={truth(v)} for v in held))
  limited,_=synthesize(train,['measure.p','measure.q'],g1,2,[-2,-1,1,2],max_work=2000000);ok('ABLATION_COEFFICIENT_TWO_EMPTY_'+str(index),not limited)
  worlds.append({'case':'COEFFICIENT3_'+str(index),'training_points':12,'heldout_points':len(held),'correct_unanimous':len(held),'family_size':len(models),'models':models,'search':meta,'coefficient_two_ablation':'EMPTY_H'})
 # Live adapter expansion accepts a fourth observed field and actual G1=24.
 g1={'terms':[{'field':'graph.amount','coefficient':1},{'field':'sql.requested','coefficient':-1}],'value':24}
 fs=['graph.balance','graph.credit','sql.locked','sql.stock']
 def coord(v):return {'graph':{'amount':29,'balance':v[0],'credit':v[1]},'sql':{'requested':5,'locked':v[2],'stock':v[3]}}
 obs=[(coord(v),'ALLOW' if v[0]+v[1]-v[2]-v[3]>=0 else 'DENY') for v in itertools.product((0,1),repeat=4)]
 hs,meta=expanded_t(obs,[],fs,max_terms=4,coefficients=[-1,1]);ok('ACTUAL_ADAPTER_FOUR_FIELDS',bool(hs) and all(len(h['terms'])==4 and h['bridge_offset']==24 for h in hs))
 ok('ACTUAL_ADAPTER_SEPARATE_POINT',all(adapted_t(h,coord((2,1,0,1)))=='ALLOW' for h in hs))
 refuses('WORK_EXHAUSTION_DISTINCT_FROM_EMPTY_H','C6Z_SEARCH_BUDGET_EXHAUSTED',lambda:synthesize(obs,fs,g1,4,[-1,1],max_work=1))
 refuses('NO_CONTRAST_NO_LEARNING','C6Z_NO_G1_CONTRAST',lambda:synthesize([o for o in obs if o[1]=='ALLOW'],fs,g1,4,[-1,1]))
 xor=[(coord(v),'ALLOW' if v[0]!=v[1] else 'DENY') for v in itertools.product((0,1),repeat=4)]
 pairs,_=synthesize(xor,fs,g1,4,[-1,1]);ok('GENUINE_EMPTY_H_DISTINCT_FROM_EXHAUSTION',pairs==[])
 small=[(coord((0,0,0,0)),'DENY'),(coord((1,1,0,0)),'ALLOW')]
 refuses('CANDIDATE_LIMIT_FAILS_EXPLICITLY','C6Z_CANDIDATE_BUDGET_EXHAUSTED',lambda:synthesize(small,fs[:2],g1,1,[-1,1],cap=1))
 refuses('INVALID_PUBLIC_VOCABULARY','C6Z_COEFFICIENT_VOCABULARY',lambda:synthesize(obs,fs,g1,4,[1]))
 # Scope-growth test changes every old numeric boundary and every field name.
 anchor={'a':{'u':120,'v':-4},'b':{'w':7}};domains={'a.u':[119,122],'a.v':[-5,-3],'b.w':[5,9]}
 accept=lambda q:q['a']['u']+q['a']['v']>=115 and q['b']['w']==7
 box=grow_region(anchor,domains,accept);ok('REGION_FROM_CHANGED_DECLARED_DOMAIN',box=={'a.u':[119,122],'a.v':[-4,-4],'b.w':[7,7]})
 refuses('REGION_POINT_BUDGET','C6Z_REGION_BUDGET_EXHAUSTED',lambda:grow_region(anchor,domains,accept,max_points=1))
 tree=ast.parse((code/'RELATIONS_C6Z.py').read_text());imports={a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names};ok('LEARNER_IMPORTS_NO_POLICY',imports=={'itertools','math','json'} and not any(isinstance(n,ast.ImportFrom) for n in ast.walk(tree)))
 # Durable language/domain binding: replay is idempotent; changes and torn
 # commits cannot silently select different semantics after restart.
 import sqlite3
 from unittest.mock import patch
 import CONTROLLER_C6Z as current
 c=sqlite3.connect(':memory:',isolation_level=None);c.row_factory=sqlite3.Row
 c.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY,domain TEXT,op TEXT,payload TEXT,prev TEXT,digest TEXT)')
 binding={'max_terms':4,'coefficients':[-1,1],'search_budget':2000000,'region_policy':'DECLARED_DOMAIN','source_hashes':freeze['production_sha256']}
 current.bind_semantics(c,binding);current.bind_semantics(c,binding)
 ok('SEMANTICS_REPLAY_IDEMPOTENT',c.execute('SELECT count(*) FROM z_semantics').fetchone()[0]==1 and c.execute('SELECT count(*) FROM events').fetchone()[0]==1)
 for name,changed in [('TERMS',{'max_terms':3}),('COEFFICIENTS',{'coefficients':[-2,-1,1,2]}),('BUDGET',{'search_budget':2000001}),('DOMAIN_MODE',{'region_policy':'REFERENCE_COMPATIBILITY'}),('SOURCE',{'source_hashes':{}})]:
  before=list(c.iterdump())
  try:current.bind_semantics(c,{**binding,**changed})
  except AssertionError as e:ok('RESTART_REFUSES_'+name,str(e)=='KERNEL_C6D_Z_RESTART_SEMANTICS_CHANGED' and before==list(c.iterdump()))
  else:raise AssertionError('RESTART_ACCEPTED_'+name)
 c.execute('DELETE FROM z_semantics');c.execute('DELETE FROM events')
 with patch.object(current,'event',side_effect=RuntimeError('INJECTED_COMMIT_FAILURE')):
  try:current.bind_semantics(c,binding)
  except RuntimeError as e:ok('BINDING_AND_EVENT_ATOMIC',str(e)=='INJECTED_COMMIT_FAILURE' and c.execute('SELECT count(*) FROM z_semantics').fetchone()[0]==0)
  else:raise AssertionError('MISSING_INJECTED_FAILURE')
 c.close()
 ok('SOURCE_FREEZE_UNCHANGED',all(digest((code/n).read_bytes())==h for n,h in freeze['production_sha256'].items()))
 result={'status':'PASS_C6Z_RELATIONAL_FIDELITY_TESTS','count':len(cases),'cases':cases,'generated_worlds':len(worlds),'heldout_points':sum(w['heldout_points'] for w in worlds),'heldout_correct_unanimous':sum(w['correct_unanimous'] for w in worlds),'worlds':worlds,'source_freeze':freeze,'scope':'GENERIC_RELATIONAL_CORE_AND_CURRENT_LANGUAGE_ADAPTER; FULL_SERVICES_STILL_REFERENCE_SCHEMA','private_benchmark_claim':False}
 out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ('worlds','source_freeze','cases')},sort_keys=True));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--out',required=True);a=p.parse_args();run(a.code,a.out)
