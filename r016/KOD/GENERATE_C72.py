"""Fresh declared challenges after freezing the native C71 engine; no screening."""
import argparse,hashlib,itertools,json,random,secrets
from pathlib import Path
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def put(q,p,v):
 ns=p.split('.');r=q
 for n in ns[:-1]:r=r.setdefault(n,{})
 r[ns[-1]]=v
def generate(code,freeze,seed):
 code=Path(code);f=json.loads(Path(freeze).read_text());assert all(sha((code/n).read_bytes())==h for n,h in f['engine_sha256'].items());rng=random.Random(int(seed,16));worlds=[]
 for index,terms in enumerate((2,3,4,4)):
  names=['node'+str(n)+'.sensor'+str(m)+'.reading' for n,m in zip(rng.sample(range(100,999),terms),rng.sample(range(100,999),terms))];offsets=[rng.randint(-15,15) for _ in names];scale=rng.choice((1,2,3));weights=[rng.choice((-3,-2,-1,1,2,3)) for _ in names];aux='stream'+str(index)+'.token';left='batch'+str(index)+'.clock';right='route'+str(index)+'.clock';gcoef=rng.choice((2,3,4));gv=rng.randint(-23,29);lv=rng.randint(1,9);rv=gcoef*lv-gv
  entries=[{'path':n,'values':[o+scale*v for v in (0,1,2)],'role':'A' if i%2==0 else 'B','multiplier':rng.choice((2,3,5,7)),'offset':rng.randint(-9,9),'representative_fixed':False} for i,(n,o) in enumerate(zip(names,offsets))]
  entries += [{'path':aux,'values':[0,1,2,3],'role':'A','multiplier':3,'offset':-1,'representative_fixed':True},{'path':left,'values':[lv,lv+1],'role':'A','multiplier':2,'offset':4,'representative_fixed':True},{'path':right,'values':[rv,rv+gcoef],'role':'B','multiplier':5,'offset':-3,'representative_fixed':True}]
  g1={'terms':[{'field':left,'coefficient':gcoef},{'field':right,'coefficient':-1}],'value':gv};schema={'schema_id':'C72_'+str(index)+'_'+seed[:10],'fields':entries,'g1':g1,'context':'STATIC_'+str(index),'point_budget':10000}
  def point(values,a=1):
   q={}
   for n,o,v in zip(names,offsets,values):put(q,n,o+scale*v)
   for p,v in ((aux,a),(left,lv),(right,rv)):put(q,p,v)
   return q
  e1=point([2 if w>0 else 0 for w in weights]);e2=point([0 if w>0 else 2 for w in weights]);neg=json.loads(js(e1));put(neg,right,rv+gcoef)
  threshold=sum(o*w for o,w in zip(offsets,weights))+scale*sum(weights)
  policy={'g1':g1,'terms':[{'field':n,'coefficient':w} for n,w in zip(names,weights)],'threshold':threshold,'exclude':[{'field':aux,'value':3}] if index==3 else []}
  contract={'profile':'SCHEMA_LIFECYCLE_C71','hypothesis_mode':'CONSENSUS','schema':schema,'source_id':'C72/world'+str(index)+'/E1','e1':e1,'seed_negative':neg,'max_subset_budget':15,'max_linear_terms':4,'linear_coefficients':[-4,-3,-2,-1,1,2,3,4],'linear_search_budget':20000000,'candidate_budget':2048,'max_adaptive_queries':64}
  match=json.loads(js(e1));put(match,aux,0);pool=[point(v,a) for v in itertools.product((0,1,2),repeat=terms) for a in (0,1,2,3)];pool=[q for q in pool if q not in (e1,e2,match)];rng.shuffle(pool);stream=[match,e2]+pool[:16];stream += [json.loads(js(stream[i])) for i in rng.sample(range(2,18),6)]
  worlds.append({'id':'WORLD_'+str(index),'kind':'UNSEEN_AUXILIARY_CONDITION' if index==3 else 'LINEAR_'+str(terms),'contract':contract,'private_policy':policy,'requests':[{'id':'request/'+str(i),'coord':q} for i,q in enumerate(stream)],'auxiliary_field':aux})
 return {'protocol':'C72_PREDECLARED_FROZEN_ENGINE_COMPARISON','seed':seed,'freeze_sha256':sha(Path(freeze).read_bytes()),'generator_sha256':sha((code/'GENERATE_C72.py').read_bytes()),'screened_worlds':0,'external_private_benchmark':False,'arms':['P1','P1_RESTRICTED','FULL','EXACT'],'worlds':worlds}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--freeze',required=True);p.add_argument('--output',required=True);a=p.parse_args();seed=secrets.token_hex(24);d=generate(a.code,a.freeze,seed)
 with Path(a.output).open('x') as f:f.write(json.dumps(d,sort_keys=True,indent=2)+'\n')
 print(js({'worlds':len(d['worlds']),'requests_per_world':24,'arms':d['arms'],'seed':seed,'engine_frozen_before_seed':True}))
