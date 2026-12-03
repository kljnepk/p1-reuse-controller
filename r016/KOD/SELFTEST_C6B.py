"""C6B bounded offline preflight; no HTTP/origin calls."""
from __future__ import annotations
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CP_C5R import source_catalog,plan
from RUN_C5Y import E1,E2
from RUN_C5Z import G1
from RUN_C6A import B_ALLOW,B_DENY,legacy
from SYNTH_C5Z import initial,synthesize,fit,choose,consensus
from PROVE_C5Y import points,label
from AUDIT_C6B import collect_models,agree,chooser,ALLOW_NEW,DENY_NEW,pred,ck

def run(code,work):
 c=sqlite3.connect(Path(work)/'LIVE.sqlite');c.row_factory=sqlite3.Row
 cases=[]
 def t(name,check):
  ck(bool(check),'SELFTEST_'+name);cases.append(name)
 try:
  t('PRIOR_C6A_PRESERVED',c.execute('SELECT count(*) FROM a_family').fetchone()[0]==2)
  t('ORIGINAL_REV20_OFF',tuple(c.execute("SELECT revision,status FROM fences WHERE tenant='MESH_2'").fetchone())==(20,'OFF'))
  e1=c.execute("SELECT * FROM a_paid WHERE id='A:E1'").fetchone()
  req=json.loads(e1['payload'])['request'];prep=json.loads(e1['payload'])['prepared'];epoch=e1['epoch']
  states=[(s['stage'],json.loads(s['state'])) for s in c.execute("SELECT * FROM a_cp WHERE epoch=? ORDER BY stage",(epoch,))]
  t('SOURCE_CHECKPOINTS_TWO',len(states)==2)
  src={'id':'A:E1','source_id':'A:E1','epoch_id':epoch,'request':req,'prepared':prep,'states':states}
  catalog=source_catalog(src,epoch,{1:'T:CP1',2:'T:CP2',3:'T:CP3'})
  protocol=json.loads((Path(code)/'INPUTS/PROTOCOL_M3B.json').read_text())
  a,b,store,chosen,r=plan(protocol,src,catalog,['amount'],{'amount':31},'NONE',None)
  t('CP3_FROM_ORIGINAL_SELECTOR',chosen and chosen['stage_index']==3)
  t('CP3_ONLY_AMOUNT_MUTABLE',catalog[2]['mutable_fields']==['amount'])
  t('CP3_SOURCE_PREPARED',catalog[2]['state']['opaque_payload']==E1)
  _,_,_,chosen2,r2=plan(protocol,src,catalog,['balance'],{'balance':64},'CP2_OLD_VERSION',None)
  t('CP1_VERSION_FALLBACK',chosen2 and chosen2['stage_index']==1)
  _,_,_,chosen3,r3=plan(protocol,src,catalog,['balance'],{'balance':64},'ALL_BAD_CONTEXT',None)
  t('NO_LEGAL_CHECKPOINT_DENIED',chosen3 is None and r3['error']=='NO_LEGAL_E1_CHECKPOINT')
  t('PUBLIC_G1_IDENTICAL',G1=={'balance':[63,70],'credit':[20,30],'amount':[27,32],'vip':True})
  t('E1_E2_EQUAL_REL_SUM',E1['balance']+E1['credit']-E1['amount']==E2['balance']+E2['credit']-E2['amount'])
  t('OLD_H_FALSE_FOR_CONTRAST',fit(initial(G1),[(E1,'ALLOW'),(E2,'DENY')])==[])
  h,planx=synthesize([(E1,'ALLOW'),(E2,'DENY')],G1)
  t('SOURCE_SYNTH_252',len(h)==252)
  independent=collect_models((E1,'ALLOW'),(E2,'DENY'))
  t('INDEPENDENT_252_IDENTICAL',independent==h)
  obs=[(E1,'ALLOW'),(E2,'DENY'),({**E1,'amount':31},'ALLOW')]
  h=fit(h,obs);t('CP3_REDUNDANT_NOT_INJECTED_TRUTH',len(h)==216)
  policy={'balance_floor':65,'combined_floor':67,'credit_floor':29}
  for i in range(7):
   q=choose(h,obs,G1)
   t('CHOOSE_MATCH_'+str(i),q==chooser(h,obs))
   obs.append((q,label(policy,q)));h=fit(h,obs)
  t('TWO_H_CONSISTENT',len(h)==2 and all(x['axis']=='credit' for x in h))
  t('TWO_H_DISAGREEMENT_EXISTS',chooser(h,obs) is not None)
  d=chooser(h,obs);h1=fit(h,obs+[(d,label(policy,d))])
  t('PHYSICAL_DISPUTE_REDUCES_TO_ONE',len(h1)==1)
  for k,b in [('ALLOW',ALLOW_NEW),('DENY',DENY_NEW)]:
   t('NEW_BOX_G1_'+k,all(all(G1[a][0]<=p[a]<=G1[a][1] for a in ('balance','credit','amount')) for p in points(b)))
   t('NEW_BOX_CERT_UNIFORM_'+k,all(agree(h1,p)==k and label(policy,p)==k for p in points(b)))
  t('EMPTY_H_NO_CONSENSUS',agree([],E1) is None)
  t('CONSENSUS_NOT_PROOF',agree(h1,E1)=='ALLOW')
  t('LEGACY_COMPATIBLE',len(legacy(h1))==1)
  return {'status':'PASS_SELFTEST_C6B','count':len(cases),'cases':cases,'physical_origin_calls':0}
 finally:c.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True)
 a=p.parse_args();print(json.dumps(run(a.code,a.work),sort_keys=True),flush=True)
