"""C6B: same-live-graph fresh CP3 and real two-process family CAS, stale issue preflight.
Append-only extension of the original *recovered* C6A native evidence on a verified
copy. C6A itself remains immutable. Bounded local trust and known policy; NOT full P1.
"""
from __future__ import annotations
import argparse,hashlib,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from RUN_C6A import paid,fresh_proof,issue,post,first_novel,legacy,PARENT_PIN
from RUN_C5Y import Physical,E1,E2,B_ALLOW,B_DENY,atom,dg,js,ck
from SYNTH_C5Z import initial,synthesize,fit,choose,consensus,key
from COMMON_C5P import G1,AX,inside
from PROVE_C5Y import points,label
from DELIVERY_C5S import connect,deliver,event
from CP_C5R import source_catalog,execute
from RUN_M3B import digest

PARENT='P1_R070C6B_C6A_AUDIT_RECOVERY_R001R1_20261031'
PARENT_SHA='12b8b0d87b940be02daca2bb3c426587afb63084fafb45022701a5a8555b41b9'
ALLOW_NEW={'balance':[68,70],'credit':[29,30],'amount':[27,30],'vip':True}
DENY_NEW={'balance':[63,64],'credit':[20,27],'amount':[27,32],'vip':True}
ID='P1_R070C6C_C6B_CP3_CONCURRENT_FAMILY_R001_20261031'

def ready(proc,path,seconds=28):
 end=time.monotonic()+seconds
 while not path.exists():
  ck(proc.poll() is None and time.monotonic()<end,'OWN_CHILD_BARRIER_FAILED_'+str(path))
  time.sleep(.01)
 mark=json.loads(path.read_text());ck(mark['pid']==proc.pid,'BARRIER_PID')
 return mark

def spawn(code,script,args):
 return subprocess.Popen([sys.executable,'-I','-B','-S',str(code/script),*args],
      stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=str(code))

def finish(proc):
 out,err=proc.communicate(timeout=40)
 ck(proc.returncode==0,'ACTOR_FAILED_'+err[-600:])
 return json.loads(out.strip().splitlines()[-1])

def start_root(c,w,hs,obs):
 historic=c.execute('SELECT id FROM a_family WHERE revision=20').fetchone()
 f=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
 ck(historic is not None and f and tuple(f[1:])==(20,'OFF'),'HISTORICAL_END_RETAINED')
 root={'epoch':w.epoch,'revision':21,'parent':historic['id'],'models':hs,
       'evidence':obs,'reason':'FRESH_EPOCH_CONSTRUCTED_ROOT_FROM_NATIVE_PARENT'}
 fid=dg(root)
 def txn():
  now=c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()
  ck(tuple(now)==tuple(f),'ROOT_FENCE_CHANGED')
  c.execute('INSERT INTO a_family VALUES(?,?,?,?,?,?,?,?,?)',(
   fid,w.epoch,21,historic['id'],dg(hs),js(hs),js(obs),root['reason'],'ACTIVE'))
  c.execute('UPDATE fences SET epoch=?,revision=21,status=?,worker_sha=?,program_sha=?,h_sha=?,repair_sha=? WHERE tenant=? AND revision=20 AND status=?',
            (w.epoch,'ACTIVE',w.code_sha,w.code_sha,dg(legacy(hs)),dg(root),'MESH_2','OFF'))
  ck(c.execute('SELECT changes()').fetchone()[0]==1,'ROOT_CAS')
  event(c,'B_ROOT_PUBLISHED',fid,{'revision':21,'old_revision':20,'old_epoch':f['epoch'],'h_count':len(hs)})
 atom(c,txn)
 return fid

def checkpoint_b(c,w,source,stages):
 ck(len(stages)==2,'B_CP_TWO_STAGES')
 src={'source_id':source['id'],'tenant':'MESH_2','epoch_id':w.epoch,
      'request':source['payload']['request']}
 result={}
 for stage,state in stages:
  cp={'source_id':src['source_id'],'tenant':'MESH_2','epoch_id':w.epoch,
      'legal':1,'stage':stage,'state_json':json.dumps(state),
      'state_sha':digest(state)}
  cid=f'B:CP{stage}:E1';result[stage]=cp
  c.execute('INSERT INTO a_cp VALUES(?,?,?,?,?,?,?)',(
    cid,w.epoch,source['id'],stage,js(state),cp['state_sha'],js(src['request'])))
  event(c,'B_SOURCE_CHECKPOINT',cid,{'stage':stage,'state_sha':cp['state_sha']})
 return src,result

def paid_cp3(c,w,e1,stages):
 source={'id':e1['id'],'source_id':e1['id'],'tenant':'MESH_2','epoch_id':w.epoch,
         'request':e1['payload']['request'],'prepared':e1['payload']['prepared'],
         'states':stages}
 tickets={s:f'B:SOURCE:CP{s}' for s in (1,2,3)}
 catalog=source_catalog(source,w.epoch,tickets)
 start=len(w.http.events)
 record,res=execute(w.pipe.p,source,catalog,['amount'],{'amount':31},'NONE',w.http)
 ck(res is not None and res['stage']==3 and res['checkpoint_id']==tickets[3], 'CP3_ORIGINAL_SELECTOR')
 ck(len(w.http.events)==start+1 and w.http.events[-1]['service']=='opaque_origin','CP3_ONLY_ORIGIN_SUFFIX')
 newp={**E1,'amount':31}
 prep=res['prepared'];wire=w.http.events[-1];resp=wire['response']
 receipt=json.loads(w.certs.read_text().splitlines()[-1])
 req=wire['payload']['request'];ck(prep['opaque_payload']==newp and receipt['final_label']==res['label']==resp['result'], 'CP3_PHYSICAL_RESULT')
 ck(receipt['graph_sha256']==prep['graph_sha256'] and receipt['policy_sha256']==dg(w.policy),'CP3_GRAPH_POLICY_RECEIPT')
 payload={'request':req,'prepared':prep,'response':resp,'origin_receipt':receipt,'wire_event':wire}
 rid='B:CP3:AMOUNT31'
 c.execute('INSERT INTO a_paid VALUES(?,?,?,?,?,?,?,?,?)',
   (rid,w.epoch,js(newp),resp['result'],js(payload),dg(payload),'SELECTED_CP3_AMOUNT_ONLY',start+1,len(w.http.events)))
 c.execute('INSERT INTO b_cp3 VALUES(?,?,?,?,?,?,?,?,?)',
   (rid,w.epoch,e1['id'],3,js(record),js(catalog),js(newp),start+1,len(w.http.events)))
 event(c,'B_PAID_NATIVE_CP3',rid,{'stage':3,'http_suffix':['opaque_origin'],'label':resp['result']})
 return {'id':rid,'coord':newp,'label':resp['result'],'payload':payload}

def validation(c,w,hs,obs,tag):
 prior={key(p) for p,_ in obs}
 point=next((p for p in points(G1) if key(p) not in prior and
             consensus(hs,p)==tag and tuple(p[k] for k in AX) not in
             {tuple(json.loads(s)[k] for k in AX) for (s,) in c.execute('SELECT coord FROM a_paid')}),None)
 ck(point is not None,'VALIDATION_POINT_'+tag)
 src,_=paid(c,w,'B:VALIDATE:'+tag,point,'FRESH_MULTI_H_VALIDATION')
 ck(src['label']==tag,'VALIDATION_LABEL_'+tag)
 obs.append((point,src['label']))
 return fit(hs,obs)

def run(work,code):
 work=Path(work);code=Path(code);db=work/'LIVE.sqlite'
 c=connect(db);w=None;actors=[]
 try:
  ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY_BEFORE')
  historical_count=c.execute('SELECT count(*) FROM events').fetchone()[0]
  ck(historical_count==466,'C6A_PARENT_EVENTS')
  historic_hash=dg([list(r) for r in c.execute('SELECT * FROM events ORDER BY seq')])
  control=tuple(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone())
  c.executescript('''
   CREATE TABLE b_cp3(id TEXT PRIMARY KEY,epoch TEXT,source_id TEXT,stage INT,
       selection_json TEXT,catalog_json TEXT,coord_json TEXT,seq_start INT,seq_end INT);
   CREATE TABLE b_check(id TEXT PRIMARY KEY,epoch TEXT,revision INT,reason TEXT,record_json TEXT);
  ''')
  w=Physical(code,work/'C6B_ORIGIN_SESSION')
  e1,stages=paid(c,w,'B:E1',E1,'E1_SOURCE')
  src,cp=checkpoint_b(c,w,e1,stages)
  e2,_=paid(c,w,'B:E2',E2,'E2_REFERENCE')
  ck(e1['label']=='ALLOW' and e2['label']=='DENY','E1_E2_PHYSICAL_CONTRAST')
  cp3=paid_cp3(c,w,e1,stages)
  obs=[(E1,e1['label']),(E2,e2['label']),(cp3['coord'],cp3['label'])]
  ck(fit(initial(G1),obs)==[],'OLD_GRAMMAR_FALSIFIED')
  generated,plan=synthesize(obs[:2],G1)
  ck(len(generated)==252 and plan['axes']==['amount','credit'],'CONSTRUCTED_MODELS')
  hs=fit(generated,obs)
  counts=[len(generated),len(hs)];checkpoints=[3]
  for i in range(7):
   q=choose(hs,obs,G1);ck(q is not None,'ADAPTIVE_POINT_'+str(i))
   if i==0:
    rr,_=paid(c,w,'B:PROBE:0',q,'PAID_CP1_PROBE',(src,cp[1]));checkpoints.append(1)
   else:rr,_=paid(c,w,f'B:PROBE:{i}',q,'PAID_ADAPTIVE')
   obs.append((q,rr['label']));hs=fit(hs,obs);counts.append(len(hs))
  ck(len(hs)==2 and all(h['axis']=='credit' for h in hs),'TWO_H_BEFORE_PUBLICATION')
  hs=validation(c,w,hs,obs,'ALLOW')
  hs=validation(c,w,hs,obs,'DENY')
  ck(len(hs)==2,'VALIDATION_MUST_KEEP_TWO')
  fam21=start_root(c,w,hs,obs)
  ca21=fresh_proof(c,w,21,hs,fam21,'ALLOW',B_ALLOW)
  cd21=fresh_proof(c,w,21,hs,fam21,'DENY',B_DENY)
  old_den=first_novel(c,B_DENY);ck(old_den is not None,'OLD_DENY_POINT')
  ck(issue(c,w,21,hs,cd21,old_den,'B:REV21:DENY'),'OLD_DENY_ISSUE')
  ck(deliver(db,'B:REV21:DENY')['status']=='DELIVERED','OLD_DENY_DELIVERY')
  post(c,w,'B:REV21:DENY')
  old_pending=first_novel(c,B_ALLOW);ck(old_pending is not None,'OLD_PENDING_POINT')
  ck(issue(c,w,21,hs,ca21,old_pending,'B:REV21:PENDING'),'OLD_PENDING_ISSUE')
  # Real CP2 differentiates two prior physical-model hypotheses.
  q=choose(hs,obs,G1);ck(q is not None and consensus(hs,q) is None,'CP2_DISAGREEMENT')
  dispute,_=paid(c,w,'B:CP2:DISPUTE',q,'REAL_PAID_CP2_DISCRIMINATOR',(src,cp[2]));checkpoints.append(2)
  obs.append((q,dispute['label']));winner=fit(hs,obs)
  ck(len(winner)==1,'CP2_MUST_RESOLVE')
  race=work/'B_RACE';race.mkdir(exist_ok=False)
  raceplan=race/'PLAN.json'
  raceplan.write_text(js({'epoch':w.epoch,'code_sha':w.code_sha,'parent':fam21,
                          'models':winner,'observations':obs})+'\n')
  lateplan=race/'LATE_ISSUER.json'
  lateplan.write_text(js({'epoch':w.epoch,'revision':21,'cert':ca21,'coord':old_pending,
                          'label':'ALLOW','rid':'B:LATE_STALE'})+'\n')
  late_ready=race/'ISSUER_READY.json';late_go=race/'ISSUER_GO';late_result=race/'ISSUER_RESULT.json'
  iss=spawn(code,'ISSUER_C6B.py',[
      '--db',str(db),'--code',str(code),'--plan',str(lateplan),
      '--ready',str(late_ready),'--go',str(late_go),'--result',str(late_result)])
  actors.append(iss)
  ck(ready(iss,late_ready)['stage']=='PROOF_VERIFIED_PREFLIGHT','ISSUER_PREFLIGHT_REAL')
  go=race/'FAMILY_GO';results=[];family_procs=[]
  for tag in ('A','B'):
   rdy=race/f'FAMILY_{tag}_READY.json';result=race/f'FAMILY_{tag}_RESULT.json'
   proc=spawn(code,'FAMILY_ACTOR_C6B.py',[
       '--db',str(db),'--plan',str(raceplan),'--name',tag,'--ready',str(rdy),
       '--go',str(go),'--result',str(result)])
   actors.append(proc);family_procs.append(proc)
  for tag,proc in zip(('A','B'),family_procs):
   ck(ready(proc,race/f'FAMILY_{tag}_READY.json')['stage']=='PREFLIGHT','FAMILY_PREFLIGHT')
  go.write_text('GO\n')
  for proc in family_procs:results.append(finish(proc))
  ck(sorted(x['status'] for x in results)==['PUBLISHED','REJECTED_STALE'],'EXACT_ONE_CAS_WINNER')
  win=next(x for x in results if x['status']=='PUBLISHED')
  ck(c.execute("SELECT epoch,revision,status FROM fences WHERE tenant='MESH_2'").fetchone()['revision']==22,'REV22_ACTIVE')
  ck(c.execute("SELECT status FROM a_family WHERE id=?",(fam21,)).fetchone()[0]=='REVOKED','PARENT_REVOKED')
  ck(c.execute("SELECT status FROM effects WHERE id='B:REV21:PENDING'").fetchone()[0]=='CANCELLED','PENDING_CANCELLED')
  late_go.write_text('GO\n');late=finish(iss)
  ck(late['status']=='DENIED_STALE_AFTER_PREFLIGHT','ISSUER_RACE_NOT_FENCED')
  ck(c.execute("SELECT id FROM effects WHERE id='B:LATE_STALE'").fetchone() is None,'STALE_EFFECT_EXISTED')
  ck(deliver(db,'B:REV21:PENDING')['status']=='DENIED','STALE_DELIVERY')
  fid=win['family_id']
  ca22=fresh_proof(c,w,22,winner,fid,'ALLOW',ALLOW_NEW)
  cd22=fresh_proof(c,w,22,winner,fid,'DENY',DENY_NEW)
  delivered=[]
  for lab,cert,box in [('ALLOW',ca22,ALLOW_NEW),('DENY',cd22,DENY_NEW)]:
   pt=first_novel(c,box);ck(pt is not None,'FRESH_POINT_'+lab)
   rid='B:REV22:'+lab
   ck(issue(c,w,22,winner,cert,pt,rid),'REV22_ISSUE_'+lab)
   ck(deliver(db,rid)['status']=='DELIVERED','REV22_DELIVER_'+lab)
   post(c,w,rid)
   delivered.append(rid)
  def end():
   c.execute("UPDATE a_family SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
   c.execute("UPDATE a_child SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
   c.execute("UPDATE a_cert SET status='REVOKED' WHERE epoch=? AND status='ACTIVE'",(w.epoch,))
   c.execute("UPDATE fences SET status='OFF' WHERE tenant='MESH_2' AND epoch=? AND revision=22",(w.epoch,))
   ck(c.execute('SELECT changes()').fetchone()[0]==1,'END_CAS')
   event(c,'B_RESEARCH_END','MESH_2',{'rev':22})
  atom(c,end)
  ck(not issue(c,w,22,winner,ca22,first_novel(c,ALLOW_NEW),'B:END_DENIED'),'END_NOT_CLOSED')
  ck(tuple(c.execute("SELECT * FROM fences WHERE tenant='MESH_1'").fetchone())==control,'CONTROL_ISOLATION')
  ck(c.execute('SELECT count(*) FROM events WHERE seq<=?',(historical_count,)).fetchone()[0]==historical_count,'PARENT_COUNT')
  ck(dg([list(r) for r in c.execute('SELECT * FROM events WHERE seq<=? ORDER BY seq',(historical_count,))])==historic_hash,'PARENT_IMMUTABLE')
  ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','POST_DB')
  report={'status':'PASS_LOCAL_C6B_NATIVE_CP3_FAMILY_CAS',
    'parent_sha256':PARENT_SHA,'historical_events':historical_count,'historical_digest':historic_hash,
    'new_http_events':len(w.http.events),'physical_origins':c.execute('SELECT count(*) FROM a_paid WHERE epoch=?',(w.epoch,)).fetchone()[0],
    'cp_stages_live':checkpoints,'original_flow_adapter_selected_cp3':True,'cp3_suffix':['opaque_origin'],
    'synthetic_candidates':len(generated),'hypothesis_counts':counts,'family_sizes':[len(hs),len(winner)],
    'family_revisions':[21,22],'race_results':results,'late_issuer':late,
    'paid_cp2_resolves':True,'rev21_pending_cancelled':True,'receiver_new':3,'post_matches':3,
    'control_tenant_unchanged':True,'parent_history_immutable':True,
    'limitations':['PARENT_C6A_NATIVE_LEDGER_COPY_NOT_ORIGINAL_PROCESS','KNOWN_PRIVATE_GRAPH_POLICY_FOR_CERTIFICATION',
       'TRUSTED_ONE_HOST_SQLITE','CP3_ORIGINAL_ADAPTER_ON_FRESH_SOURCE','CONCURRENT_FAMILY_CAS_TWO_PROCESSES_NOT_EXHAUSTIVE',
       'LATE_ISSUE_PREFLIGHT_CONTROLLED_ORDER','BOUNDED_OPERATOR_LANGUAGE','NO_DISTRIBUTED_ATTESTATION',
       'NO_BENCHMARK_OR_UNIQUE_ADVANTAGE_COMPARISON','NOT_FULL_P1']}
  (work/'REPORT_C6B.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
  print(js(report),flush=True)
 finally:
  for proc in actors:
   if proc.poll() is None:proc.kill();proc.wait()
  if w is not None:w.stop()
  c.close()

if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--work',required=True);a.add_argument('--code',required=True)
 x=a.parse_args();run(x.work,x.code)
