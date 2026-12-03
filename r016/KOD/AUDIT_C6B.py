"""Independent C6B offline audit: replay evidence, independently recompute
flow with Edmonds-Karp and reconstruct synthesized hypotheses. No RUN_C6B,
FAMILY_ACTOR_C6B or ISSUER_C6B import. Parent archives read-only.
"""
from __future__ import annotations
import argparse,ast,hashlib,itertools,json,sqlite3,tempfile,zipfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C5X import materialize,primal
from COMMON_C5P import G1,AX,inside,graph

PARENT_ID='P1_R070C6B_C6A_AUDIT_RECOVERY_R001R1_20261031'
PARENT_SHA='12b8b0d87b940be02daca2bb3c426587afb63084fafb45022701a5a8555b41b9'
B_ALLOW={'balance':[69,70],'credit':[29,30],'amount':[27,28],'vip':True}
B_DENY={'balance':[63,64],'credit':[20,21],'amount':[30,31],'vip':True}
ALLOW_NEW={'balance':[68,70],'credit':[29,30],'amount':[27,30],'vip':True}
DENY_NEW={'balance':[63,64],'credit':[20,27],'amount':[27,32],'vip':True}

def js(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(o):return hashlib.sha256(js(o).encode()).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
def ck(v,msg):
 if not v:raise AssertionError('AUDIT_C6B_'+msg)
def allrows(c,table,where='',params=()):return [tuple(r) for r in c.execute('SELECT * FROM '+table+' '+where,params)]
def points(box):
 for b,c,a in itertools.product(*(range(box[k][0],box[k][1]+1) for k in AX)):
  yield {'balance':b,'credit':c,'amount':a,'vip':True}
def pred(h,p):
 v=p['vip'] and p['balance']>=h['b'] and p['balance']+p['credit']-p['amount']>=h['t']
 if h['kind']=='SYNTH_FEATURE':v=v and p[h['axis']]>=h['q']
 return 'ALLOW' if v else 'DENY'
def agree(hs,p):
 if not hs:return None
 vals={pred(h,p) for h in hs}
 return next(iter(vals)) if len(vals)==1 else None
def lab(pol,p):
 return 'ALLOW' if p['vip'] and p['balance']>=pol['balance_floor'] and p['balance']+p['credit']-p['amount']>=pol['combined_floor'] and p['credit']>=pol['credit_floor'] else 'DENY'
def collect_models(e1,e2):
 a,ya=e1;b,yb=e2
 ck((ya,yb)==('ALLOW','DENY') and a['balance']==b['balance'] and a['balance']+a['credit']-a['amount']==b['balance']+b['credit']-b['amount'],'COLLISION')
 result=[]
 for axis in ('amount','credit'):
  ck(a[axis]>b[axis],'INFERRED_AXIS_DIRECTION_'+axis)
  for q in range(b[axis]+1,a[axis]+1):
   for bb in range(G1['balance'][0],min(G1['balance'][1],a['balance'])+1):
    for t in range(max(0,a['balance']+a['credit']-a['amount']-6),a['balance']+a['credit']-a['amount']+1):
     h={'id':f'SYN_{axis}_{bb}_{t}_{q}','kind':'SYNTH_FEATURE','axis':axis,'b':bb,'t':t,'q':q}
     if pred(h,a)==ya and pred(h,b)==yb:result.append(h)
 return sorted(result,key=lambda h:h['id'])
def fit(models,obs):return [h for h in models if all(pred(h,p)==y for p,y in obs)]
def chooser(models,obs):
 seen={tuple(q[k] for k in AX) for q,_ in obs};best=None
 for p in points(G1):
  if tuple(p[k] for k in AX) in seen:continue
  yes=sum(pred(h,p)=='ALLOW' for h in models);no=len(models)-yes
  if not yes or not no:continue
  rank=(-min(yes,no),-yes*no,p['amount'],-p['credit'],p['balance'])
  if best is None or rank<best[0]:best=(rank,p)
 return best[1] if best else None

def parent_copy(parent,code):
 ck(sha(parent.read_bytes())==PARENT_SHA,'PARENT_SHA')
 with zipfile.ZipFile(parent) as z:
  ck(z.testzip() is None,'PARENT_CRC');ns=z.namelist();pre=PARENT_ID+'/'
  man=json.loads(z.read(pre+'MANIFEST_RESULT_SHA256.json'))
  ck(len(man)==294 and set(ns)=={pre+x for x in man}|{pre+'MANIFEST_RESULT_SHA256.json'},'PARENT_MANIFEST_SCOPE')
  for rel,v in man.items():
   b=z.read(pre+rel)
   ck(len(b)==v['bytes'] and sha(b)==v['sha256'],'PARENT_MANIFEST_'+rel)
   if rel.startswith('KOD/'):
    ck((code/rel[4:]).read_bytes()==b,'PARENT_CODE_'+rel)
  return z.read(pre+'WYNIKI/WORK/LIVE.sqlite')

def audit(work,code,parent,deep=True):
 work=Path(work);code=Path(code);p=Path(parent)
 olddb=parent_copy(p,code)
 with tempfile.TemporaryDirectory(prefix='C6B_AUDIT_PARENT_') as td:
  oldpath=Path(td)/'original.sqlite';oldpath.write_bytes(olddb)
  old=sqlite3.connect(oldpath);old.row_factory=sqlite3.Row
  c=sqlite3.connect(work/'LIVE.sqlite');c.row_factory=sqlite3.Row
  try:
   ck(c.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
   before=allrows(old,'events','ORDER BY seq')
   ck(len(before)==466 and before==allrows(c,'events','WHERE seq<=466 ORDER BY seq'),'IMMUTABLE_EVENTS')
   for t in ('a_paid','a_cp','a_family','a_child','a_cert','a_issue','a_post','a_denial','a_crash'):
    history=allrows(old,t,'ORDER BY rowid')
    ck(history==allrows(c,t,'ORDER BY rowid LIMIT ?', (len(history),)),'IMMUTABLE_HISTORICAL_'+t)
   for t in ('effects','receiver','effect_kinds','delivery_receipts'):
    history=allrows(old,t,'ORDER BY rowid')
    ck(history==allrows(c,t,'ORDER BY rowid LIMIT ?', (len(history),)),'IMMUTABLE_EFFECTS_'+t)
   ck(allrows(old,'fences',"WHERE tenant='MESH_1'")==allrows(c,'fences',"WHERE tenant='MESH_1'"),'CONTROL_TENANT')
   f=c.execute("SELECT * FROM fences WHERE tenant='MESH_2'").fetchone()
   ck(f['revision']==22 and f['status']=='OFF','FINAL_FENCE_OFF')
   report=json.loads((work/'REPORT_C6B.json').read_text())
   ck(report['status']=='PASS_LOCAL_C6B_NATIVE_CP3_FAMILY_CAS' and report['historical_events']==466 and report['parent_sha256']==PARENT_SHA and report['receiver_new']==3,'REPORT_STATUS')
   epoch=c.execute('SELECT epoch FROM b_cp3').fetchone()[0]
   ck(f['epoch']==epoch,'NEW_EPOCH_BIND')
   ready=json.loads((work/'C6B_ORIGIN_SESSION/READY.json').read_text())
   end=json.loads((work/'C6B_ORIGIN_SESSION/END.json').read_text())
   code_sha=sha((code/'SERVICE_C5Y.py').read_bytes())
   ck(ready['service_sha256']==code_sha==end['code_sha'] and ready['service_pid']==end['service_pid'] and end['exit']==0,'PINNED_ORIGIN_SESSION')
   ck(epoch==dg({'nonce':ready['session_nonce'],'code':code_sha,'mode':'CREDIT_INTERACTION'})==end['epoch'],'EPOCH_HASH')
   events=[json.loads(x) for x in (work/'C6B_ORIGIN_SESSION/HTTP.jsonl').read_text().splitlines()]
   receipts=[json.loads(x) for x in (work/'C6B_ORIGIN_SESSION/ORIGIN_CERTIFICATES.jsonl').read_text().splitlines()]
   ck(len(events)==86 and end['events']==len(events) and all(x['seq']==i for i,x in enumerate(events,1)),'HTTP_SEQUENCE')
   paid=list(c.execute('SELECT * FROM a_paid WHERE epoch=? ORDER BY seq_end',(epoch,)))
   ck(len(paid)==20 and len(receipts)==20,'PHYSICAL_PAID_COUNT')
   policytree=ast.parse((code/'SERVICE_C5Y.py').read_text());prows=[ast.literal_eval(n.value) for n in ast.walk(policytree) if isinstance(n,ast.Assign) and any(isinstance(v,ast.Name) and v.id=='private' for v in n.targets)]
   ck(len(prows)==1,'POLICY_AST');pol=prows[0]
   proto=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=proto['profile_definitions']['MESH_2']
   origins=0;totalflow=0
   for r in paid:
    d=json.loads(r['payload']);q=json.loads(r['coord']);request=d['request'];prepared=d['prepared'];response=d['response'];receipt=d['origin_receipt']
    ck(r['receipt_sha']==dg(d) and q==prepared['opaque_payload'] and r['label']==response['result']==receipt['final_label']==lab(pol,q),'PAID_LABEL_AND_COORD')
    ck(d['wire_event']==events[r['seq_end']-1] and events[r['seq_end']-1]['service']=='opaque_origin','PAID_WIRE')
    ck(receipt==receipts[response['receipt_id']-1] and receipt['request']==request and prepared['request']==request,'PHYSICAL_RECEIPT_REQUEST')
    ck(receipt['graph_sha256']==prepared['graph_sha256'] and prepared['flow_graph']==graph(spec,q),'PHYSICAL_PREPARED_GRAPH')
    if deep:
     primal(prepared['flow_graph'],receipt);totalflow+=1
    origins+=1
   stage=c.execute('SELECT * FROM b_cp3').fetchall()
   ck(len(stage)==1 and stage[0]['id']=='B:CP3:AMOUNT31' and stage[0]['stage']==3,'CP3_SOURCE_STAGE')
   cp=stage[0];plan=json.loads(cp['selection_json']);catalog=json.loads(cp['catalog_json'])
   ck(plan['engine']=='FROZEN_FLOW_ADAPTER_CHECK_PROBE_AND_INHERITED_SELECT' and plan['selected']=='B:SOURCE:CP3' and plan['candidates'][0]['stage']==3,'ORIGINAL_CP3_SELECTED')
   ck([q['stage_index'] for q in catalog]==[1,2,3] and cp['seq_start']==cp['seq_end'],'CP3_CATALOG_AND_SINGLE_SUFFIX')
   ck(events[cp['seq_start']-1]['service']=='opaque_origin' and paid[2]['id']=='B:CP3:AMOUNT31','CP3_ONLY_ORIGIN_EVENT')
   ck([r['reason'] for r in paid if r['id']=='B:PROBE:0']==['PAID_CP1_PROBE'] and [r['reason'] for r in paid if r['id']=='B:CP2:DISPUTE']==['REAL_PAID_CP2_DISCRIMINATOR'],'CP1_CP2_LIVE')
   ck(next(r for r in paid if r['id']=='B:PROBE:0')['seq_end']-next(r for r in paid if r['id']=='B:PROBE:0')['seq_start']+1==3,'CP1_SUFFIX')
   ck(next(r for r in paid if r['id']=='B:CP2:DISPUTE')['seq_end']-next(r for r in paid if r['id']=='B:CP2:DISPUTE')['seq_start']+1==2,'CP2_SUFFIX')
   e1=next(r for r in paid if r['id']=='B:E1');e2=next(r for r in paid if r['id']=='B:E2');e3=next(r for r in paid if r['id']=='B:CP3:AMOUNT31')
   obs=[(json.loads(r['coord']),r['label']) for r in (e1,e2,e3)]
   models=collect_models(obs[0],obs[1]);ck(len(models)==252,'CONSTRUCTIVE_252')
   models=fit(models,obs)
   counts=[252,len(models)]
   for i in range(7):
    r=next(r for r in paid if r['id']==f'B:PROBE:{i}')
    expected=chooser(models,obs)
    ck(json.loads(r['coord'])==expected,'ADAPTIVE_POINT_'+str(i))
    obs.append((expected,r['label']));models=fit(models,obs);counts.append(len(models))
   ck(counts==[252,216,108,54,27,15,9,5,2],'ADAPTIVE_RECONSTRUCTION')
   hs21=models
   for kind in ('ALLOW','DENY'):
    r=next(r for r in paid if r['id']=='B:VALIDATE:'+kind)
    ck(agree(hs21,json.loads(r['coord']))==r['label']==kind,'VALIDATION_'+kind)
    obs.append((json.loads(r['coord']),r['label']))
   fam=list(c.execute('SELECT * FROM a_family WHERE epoch=? ORDER BY revision',(epoch,)))
   ck(len(fam)==2 and [f['revision'] for f in fam]==[21,22] and [len(json.loads(f['models'])) for f in fam]==[2,1] and all(r['status']=='REVOKED' for r in fam),'TWO_FAMILY_REVISIONS')
   ck(json.loads(fam[0]['models'])==hs21 and json.loads(fam[0]['observations'])==[[p,y] for p,y in obs],'FIRST_FAMILY_EVIDENCE')
   ck(fam[0]['parent_id']==old.execute('SELECT id FROM a_family WHERE revision=20').fetchone()[0] and fam[1]['parent_id']==fam[0]['id'],'FAMILY_PARENT_LINK')
   dispute=next(r for r in paid if r['id']=='B:CP2:DISPUTE')
   pt=json.loads(dispute['coord']);ck(agree(hs21,pt) is None and pt==chooser(hs21,obs),'DISPUTE_PROSPECTIVE')
   obs.append((pt,dispute['label']));hs22=fit(hs21,obs)
   ck(len(hs22)==1 and json.loads(fam[1]['models'])==hs22 and json.loads(fam[1]['observations'])==[[p,y] for p,y in obs],'SECOND_FAMILY_PAID_EVIDENCE')
   race=(work/'B_RACE');ra=json.loads((race/'FAMILY_A_RESULT.json').read_text());rb=json.loads((race/'FAMILY_B_RESULT.json').read_text())
   ck(sorted([ra['status'],rb['status']])==['PUBLISHED','REJECTED_STALE'] and ra['pid']!=rb['pid'] and ra['pid']>0 and rb['pid']>0,'REAL_TWO_PROCESS_CAS')
   win=ra if ra['status']=='PUBLISHED' else rb
   ck(win['family_id']==fam[1]['id'] and fam[1]['derivation']==win['reason'],'CAS_WINNER_BIND')
   for tag,r in [('A',ra),('B',rb)]:
    ready=json.loads((race/f'FAMILY_{tag}_READY.json').read_text())
    ck(ready['pid']==r['pid'] and ready['stage']=='PREFLIGHT' and ready['proposal']==tag,'REAL_FAMILY_PROCESS_MARKER')
   ck((race/'FAMILY_GO').read_text()=='GO\n','FAMILY_RELEASE_BARRIER')
   ck(c.execute("SELECT count(*) FROM events WHERE op='B_FAMILY_RACE_REJECTED'").fetchone()[0]==1,'EXACT_ONE_RACE_REJECTION_EVENT')
   ck(c.execute("SELECT count(*) FROM events WHERE op='A_FAMILY_PUBLISHED' AND rid=?",(fam[1]['id'],)).fetchone()[0]==1,'EXACT_ONE_FAMILY_PUBLICATION_EVENT')
   late=json.loads((race/'ISSUER_RESULT.json').read_text())
   ck(late['status']=='DENIED_STALE_AFTER_PREFLIGHT' and late['preflight_revision']==21 and late['final_revision']==22,'STALE_ISSUER_FENCE')
   marker=json.loads((race/'ISSUER_READY.json').read_text())
   ck(marker['pid']==late['pid'] and marker['stage']=='PROOF_VERIFIED_PREFLIGHT' and marker['revision']==21,'PROOF_VERIFIED_ISSUER_PREFLIGHT')
   ck((race/'ISSUER_GO').read_text()=='GO\n' and c.execute("SELECT count(*) FROM events WHERE op='B_LATE_ISSUE_DENIED' AND rid='B:LATE_STALE'").fetchone()[0]==1,'LATE_DENIAL_AUDITED')
   ck(c.execute("SELECT count(*) FROM effects WHERE id='B:LATE_STALE'").fetchone()[0]==0 and c.execute("SELECT count(*) FROM a_issue WHERE id='B:LATE_STALE'").fetchone()[0]==0,'STALE_NO_EFFECT')
   ck(tuple(c.execute("SELECT status,ack FROM effects WHERE id='B:REV21:PENDING'").fetchone())==('CANCELLED',0),'OLD_PENDING_CANCELLED')
   children=list(c.execute('SELECT * FROM a_child WHERE epoch=?',(epoch,)))
   certs=list(c.execute('SELECT * FROM a_cert WHERE epoch=?',(epoch,)))
   ck(len(children)==len(certs)==4 and all(r['status']=='REVOKED' for r in children+certs),'CHILD_CERT_FINAL_REVOKKED')
   region=0
   for r in certs:
    pf=json.loads(r['proof']);box=json.loads(r['box'])
    f=next(x for x in fam if x['revision']==r['revision'])
    hs=json.loads(f['models']);child=next(x for x in children if x['id']==r['child_id'])
    ck(pf['epoch']==epoch and pf['revision']==r['revision'] and pf['H_sha256']==dg([{'id':f'C_{h["b"]}_{h["t"]}_{h["q"]}','kind':'REL_CREDIT','b':h['b'],'t':h['t'],'q':h['q']} for h in hs]) and pf['G1_sha256']==dg(G1),'PROOF_ID_AND_MODEL')
    ck(pf['source_id']==child['source_id'] and r['label']==child['label']==pf['label'] and pf['box']==box,'CHILD_SOURCE_PROOF_BIND')
    s=next(x for x in paid if x['id']==pf['source_id'])
    ck(r['label']==s['label'] and json.loads(s['coord']) in list(points(box)),'SOURCE_WITHIN_BOX')
    ck(all(inside(q,G1) and lab(pol,q)==r['label'] and agree(hs,q)==r['label'] for q in points(box)),'CERTIFIED_UNIFORM_REGION')
    ck(pf['source_receipt_sha']==s['receipt_sha'] and pf['service_sha256']==code_sha,'PROOF_SOURCE_SHA')
    ck(r['id']==dg(pf),'PROOF_DIGEST')
    region+=len(list(points(box)))
   issues=list(c.execute('SELECT * FROM a_issue WHERE epoch=?',(epoch,)))
   ck(len(issues)==4 and {r['id'] for r in issues}=={'B:REV21:DENY','B:REV21:PENDING','B:REV22:ALLOW','B:REV22:DENY'},'FOUR_ISSUES')
   prior_semantics=set()
   for table in ('paid','w_paid','x_paid','y_paid','z_paid','a_paid','effects','w_issues','x_issue','y_issue','z_issue','a_issue'):
    try:
     for (q,) in old.execute('SELECT coord FROM '+table):
      v=json.loads(q);prior_semantics.add(tuple(v[k] for k in AX))
    except sqlite3.OperationalError:pass
   for r in issues:
    pt=json.loads(r['coord'])
    ck(tuple(pt[k] for k in AX) not in prior_semantics,'NONEXACT_NEW_SEMANTICS')
    family=next(f for f in fam if f['revision']==r['revision'])
    crt=next(v for v in certs if v['id']==r['cert'])
    ck(crt['revision']==r['revision'] and crt['label']==r['label'] and inside(pt,json.loads(crt['box'])) and agree(json.loads(family['models']),pt)==r['label'],'ISSUE_FAMILY_CERT_LABEL')
    matches=[e for e in events if e['service']=='prepare' and e['response'].get('request',{}).get('request_id')=='MESH_2::M3B::'+r['id']]
    ck(len(matches)==1 and dg(matches[0]['response'])==r['prepared_sha'] and matches[0]['response']['opaque_payload']==pt,'DUAL_PREPARED_ISSUE_PROOF')
   receiver_ids={'B:REV21:DENY','B:REV22:ALLOW','B:REV22:DENY'}
   ck({r['id'] for r in c.execute('SELECT * FROM receiver WHERE id LIKE "B:%"')}==receiver_ids,'THREE_DURABLE_EFFECTS')
   post=list(c.execute('SELECT * FROM a_post WHERE issue_id LIKE "B:%"'))
   ck(len(post)==3,'THREE_PAID_POSTS')
   ev=list(c.execute('SELECT seq,op,rid FROM events WHERE seq>466 ORDER BY seq'))
   for rid in receiver_ids:
    ef=c.execute('SELECT * FROM effects WHERE id=?',(rid,)).fetchone()
    ck(ef['status']=='ACKED' and ef['ack']==1 and ef['label']==c.execute('SELECT label FROM receiver WHERE id=?',(rid,)).fetchone()[0],'ACKED_CONTENT_MATCH')
    receipt=c.execute('SELECT payload,sha256 FROM delivery_receipts WHERE id=?',(rid,)).fetchone()
    expected={k:(json.loads(ef[k]) if k=='coord' else ef[k])
              for k in ('id','tenant','epoch','revision','cert_id','coord','label','h_sha')}
    ck(receipt and receipt['payload']==js(expected) and dg(expected)==receipt['sha256'],'DURABLE_RECEIPT')
    pr=next(x for x in post if x['issue_id']==rid)
    ck(pr['label']==ef['label'] and any(q['receipt_sha']==pr['receipt_sha'] and q['reason']=='POST_ISSUE' for q in paid),'PAID_POST_MATCH')
    issued=next(row[0] for row in ev if row[1]=='A_ISSUED_PENDING' and row[2]==rid)
    acked=next(row[0] for row in ev if row[1] in ('Q_ACK_COMMITTED','Q_ACK_REPEAT') and row[2]==rid)
    checked=next(row[0] for row in ev if row[1]=='A_POST_MATCH' and row[2]==rid)
    ck(issued<acked<checked,'ISSUE_ACK_POST_CHRONOLOGY')
   ck(c.execute("SELECT status FROM effects WHERE id='B:REV21:PENDING'").fetchone()[0]=='CANCELLED','CANCELLED_REMINS_CANCELLED')
   result={'status':'PASS_INDEPENDENT_OFFLINE_C6B','parent_sha256':PARENT_SHA,
      'historic_events':466,'current_epochs':1,'graph_origins_independently_checked':origins,
      'full_flow_recomputed':totalflow,'http_events':len(events),'cp3_stage':3,
      'cp1_cp2_cp3_physical':True,'generated_models':252,'family_counts':[2,1],
      'two_process_cas_exact_winner':True,'late_preflight_denied':True,
      'certified_points_checked':region,'new_issued':4,'durable_new_effects':3,
      'paid_after_delivery_matches':3,'trust_scope':'LOCAL_PINNED_GRAPH_POLICY_ONE_SQLITE_NOT_DISTRIBUTED'}
   (work/'AUDIT_RESULT_C6B.json').write_text(js(result)+'\n')
   print(js(result),flush=True)
   return result
  finally:c.close();old.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();
 for x in ('work','code','parent'):p.add_argument('--'+x,required=True)
 a=p.parse_args();audit(a.work,a.code,a.parent)
