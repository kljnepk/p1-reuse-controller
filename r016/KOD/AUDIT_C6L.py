"""Independent C6L audit. Imports only historical mathematical auditors.
No controller, runtime adapter, kernel, service or live learner is imported.
Reconstructs source evidence, delta interventions, H, receipts and restart chronology.
"""
from __future__ import annotations
import argparse,ast,base64,collections,hashlib,hmac,itertools,json,sqlite3,sys,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6K import models_old,pred,fit,synth,region,truth

PARENT='P1_R070C6M_C6K_ATOMIC_YCHILD_LEASE_R001_20261105'
PIN='cfe9e33dd798d47c27e8e56c89c9e89088f735a55b145c74e3305d3b0e4b4bf5'
FIELDS=(('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved'))
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(x,m):
 if not x:raise AssertionError('AUDIT_C6L_'+m)
def lines(p):return [json.loads(x) for x in Path(p).read_text().splitlines()]
def validmac(key,receipt):
 return hmac.compare_digest(receipt['mac'],hmac.new(key,js({k:v for k,v in receipt.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest())
def parent_check(parent,code):
 ck(sha(parent.read_bytes())==PIN,'PARENT_SHA')
 with zipfile.ZipFile(parent) as z:
  ns=z.namelist();pre=PARENT+'/';man=json.loads(z.read(pre+'MANIFEST_RESULT_SHA256.json'))
  ck(len(man)==321 and len(ns)==322 and z.testzip() is None and set(ns)=={pre+n for n in man}|{pre+'MANIFEST_RESULT_SHA256.json'},'PARENT_SCOPE_CRC')
  count=0
  for n,m in man.items():
   data=z.read(pre+n);ck(len(data)==m['bytes'] and sha(data)==m['sha256'],'PARENT_MEMBER')
   if n.startswith('KOD/'):
    ck((code/n[4:]).read_bytes()==data,'PARENT_SOURCE_'+n);count+=1
  ck(count==286,'PARENT_SOURCE_COUNT')

def audit(work,code,parent,deep=True):
 work=Path(work);code=Path(code);parent_check(Path(parent),code)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
 jc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jc.row_factory=sqlite3.Row
 try:
  for db in (c,sc,jc):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'FINAL_EPOCH_OFF')
  for d,name in [('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6K.py')]:
   ck(eps[d]['source_sha']==sha((code/name).read_bytes()),'SERVICE_PIN_'+d)
  report=json.loads((work/'RUN_REPORT_C6L.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6L_DURABLE_AUTOMATIC_CAUSAL_CYCLES' and report['parent_sha256']==PIN,'RUN_REPORT')
  ck(report['controller_source_sha256']==sha((code/'CONTROLLER_C6L.py').read_bytes()),'CONTROLLER_SOURCE')
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
  for i,e in enumerate(events,1):
   ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN')
   prev=e['digest']
  byop=collections.defaultdict(list)
  for e in events:byop[e['op']].append(e)
  gr=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gp=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');gw=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sr=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');sw=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  jr=lines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jw=lines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  ck(len(gp)==49 and len(gr)==48 and len(sr)==47 and len(jr)==38,'PHYSICAL_COUNTS')
  gb={r['id']:r for r in gr};sb={r['id']:r for r in sr};jb={r['id']:r for r in jr}
  ck(len(gb)==len(gr) and len(sb)==len(sr) and len(jb)==len(jr),'NO_DUPLICATE_PHYSICAL_IDS')
  sqlrows={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')};joinrows={r['request_id']:r for r in jc.execute('SELECT * FROM physical')}
  ck(len(sqlrows)==len(sr) and len(joinrows)==len(jr),'BACKEND_ROW_COUNTS')
  skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  je=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(je['expired_key_hex'])
  ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and je['final_phase']==2,'SESSION_KEYS_GENERATION')
  prot=json.loads((code/'INPUTS/PROTOCOL_M3B.json').read_text());spec=prot['profile_definitions'][prot['tenants']['MESH_2']]
  for w in gw:
   wire=base64.b64decode(w['response_wire_b64'])
   ck(sha(wire)==w['response_sha'] and json.loads(wire)==w['response'] and dg(w['payload'])==w['request_sha'],'GRAPH_RAW_WIRE_DIGESTS')
  # Independently recompute EVERY native graph receipt, including CP1 fallback fixture.
  for index,o in enumerate(gp,1):
   q={k:o['request'][k] for k in ('balance','credit','amount','vip')};graph=graph_from_spec(spec,q)
   flow=dinic(graph) if deep else o['max_flow']
   label='ALLOW' if q['vip'] and flow>=q['amount'] and q['balance']>=65 and q['balance']+q['credit']-q['amount']>=61 else 'DENY'
   ck(o['receipt']==index and o['max_flow']==flow and o['graph_sha256']==dg(graph) and o['final_label']==label,'GRAPH_DINIC')
   cap=collections.Counter();fl=collections.Counter();balance=[0]*graph['n']
   for u,v,x in graph['edges']:cap[u,v]+=x
   for u,v,x in o['edge_flows']:
    ck(x>=0,'GRAPH_FLOW_NONNEGATIVE');fl[u,v]+=x;balance[u]+=x;balance[v]-=x
   ck(all(e in cap and x<=cap[e] for e,x in fl.items()) and all(balance[n]==(flow if n==graph['source'] else -flow if n==graph['sink'] else 0) for n in range(graph['n'])),'GRAPH_FEASIBLE_FLOW')
  for r in gr:
   o=r['origin_receipt'];ck(gp[o['receipt']-1]==o and r['epoch']==eps['GRAPH']['epoch'] and o['final_label']==r['label'],'GRAPH_PHYSICAL_RECORD')
   ck(all(o['request'][f]==r['coord'][f] for f in ('balance','credit','amount','vip')),'GRAPH_REQUEST_COORD')
   span=gw[r['wire_start']-1:r['wire_end']]
   expected=['opaque_origin'] if r['cp_stage']==3 else ['prepare','opaque_origin'] if r['cp_stage']==2 else ['normalize','context','prepare','opaque_origin']
   ck([e['service'] for e in span]==expected and span[-1]['response']['result']==r['label'],'GRAPH_REAL_CP_SUFFIX')
  for r in sr:
   q=r['coord'];o=r['origin_receipt'];row=sqlrows.get(r['id'])
   label='ALLOW' if q['stock']-q['reserved']-q['locked']>=q['requested'] else 'DENY'
   ck(row and row['decision']==r['label']==o['label']==label and all(row[k]==q[k] for k in q),'SQL_PHYSICAL_TRUTH')
   ck(o['sql_row_id']==row['id'] and o['epoch']==r['epoch']==eps['SQL']['epoch'] and validmac(skey,o),'SQL_MAC')
   traced=[w for w in sw if w['endpoint']=='/origin' and w['request']['id']==r['id']]
   ck(len(traced)==1 and traced[0]['response']==o and traced[0]['request']['q']==q,'SQL_WIRE')
   suffix=[w['endpoint'] for w in sw if w['request']['id']==r['id']]
   expected=['/origin'] if r['cp_stage']==3 else ['/prepare','/origin'] if r['cp_stage']==2 else ['/normalize','/prepare','/origin']
   ck(suffix==expected,'SQL_REAL_CP_SUFFIX')
  for r in jr:
   q=r['coord'];o=r['join_receipt'];row=joinrows.get(r['id']);g=r['graph_receipt'];s=r['sql_receipt'];p=o['phase']
   ck(gb.get(g['id'])==g and sb.get(s['id'])==s and g['coord']==q['graph'] and s['coord']==q['sql'],'JOIN_PARENT_EVIDENCE')
   ck(r['graph_receipt_sha']==dg(g) and r['sql_receipt_sha']==dg(s) and o['graph_receipt_sha']==dg(g) and o['sql_receipt_sha']==dg(s),'JOIN_PARENT_SHA')
   ck(row and row['receipt_sha']==dg(o) and row['coord']==js(q) and row['id']==o['seq'] and row['phase']==p and row['label']==o['label']==r['label']==truth(q,p,g['label'],s['label']),'JOIN_INDEPENDENT_TRUTH')
   ck(o['epoch']==eps['JOINT']['epoch'] and validmac(jkey,o) and validmac(jkey,o['lease']),'JOIN_MAC_LEASE')
   lease=o['lease'];ck(lease['monitor_id']==r['id'] and lease['monitor_seq']==row['id'] and lease['phase']==p and lease['epoch']==o['epoch'],'LEASE_FROM_PHYSICAL_QUERY')
   tw=[w for w in jw if w['op']=='/join' and w['request']['id']==r['id']]
   ck(len(tw)==1 and tw[0]['response']==o and tw[0]['request']['coord']==q,'JOIN_WIRE')
  # Authority records bind original response rows to current state and event chain.
  paid={r['id']:r for r in c.execute('SELECT * FROM paid')}
  for id,r in paid.items():
   receipt=json.loads(r['receipt']);expected=gb if r['domain']=='GRAPH' else sb if r['domain']=='SQL' else jb
   ck(expected.get(id)==receipt and r['coord']==js(receipt['coord']) and r['label']==receipt['label'] and r['receipt_sha']==dg(receipt),'AUTHORITY_PAID_BIND')
   ev=[e for e in byop['PAID'] if json.loads(e['payload']).get('id')==id]
   ck(len(ev)==1 and json.loads(ev[0]['payload'])=={'id':id,'coord':json.loads(r['coord']),'label':r['label'],'mode':r['mode'],'receipt_sha':r['receipt_sha']},'PAID_EVENT_BIND')
  def obs(ids):
   ck(all(i in paid and paid[i]['domain']=='JOINT' for i in ids),'H_PAID_ONLY')
   return [(json.loads(paid[i]['coord']),paid[i]['label']) for i in ids]
  repairs=list(c.execute('SELECT * FROM l_repairs ORDER BY rowid'));ck(len(repairs)==2 and all(r['stage']=='DONE' for r in repairs),'TWO_REPAIRS_COMPLETE')
  mask_counts=[];progress=[]
  for r in repairs:
   d=json.loads(r['data']);source=d['source'];spt=source['coord'];tgt=d['e2'];fields=[a+'.'+b for a,b in FIELDS if spt[a][b]!=tgt[a][b]]
   ck(fields==d['delta_fields'] and source['id'] in paid and json.loads(paid[source['id']]['coord'])==spt and paid[source['id']]['label']!=d['e2_label'],'E1_E2_CONTRAST')
   ck(d['e2_id'] in paid and json.loads(paid[d['e2_id']]['coord'])==tgt and paid[d['e2_id']]['label']==d['e2_label'],'E2_PHYSICAL_REF')
   masks={tuple(m) for size in range(1,len(fields)+1) for m in itertools.combinations(fields,size)}
   rows=list(c.execute('SELECT * FROM l_subsets WHERE job=? ORDER BY rowid',(r['id'],)))
   ck(len(rows)==len(masks)==d['total_nonempty'] and {tuple(json.loads(x['mask'])) for x in rows}==masks and d['subset_budget_exhaustive'],'ALL_NONEMPTY_DELTA_SUBSETS')
   for x in rows:
    point=json.loads(x['coord']);m=json.loads(x['mask']);want=json.loads(js(spt))
    for f in m:a,b=f.split('.');want[a][b]=tgt[a][b]
    ck(point==want and paid[x['paid_id']]['coord']==js(point),'INTERVENTION_PRESERVES_E1_REMAINDER')
    v=json.loads(x['record']);receipt=json.loads(paid[x['paid_id']]['receipt'])
    gd={f for f in ('balance','credit','amount') if point['graph'][f]!=spt['graph'][f]}
    sd={f for f in ('stock','reserved','locked','requested') if point['sql'][f]!=spt['sql'][f]}
    ck(v['graph_fields']==sorted(gd) and v['sql_fields']==sorted(sd),'DELTA_DECLARED_FIELDS')
    ck(v['graph_stage']==(3 if gd=={'amount'} else 2 if gd else 0) and v['sql_stage']==(3 if sd=={'requested'} else 2 if sd else 0),'LATEST_LEGAL_CP_FOR_DELTA')
    ck(v['graph_receipt_sha']==receipt['graph_receipt_sha'] and v['sql_receipt_sha']==receipt['sql_receipt_sha'] and v['label']==paid[x['paid_id']]['label'],'SUBSET_PHYSICAL_BIND')
    if gd:
     cat=v['graph_selected']['catalog'];source_request=source['bridge']['src']['graph_source']['request']
     ck(len(cat)==3 and all(t['request_id']==source_request['request_id'] and t['epoch']==eps['GRAPH']['epoch'] for t in cat),'SOURCE_CP_EPOCH_CONTEXT')
    else:ck(receipt['graph_receipt']==source['bridge']['src']['graph'],'UNCHANGED_GRAPH_REUSES_E1_PHYSICAL_SOURCE')
    if not sd:ck(receipt['sql_receipt']==source['bridge']['src']['sql'],'UNCHANGED_SQL_REUSES_E1_PHYSICAL_SOURCE')
   # Independently reconstruct the evolving H using exact paid order.
   ids=d['evidence'];start_ids=[]
   for i in ids:
    if ':DELTA:' in i or ':ADAPT:' in i or ':VALIDATE:' in i:break
    start_ids.append(i)
   initial=fit(models_old(),obs(start_ids))
   if not initial:initial=synth(obs(start_ids))
   hs=initial;counts=[len(hs)]
   for i in ids[len(start_ids):]:
    hs=fit(hs,obs([i]))
    if len(hs)!=counts[-1]:counts.append(len(hs))
   ck(hs==d['models'] and counts==d['model_counts'] and len(hs)==1,'RECONSTRUCTED_H_AND_PROGRESS')
   validation=[d['validations'][lab]['id'] for lab in ('ALLOW','DENY')]
   revrow=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(d['revision'],)).fetchone()
   ck(revrow and revrow['models']==js(hs) and revrow['evidence']==js(ids) and revrow['parent']==d['old_revision'],'REPAIR_FAMILY_LINEAGE')
   publish=next(e['seq'] for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==d['revision'])
   for id in validation:
    pe=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==id)
    ck(pe<publish and paid[id]['mode']=='PROSPECTIVE_VALIDATION','VALIDATE_BEFORE_PUBLISH')
   ck(len({json.loads(paid[i]['receipt'])['join_receipt']['phase'] for i in ids})==1,'REPAIR_SINGLE_GENERATION_EVIDENCE')
   mask_counts.append(len(rows));progress.append(counts)
  ck(mask_counts==[15,1] and progress==[[4,2,1],[2,1]],'EXPECTED_TWO_STRUCTURAL_CYCLES')
  ds=list(c.execute('SELECT * FROM l_diagnostic'));mismatch=[r for r in ds if r['expected']!=r['actual']]
  ck(len(mismatch)==2 and all(r['production']==0 for r in ds),'PHYSICAL_DIAGNOSTIC_TWO_MISMATCHES')
  for r in ds:
   consume=next(e['seq'] for e in byop['C6L_DIAGNOSTIC_CONSUMED'] if json.loads(e['payload'])['ticket']==r['id'])
   correct=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==r['id']+':PAID')
   consume_data=json.loads(next(e['payload'] for e in byop['C6L_DIAGNOSTIC_CONSUMED'] if json.loads(e['payload'])['ticket']==r['id']))
   ck(consume_data=={'ticket':r['id'],'expected':r['expected'],'q':json.loads(r['coord']),'production':False},'DIAGNOSTIC_EVENT_SEMANTICS')
   ck(consume<correct and paid[r['id']+':PAID']['coord']==r['coord'] and paid[r['id']+':PAID']['label']==r['actual'],'WRONG_CONSUMPTION_BEFORE_REFERENCE')
  qs=byop['C6L_LOCAL_QUARANTINE'];ck(len(qs)==2 and all(json.loads(e['payload'])['certs']>=1 for e in qs),'LOCAL_QUARANTINE')
  pb=json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text());actual=[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")]
  ck(pb==actual,'UNRELATED_GRAPH_SQL_FAMILIES_PRESERVED')
  # Independently check all new mathematical scopes, not merely H agreement.
  certrows=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY revision,label"));ck(len(certrows)==5 and all(r['status']=='REVOKED' for r in certrows),'FIVE_CERTIFICATES_FINAL_OFF')
  points=0
  for cr in certrows:
   pf=json.loads(cr['proof']);box=json.loads(cr['box']);phase=pf['phase'];f=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(cr['revision'],)).fetchone();hs=json.loads(f['models'])
   anchor=paid[cr['source']];ck(anchor['label']==cr['label'] and anchor['receipt_sha']==pf['anchor_sha'] and anchor['epoch']==cr['epoch']==eps['JOINT']['epoch'],'CERT_PAID_ANCHOR')
   ck(pf['source_sha']==eps['JOINT']['source_sha'] and pf['revision']==cr['revision'] and pf['original_certifier_revision']=={0:1,1:3,2:5}[phase] and pf['h_sha']==dg(hs) and pf['box']==box and pf['label']==cr['label'],'CERT_METADATA')
   binding_id='C6L:INITIAL:E1' if cr['revision']==1 else next(json.loads(r['data'])['validations']['ALLOW']['id'] for r in repairs if json.loads(r['data'])['revision']==cr['revision'])
   bound=paid[binding_id];binding={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':binding_id,'phase':phase,'receipt_sha':bound['receipt_sha']}
   ck(json.loads(bound['receipt'])['join_receipt']['phase']==phase and dg(binding)==pf['phase_control_sha'] and pf['kind']=='C6K_TRUSTED_PINNED_GENERATION_SCOPE','CERT_PHYSICAL_CONTRACT_BIND')
   pts=region(box);ck(0<len(pts)<=250 and len(pts)==pf['points'] and json.loads(anchor['coord']) in pts,'CERT_FINITE_NONEMPTY_SCOPE')
   for q in pts:
    flow=dinic(graph_from_spec(spec,q['graph'])) if deep else 1000
    gl='ALLOW' if flow>=q['graph']['amount'] and q['graph']['balance']>=65 and q['graph']['balance']+q['graph']['credit']-q['graph']['amount']>=61 else 'DENY'
    s=q['sql'];sl='ALLOW' if s['stock']-s['reserved']-s['locked']>=s['requested'] else 'DENY'
    ck(truth(q,phase,gl,sl)==cr['label'] and all(pred(h,q)==cr['label'] for h in hs),'CERT_REGION_TRUE')
   for pb in pf['parent_bindings']:
    r=c.execute('SELECT * FROM certificates WHERE id=?',(pb['id'],)).fetchone()
    ck(r and r['epoch']==pb['epoch'] and r['revision']==pb['revision'] and dg(json.loads(r['proof']))==pb['proof_sha'] and r['source']==pb['source'],'CERT_ORIGINAL_PARENT_BIND')
    own=json.loads(r['box']);sub=box['graph' if pb['domain']=='GRAPH' else 'sql']
    ck(all(own[k][0]<=sub[k][0]<=sub[k][1]<=own[k][1] for k in sub if k!='vip'),'NO_PARENT_G1_WIDEN')
   points+=len(pts)
  # Remote generation-fenced commit is the linearization point; replay is not a new effect.
  outs=list(c.execute('SELECT * FROM l_outbox ORDER BY rowid'));rem={r['id']:r for r in jc.execute('SELECT * FROM receiver')}
  ck(len(outs)==len(rem)==4 and all(r['state']=='ACKED' for r in outs),'FOUR_DURABLE_OUTBOX_EFFECTS')
  wire_commits=[w for w in jw if w['op']=='/effect/commit'];ck(len(wire_commits)==5,'EXACTLY_FIVE_COMMIT_ATTEMPTS')
  flips=[w for w in jw if w['op']=='/control/advance'];ck(len(flips)==2,'TWO_EXTERNAL_TRANSITIONS')
  for index,w in enumerate(flips,1):ck(w['response']['phase']==index and validmac(jkey,w['response']),'SIGNED_EXTERNAL_TRANSITIONS')
  for out in outs:
   id=out['id'];p=json.loads(out['payload']);reply=json.loads(out['response']);row=rem.get(id)
   ck(row and row['receipt']==js({k:v for k,v in reply.items() if k!='reconciled'}) and validmac(jkey,{k:v for k,v in reply.items() if k!='reconciled'}),'REMOTE_DURABLE_SIGNED_RECEIPT')
   ck(all(reply[k]==p[k] for k in ('id','coord','label','cert_sha','source_sha')) and reply['lease_sha']==dg(p['lease']) and row['phase']==p['lease']['phase'],'OUTBOX_EXACT_PAYLOAD')
   lease=p['lease'];monitor=paid.get(lease['monitor_id'])
   ck(monitor and json.loads(monitor['receipt'])['join_receipt']['lease']==lease,'OUTBOX_LEASE_PAID_MONITOR')
   source=paid[out['source_id']];issue=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();cert=c.execute('SELECT * FROM certificates WHERE id=?',(issue['certificate'],)).fetchone()
   ck(source['label']==p['label']==issue['label'] and source['receipt_sha']==p['source_sha'] and cert['source']==source['id'] and dg(json.loads(cert['proof']))==p['cert_sha'],'YCHILD_SOURCE_NOT_PREDICTION')
   ck(json.loads(cert['proof'])['phase']==lease['phase'],'NEW_LEASE_CANNOT_AUTHORIZE_OLD_PROOF')
   ck(source['coord']!=js(p['coord']) and issue['status']=='ACKED','NONEXACT_YCHILD_AND_ACK')
   ck(reply['label']==truth(p['coord'],row['phase']),'REMOTE_EFFECT_TRUTH_AT_COMMIT')
   local=c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
   expect=dg({'id':id,'domain':'JOINT','revision':issue['revision'],'epoch':issue['epoch'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate']})
   ck(local and local['label']==reply['label'] and local['receipt_sha']==expect,'LOCAL_ACK_MATCHES_REMOTE')
   wire=[w for w in wire_commits if w['request']['id']==id]
   ck(len(wire)==(2 if id=='C6L:R1' else 1) and all(w['request']==p for w in wire),'RETRY_IDENTICAL_REQUEST')
   if id=='C6L:R1':
    ck(wire[1]['response'].get('reconciled') is True and jw.index(wire[0])<jw.index(flips[1])<jw.index(wire[1]),'RECOVERY_AFTER_GENERATION_ADVANCE')
   pend=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==id)
   ack=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==id)
   postid=out['request_id']+':POST';post=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==postid)
   ck(pend<ack<post and paid[postid]['label']==p['label'],'ISSUE_ACK_POST_ORDER')
   ck(not any(e['seq']<pend and e['domain']=='JOINT' and json.loads(e['payload'])['coord']==p['coord'] for e in byop['PAID']),'SEMANTICALLY_NEW_BEFORE_ISSUE')
  requests={r['id']:r for r in c.execute('SELECT * FROM l_inbox')}
  ck(len(requests)==6 and requests['C6L:INVALID']['state']=='REJECTED' and all(r['state']=='DONE' for k,r in requests.items() if k!='C6L:INVALID'),'REQUEST_LIFECYCLE')
  fallback=json.loads(requests['C6L:RF']['result']);ck(fallback['mode']=='PHYSICAL_FALLBACK' and fallback['physical_id'] in paid and fallback['label']==paid[fallback['physical_id']]['label'],'EXPLICIT_PHYSICAL_FALLBACK')
  ck(not any(r['id'].startswith('C6L:INVALID') for r in paid.values()),'INVALID_INPUT_NO_PHYSICAL_ORIGIN')
  # Two kills at recorded durable boundaries, followed by new controller PIDs.
  faults=json.loads((work/'FAULT_RESULTS_C6L.json').read_text());boots=list(c.execute('SELECT * FROM l_boots ORDER BY id'))
  ck(len(faults)==2 and [f['where'] for f in faults]==['SUBSET_DURABLE','REMOTE_COMMIT'] and all(f['returncode']==-9 for f in faults),'TWO_REAL_SIGKILLS')
  ck(len(boots)==5 and len({b['pid'] for b in boots})==5,'CONTROLLER_NEW_PROCESSES_NOT_REPLAYED_HISTORY')
  for f in faults:
   marker=json.loads((work/('FAULT_'+f['where']+'.json')).read_text())
   ck(marker==f['marker'] and marker['pid']==f['pid'] and marker['pid'] in {b['pid'] for b in boots},'KILLED_PROCESS_IDENTITY')
   prefix=[list(e) for e in events if e['seq']<=marker['events_count']]
   ck(len(prefix)==marker['events_count'] and dg(prefix)==marker['events_digest'],'RESTART_EVENT_PREFIX_IMMUTABLE')
  subset_id=faults[0]['marker']['paid_id'];ck(sum(r['id']==subset_id for r in jr)==1,'SUBSET_NOT_RECOMPUTED_AFTER_RESTART')
  ck(not c.execute("SELECT 1 FROM l_io WHERE state!='RECORDED'").fetchone(),'NO_UNCERTAIN_PAID_ACTIONS_HIDDEN')
  service=json.loads((work/'SUPERVISOR_SERVICES.json').read_text())
  ck(service['starts']==1 and service['epochs']=={d:eps['JOINT' if d=='JOIN' else d]['epoch'] for d in ('GRAPH','SQL','JOIN')},'SAME_SERVICES_ACROSS_RESTART')
  # Native CP1/version/context branch is an extra qualification, not counted as a new JOIN.
  fx=json.loads((work/'CP1_CONTEXT_QUALIFICATION.json').read_text())
  ck(fx['selected_stage']==1 and fx['end']-fx['start']+1==3 and [w['service'] for w in gw[fx['start']-1:fx['end']]]==['context','prepare','opaque_origin'] and fx['receipt']==gp[-1],'NATIVE_CP1_PHYSICAL_FALLBACK')
  ck(fx['context_plan']['error']=='NO_LEGAL_E1_CHECKPOINT','NO_LEGAL_CP_REFUSED')
  # Static scope check: no controller import of administrator, policy evaluator or service.
  tree=ast.parse((code/'CONTROLLER_C6L.py').read_text());imports=[]
  for n in ast.walk(tree):
   if isinstance(n,ast.Import):imports.extend(a.name for a in n.names)
   if isinstance(n,ast.ImportFrom):imports.append(n.module or '')
  ck(not any('ADMIN' in n or 'JOIN_SERVICE' in n or n=='RUN_C6K' for n in imports),'CONTROLLER_INFORMATION_BOUNDARY')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6L','physical_origins':{'GRAPH':len(gp),'SQL':len(sr),'JOIN':len(jr)},
   'repaired_cycles':2,'delta_subsets_per_cycle':mask_counts,'H_progress':progress,'certified_scope_points':points,
   'real_sigkill_returncodes':[-9,-9],'controller_starts':len(boots),'same_live_services_across_restarts':True,
   'remote_effects':4,'remote_commit_attempts':5,'paid_post_matches':4,'fallback_responses':1,
   'schema_denied_without_origin':1,'physical_cp1_cp2_cp3':True,'events_verified':len(events),
   'parent_code_pins':286,'new_controller_no_admin_service_import':True,
   'limits':['TRUSTED_SINGLE_HOST','DECLARED_CANARY_OPERATOR_DOMAIN','KNOWN_CONTRACT_CERTIFIER',
    'RESTART_AT_TWO_TESTED_BOUNDARIES_NOT_ALL_CRASH_POINTS','ASFILED_PARTIAL_NOT_FULL_P1','NO_SUPERIORITY_CLAIM']}
  (work/'AUDIT_RESULT_C6L.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
  print(js(result),flush=True);return result
 finally:c.close();sc.close();jc.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();audit(a.work,a.code,a.parent)
