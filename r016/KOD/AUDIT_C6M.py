"""Independent C6M evidence audit. No live controller, language or service import.
Uses archived mathematical flow audit and its own signed-feature enumeration.
Parent bytes are checked before looking at new evidence.
"""
from __future__ import annotations
import argparse,ast,base64,collections,hashlib,hmac,itertools,json,sqlite3,sys,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6D import dinic,graph_from_spec
from AUDIT_C6K import models_old,pred as old_pred,fit as old_fit,synth as old_synth,region
PARENT='P1_R070C6N_C6L_PERSISTENT_CAUSAL_CONTROLLER_R001_20261107'
PIN='c198f3e351e517dc1bcaae52e8491d2eb0c42d9a1ab6c5cec9dfc9f991635fcd'
FIELDS=(('graph','credit'),('graph','amount'),('sql','locked'),('sql','requested'),('graph','balance'),('sql','stock'),('sql','reserved'))
def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def dg(x):return sha(js(x).encode())
def ck(x,m):
 if not x:raise AssertionError('AUDIT_C6M_'+m)
def lines(p):return [json.loads(x) for x in Path(p).read_text().splitlines()]
def validmac(key,receipt):return hmac.compare_digest(receipt['mac'],hmac.new(key,js({k:v for k,v in receipt.items() if k!='mac'}).encode(),hashlib.sha256).hexdigest())
def truth(q,p,gl='ALLOW',sl='ALLOW'):
 g,s=q['graph'],q['sql']
 if gl!='ALLOW' or sl!='ALLOW' or g['amount']-s['requested']!=23:return 'DENY'
 if p==0:return 'ALLOW'
 if p in (1,2):ok=g['credit']-s['locked']>=27+p
 elif p==3:ok=g['credit']-s['locked']>=31-s['reserved']
 elif p==4:ok=(s['reserved']%2)!=(s['locked']%2)
 else:raise AssertionError('AUDIT_C6M_PHASE_RANGE')
 return 'ALLOW' if ok else 'DENY'
def pred(h,q):
 if h.get('kind')!='LINEAR_RELATION':return old_pred(h,q)
 if q['graph']['amount']-q['sql']['requested']!=23:return 'DENY'
 v=sum(t['coefficient']*q[t['field'].split('.')[0]][t['field'].split('.')[1]] for t in h['terms'])
 return 'ALLOW' if (v>=h['threshold'] if h['op']=='>=' else v<=h['threshold']) else 'DENY'
def fit(hs,obs):return [h for h in hs if all(pred(h,q)==y for q,y in obs)]
def extended(obs,fields):
 # Different enumeration: solve feasible threshold intervals across ALL paid
 # positives/negatives, rather than constructing cuts from individual pairs.
 result=[]
 data=[(q,y) for q,y in obs if q['graph']['amount']-q['sql']['requested']==23]
 for count in range(1,min(3,len(fields))+1):
  for fs in itertools.combinations(sorted(fields),count):
   for coeffs in itertools.product((-1,1),repeat=count):
    if coeffs[0]!=1:continue
    terms=[{'field':f,'coefficient':v} for f,v in zip(fs,coeffs)]
    positives=[];negatives=[]
    for q,y in data:
     v=sum(t['coefficient']*q[t['field'].split('.')[0]][t['field'].split('.')[1]] for t in terms)
     (positives if y=='ALLOW' else negatives).append(v)
    if not positives or not negatives:continue
    allowed=[]
    if min(positives)>max(negatives):allowed += [('>=',v) for v in range(max(negatives)+1,min(positives)+1)]
    if max(positives)<min(negatives):allowed += [('<=',v) for v in range(max(positives),min(negatives))]
    for op,cut in allowed:
     ident='L:'+','.join(str(t['coefficient'])+'*'+t['field'] for t in terms)+':'+op+':'+str(cut)
     h={'kind':'LINEAR_RELATION','id':ident,'terms':terms,'op':op,'threshold':cut,'bridge_offset':23}
     if fit([h],obs):result.append(h)
 return sorted(result,key=lambda h:h['id'])
def parent_check(p,code):
 p=Path(p);ck(sha(p.read_bytes())==PIN,'PARENT_SHA')
 with zipfile.ZipFile(p) as z:
  ns=z.namelist();pre=PARENT+'/';mf=json.loads(z.read(pre+'MANIFEST_RESULT_SHA256.json'))
  ck(len(mf)==346 and len(ns)==347 and z.testzip() is None and set(ns)=={pre+n for n in mf}|{pre+'MANIFEST_RESULT_SHA256.json'},'PARENT_MANIFEST_SCOPE')
  source_count=0
  for n,m in mf.items():
   b=z.read(pre+n);ck(sha(b)==m['sha256'] and len(b)==m['bytes'],'PARENT_MEMBER')
   if n.startswith('KOD/'):
    ck((code/n[4:]).read_bytes()==b,'PARENT_SOURCE_'+n);source_count+=1
  ck(source_count==298,'PARENT_298_SOURCE_PINS')
  status=json.loads(z.read(pre+'DOKUMENTACJA/NATIVE_STATUS_C6L.json'))
  ck(status['status']=='PASS_NATIVE_BOUNDED_PERSISTENT_CAUSAL_CONTROLLER_NOT_FULL_P1','PARENT_STATUS')

def audit(work,code,parent,deep=True):
 work=Path(work);code=Path(code);parent_check(parent,code)
 c=sqlite3.connect(work/'MACHINE.sqlite');c.row_factory=sqlite3.Row
 sc=sqlite3.connect(work/'LIVE_SQL/SQL_ORIGIN.sqlite');sc.row_factory=sqlite3.Row
 jc=sqlite3.connect(work/'LIVE_JOIN/JOIN_PHYSICAL.sqlite');jc.row_factory=sqlite3.Row
 try:
  for db in (c,sc,jc):ck(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SQLITE_INTEGRITY')
  eps={r['domain']:r for r in c.execute('SELECT * FROM epochs')}
  ck(set(eps)=={'GRAPH','SQL','JOINT'} and all(r['status']=='OFF' for r in eps.values()),'FINAL_EPOCH_OFF')
  for d,name in [('GRAPH','SERVICE_C5H.py'),('SQL','SERVICE_SQL_C6C.py'),('JOINT','JOIN_SERVICE_C6M.py')]:
   ck(eps[d]['source_sha']==sha((code/name).read_bytes()),'SERVICE_PIN_'+d)
  report=json.loads((work/'RUN_REPORT_C6M.json').read_text())
  ck(report['status']=='PASS_LOCAL_C6M_DURABLE_LANGUAGE_REGENERATION_AND_LIVE_EXHAUSTION','RUN_STATUS')
  events=list(c.execute('SELECT * FROM events ORDER BY seq'));prev='0'*64
  for i,e in enumerate(events,1):
   ck(e['seq']==i and e['prev']==prev and e['digest']==dg({'domain':e['domain'],'op':e['op'],'payload':json.loads(e['payload']),'prev':prev}),'EVENT_CHAIN');prev=e['digest']
  byop=collections.defaultdict(list)
  for e in events:byop[e['op']].append(e)
  gr=lines(work/'LIVE_GRAPH/GRAPH_RECORDS.jsonl');gp=lines(work/'LIVE_GRAPH/GRAPH_ORIGIN.jsonl');gw=lines(work/'LIVE_GRAPH/GRAPH_HTTP.jsonl')
  sr=lines(work/'LIVE_SQL/SQL_RECORDS.jsonl');sw=lines(work/'LIVE_SQL/SQL_HTTP.jsonl')
  jr=lines(work/'LIVE_JOIN/JOIN_RECORDS_C6G.jsonl');jw=lines(work/'LIVE_JOIN/JOIN_HTTP_C6G.jsonl')
  ck(len(gp)>49 and len(gr)==len(gp)-1 and len(sr)>47 and len(jr)>38,'PHYSICAL_COUNTS')
  gb={r['id']:r for r in gr};sb={r['id']:r for r in sr};jb={r['id']:r for r in jr}
  ck(len(gb)==len(gr) and len(sb)==len(sr) and len(jb)==len(jr),'NO_DUPLICATE_PHYSICAL_IDS')
  sqlrows={r['request_id']:r for r in sc.execute('SELECT * FROM origin_calls')};joinrows={r['request_id']:r for r in jc.execute('SELECT * FROM physical')}
  ck(len(sqlrows)==len(sr) and len(joinrows)==len(jr),'BACKEND_ROW_COUNTS')
  skey=bytes.fromhex(json.loads((work/'LIVE_SQL/SQL_EXPIRED_KEY.json').read_text())['expired_key_hex'])
  je=json.loads((work/'LIVE_JOIN/JOIN_EXPIRED_C6G.json').read_text());jkey=bytes.fromhex(je['expired_key_hex'])
  ck(sha(skey)==eps['SQL']['epoch'] and sha(jkey)==eps['JOINT']['epoch'] and je['final_phase']==4,'SESSION_KEYS_GENERATION')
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
  repairs=list(c.execute('SELECT * FROM l_repairs ORDER BY rowid'))
  ck(len(repairs)==4 and [r['stage'] for r in repairs]==['DONE','DONE','DONE','OFF_FINAL'],'FOUR_REPAIR_LIFECYCLES')
  languages={r['job']:r for r in c.execute('SELECT * FROM m_languages')}
  ck(set(languages)=={'REPAIR:3','REPAIR:4'} and languages['REPAIR:3']['state']=='RECOVERED' and languages['REPAIR:4']['state']=='EXHAUSTED','LANGUAGE_RECORDS')
  subset_counts=[];sources={};phase_by_job={}
  all_family={r['revision']:r for r in c.execute("SELECT * FROM family WHERE domain='JOINT'")}
  ck(set(all_family)=={1,2,3,4},'NO_FAKE_REVISION_AFTER_EMPTY')
  for number,r in enumerate(repairs,1):
   d=json.loads(r['data']);source=d['source'];sources[r['id']]=d
   ck(source is not None and source['id'] in paid and d['e2_id'] in paid,'REPAIR_PHYSICAL_SOURCE')
   sp=source['coord'];e2=d['e2'];source_paid=paid[source['id']];e2_paid=paid[d['e2_id']]
   ck(source_paid['coord']==js(sp) and e2_paid['coord']==js(e2) and source_paid['label']!=e2_paid['label']==d['e2_label'],'E1_E2_CONTRAST')
   fields=[a+'.'+b for a,b in FIELDS if sp[a][b]!=e2[a][b]]
   ck(fields==d['delta_fields'],'DELTA_DERIVED_FROM_SOURCE')
   bs=source['bridge']['src'];physical=json.loads(source_paid['receipt'])
   ck(bs['point']==sp and bs['graph']==physical['graph_receipt'] and bs['sql']==physical['sql_receipt'],'E1_PHYSICAL_CP_SOURCE')
   gs=bs['graph_source'];ss=bs['sql_source']
   ck(gs['epoch_id']==eps['GRAPH']['epoch'] and gs['request']==bs['graph']['request'] and gs['prepared']['opaque_payload']==sp['graph'],'E1_GRAPH_SOURCE_STATE')
   ck(ss['epoch']==eps['SQL']['epoch'] and ss['q']==sp['sql'] and ss['normal']['normal_sha']==dg(sp['sql']) and ss['prepared']['prepared']=={k:sp['sql'][k] for k in ('stock','reserved','locked')},'E1_SQL_SOURCE_STATE')
   ck(ss['prepared']['prepared_sha']==dg(ss['prepared']['prepared']),'E1_SQL_PREPARED_SHA')
   cat=bs['graph_catalog'];ck(len(cat)==3 and [t['stage_index'] for t in cat]==[1,2,3] and all(t['epoch']==eps['GRAPH']['epoch'] and t['request_id']==gs['request']['request_id'] and t['state_sha256']==dg(t['state']) for t in cat),'E1_CP_CATALOG_PINS')
   expected_masks={tuple(v) for n in range(1,len(fields)+1) for v in itertools.combinations(fields,n)}
   rows=list(c.execute('SELECT * FROM l_subsets WHERE job=? ORDER BY rowid',(r['id'],)))
   ck(len(rows)==len(expected_masks) and {tuple(json.loads(row['mask'])) for row in rows}==expected_masks,'ALL_REAL_NONEMPTY_SUBSETS')
   subset_counts.append(len(rows))
   for sub in rows:
    mask=json.loads(sub['mask']);q=json.loads(js(sp))
    for name in mask:
     dom,f=name.split('.');q[dom][f]=e2[dom][f]
    ck(sub['coord']==js(q) and sub['paid_id'] in paid and paid[sub['paid_id']]['coord']==js(q),'DELTA_COMPLEMENT_UNCHANGED')
    ent=json.loads(sub['record']);rc=json.loads(paid[sub['paid_id']]['receipt'])
    ck(ent['id']==sub['paid_id'] and ent['coord']==q and ent['label']==rc['label'],'SUBSET_RECEIPT_BIND')
    gf=sorted(f for dom,f in FIELDS if dom=='graph' and q[dom][f]!=sp[dom][f]);sf=sorted(f for dom,f in FIELDS if dom=='sql' and q[dom][f]!=sp[dom][f])
    ck(ent['graph_fields']==gf and ent['sql_fields']==sf,'SUBSET_DECLARED_MUTATIONS')
    ck(ent['graph_stage']==(3 if gf==['amount'] else 2 if gf else 0) and ent['sql_stage']==(3 if sf==['requested'] else 2 if sf else 0),'SUBSET_LEGAL_CP_STAGE')
    ck(ent['graph_receipt_sha']==rc['graph_receipt_sha'] and ent['sql_receipt_sha']==rc['sql_receipt_sha'] and ent['join_receipt_sha']==dg(rc['join_receipt']),'SUBSET_RECEIPT_HASHES')
    if gf:
     catalog=ent['graph_selected']['catalog'];ck(len(catalog)==3 and all(t['request_id']==gs['request']['request_id'] and t['epoch']==eps['GRAPH']['epoch'] for t in catalog),'SUBSET_ORIGINAL_CP_CONTEXT')
    if not gf:ck(rc['graph_receipt']==source['bridge']['src']['graph'],'UNCHANGED_GRAPH_ORIGINAL_SOURCE')
    if not sf:ck(rc['sql_receipt']==source['bridge']['src']['sql'],'UNCHANGED_SQL_ORIGINAL_SOURCE')
   ids=d['evidence'];ck(len(ids)==len(set(ids)) and all(i in paid for i in ids),'REPAIR_NO_DUPLICATED_EVIDENCE')
   phases={json.loads(paid[i]['receipt'])['join_receipt']['phase'] for i in ids}
   ck(phases=={number},'CURRENT_CONTEXT_ONLY_EVIDENCE');phase_by_job[r['id']]=number
   if number<=2:
    source_ids=[i for i in ids if ':SOURCE:' in i or i==d['e2_id']]
    start=old_fit(models_old(),obs(source_ids))
    if not start:start=old_synth(obs(source_ids))
    # historical independent synth returns a list, unlike learner's derivation API
    if isinstance(start,tuple):start=start[0]
    ck(start and old_fit(start,obs(ids))==d['models'],'LEGACY_H_RECONSTRUCTION')
   else:
    lr=languages[r['id']];basis=json.loads(lr['evidence']);der=json.loads(lr['derivation'])
    ck(basis==d['legacy_empty_evidence'] and basis==ids[:len(basis)],'EMPTY_EVIDENCE_PREFIX_PRESERVED')
    before=[i for i in basis if ':SOURCE:' in i or i==d['e2_id']]
    pool=old_fit(models_old(),obs(before))
    if not pool:pool=old_synth(obs(before))
    if isinstance(pool,tuple):pool=pool[0]
    ck(old_fit(pool,obs(basis))==[],'GENUINE_OLD_H_EMPTY')
    previous=json.loads(all_family[d['old_revision']]['models']);dependent=set()
    for h in previous:
     if h.get('kind')=='LINEAR_RELATION':dependent.update(x['field'] for x in h['terms'])
     else:
      if 'g.credit' in h.get('feature',''):dependent.add('graph.credit')
      if 's.locked' in h.get('feature',''):dependent.add('sql.locked')
    derived=sorted(dependent|set(fields));ck(json.loads(lr['fields'])==derived==der['fields'],'FEATURES_FROM_OLD_H_AND_DELTA')
    proposed=extended(obs(basis),derived)
    ck(proposed==json.loads(lr['models'])==d['expanded_initial_models'] and len(proposed)>0,'INDEPENDENT_THRESHOLD_INTERVAL_SYNTHESIS')
    ck(fit(proposed,obs(ids))==d['models'],'EXPANDED_H_PHYSICAL_ELIMINATION')
    hs=proposed;counts=[len(hs)]
    for physical_id in ids[len(basis):]:
     hs=fit(hs,obs([physical_id]))
     if len(hs)!=counts[-1]:counts.append(len(hs))
    ck(counts==d['expanded_h_counts'],'EXPANDED_H_COUNTS_RECONSTRUCTED')
    if number==3:
     ck(len(d['models'])==1 and d['models'][0]['kind']=='LINEAR_RELATION' and len(d['models'][0]['terms'])==3,'RECOVERED_THREE_FIELDS')
     ck(d['models'][0]['terms']==[{'field':'graph.credit','coefficient':1},{'field':'sql.locked','coefficient':-1},{'field':'sql.reserved','coefficient':1}] and d['models'][0]['threshold']==31,'ACTUAL_RELATION_RECOVERED')
    else:ck(d['models']==[] and d['off_reason']=='DECLARED_LINEAR_VOCABULARY_EXHAUSTED' and all_family[4]['status']=='OFF','EMPTY_FINAL_NO_AUTHORITY')
   if r['stage']=='DONE':
    fam=all_family[d['revision']]
    ck(json.loads(fam['models'])==d['models'] and json.loads(fam['evidence'])==ids and fam['parent']==d['old_revision'],'FAMILY_PUBLISH_LINEAGE')
    for lab in ('ALLOW','DENY'):
     val=d['validations'][lab];pr=paid[val['id']]
     ck(pr['label']==lab and pr['coord']==js(val['coord']) and pr['mode']=='PROSPECTIVE_VALIDATION','PROSPECTIVE_PAID_VALIDATION')
     seq=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==val['id'])
     pub=next(e['seq'] for e in byop['FAMILY_PUBLISHED'] if e['domain']=='JOINT' and json.loads(e['payload'])['rev']==d['revision'])
     ck(seq<pub,'VALIDATION_BEFORE_PUBLICATION')
  ck(subset_counts[:2]==[15,1] and subset_counts[2]==3 and subset_counts[3]>=3,'CP_SUBSET_COUNTS')
  diagnostics=list(c.execute('SELECT * FROM l_diagnostic'))
  ck(sum(d['expected']!=d['actual'] for d in diagnostics)==3 and all(d['production']==0 for d in diagnostics),'THREE_DIAGNOSTIC_AND_ONE_POST_MISMATCH')
  for d in diagnostics:
   consume=next(e for e in byop['C6L_DIAGNOSTIC_CONSUMED'] if json.loads(e['payload'])['ticket']==d['id'])
   reference=next(e for e in byop['PAID'] if json.loads(e['payload'])['id']==d['id']+':PAID')
   ck(json.loads(consume['payload'])=={'ticket':d['id'],'expected':d['expected'],'q':json.loads(d['coord']),'production':False} and consume['seq']<reference['seq'],'DIAGNOSTIC_REAL_BEFORE_REFERENCE')
   ck(paid[d['id']+':PAID']['coord']==d['coord'] and paid[d['id']+':PAID']['label']==d['actual'],'DIAGNOSTIC_PAID_REFERENCE')
  ck(len(byop['C6L_LOCAL_QUARANTINE'])==4,'FOUR_AUTOMATIC_LOCAL_QUARANTINES')
  for qevent in byop['C6L_LOCAL_QUARANTINE']:
   q=json.loads(qevent['payload']);monitor=c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(q['ticket'],)).fetchone()
   ck(monitor and monitor['state']=='QUARANTINED' and q['physical_id']==monitor['physical_id'] and monitor['actual']!=monitor['expected'],'QUARANTINE_REQUIRES_PHYSICAL_CONTRADICTION')
  transitions=list(c.execute('SELECT * FROM m_transitions ORDER BY seq'))
  for mt in transitions:
   witnesses=[e for e in byop['C6M_'+mt['kind']] if json.loads(e['payload']).get('job')==mt['job']]
   ck(len(witnesses)==1 and json.loads(witnesses[0]['payload'])=={'job':mt['job'],**json.loads(mt['body'])},'LANGUAGE_TRANSITION_EVENT_BIND')
   data=json.loads(mt['body']);job=mt['job'];rd=sources[job];lr=languages[job]
   if mt['kind']=='LEGACY_H_EMPTY':ck(data['survivors']==0 and data['evidence']==json.loads(lr['evidence']) and data['delta_fields']==rd['delta_fields'],'EMPTY_LANGUAGE_EVENT_EVIDENCE')
   elif mt['kind']=='LANGUAGE_CONSTRUCTED':ck(data['candidate_count']==len(json.loads(lr['models'])) and data['models_sha']==dg(json.loads(lr['models'])) and data['fields']==json.loads(lr['fields']),'CONSTRUCTION_EVENT_NOT_REPORT_ONLY')
   elif mt['kind']=='CAPABILITY_REGAINED':ck(job=='REPAIR:3' and data['revision']==4 and data['legacy_failure_preserved'] is True,'REGAINED_EVENT_LINEAGE')
   elif mt['kind']=='LANGUAGE_EXHAUSTED':ck(job=='REPAIR:4' and data['evidence']==rd['evidence'] and data['zero_models'] is True and data['no_reactivation'] is True,'EXHAUSTION_EVENT_DATA')
   else:ck(False,'UNKNOWN_LANGUAGE_TRANSITION')
  ios={r['id']:r for r in c.execute('SELECT * FROM l_io')}
  ck(set(ios)=={id for id,r in paid.items() if r['domain']=='JOINT'} and all(r['state']=='RECORDED' and r['mode']==paid[id]['mode'] for id,r in ios.items()),'IO_JOURNAL_COMPLETE')
  negative_empty=byop['C6M_LANGUAGE_EXHAUSTED'];ck(len(negative_empty)==1,'ONE_EXHAUSTED_LANGUAGE_EVENT')
  lastempty=negative_empty[0]['seq']
  ck(not any(e['seq']>lastempty for e in byop['CROSS_PENDING']),'NO_ISSUES_AFTER_EMPTY')
  ck(not any(e['seq']>lastempty and e['domain']=='JOINT' for e in byop['FAMILY_PUBLISHED']),'NO_RESURRECTION_AFTER_EMPTY')
  positive=json.loads((work/'BEFORE_EXTENSION_STATE.json').read_text());prefix=[list(e) for e in events if e['seq']<=positive['events']]
  ck(len(prefix)==positive['events'] and dg(prefix)==positive['events_sha'] and positive['revision']==3,'PRE_EXTENSION_PREFIX_IMMUTABLE')
  parent_fam=json.loads((work/'PARENT_FAMILY_BEFORE.json').read_text())
  ck(parent_fam==[list(r) for r in c.execute("SELECT * FROM family WHERE domain IN ('GRAPH','SQL') ORDER BY domain,revision")],'UNRELATED_FAMILY_UNCHANGED')
  certs=list(c.execute("SELECT * FROM certificates WHERE domain='JOINT' ORDER BY revision,label"))
  ck(len(certs)==7 and all(r['status']=='REVOKED' for r in certs),'ALL_CERTS_CLOSED_NO_PHASE4_CERT')
  points=0
  for cr in certs:
   pf=json.loads(cr['proof']);box=json.loads(cr['box']);phase=pf['phase'];fam=all_family[cr['revision']];models=json.loads(fam['models'])
   anchor=paid[cr['source']]
   ck(anchor['label']==cr['label'] and anchor['receipt_sha']==pf['anchor_sha'] and anchor['epoch']==cr['epoch']==eps['JOINT']['epoch'],'CERT_REAL_PAID_ANCHOR')
   ck(pf['source_sha']==eps['JOINT']['source_sha'] and pf['revision']==cr['revision'] and pf['h_sha']==dg(models) and pf['box']==box and pf['label']==cr['label'],'CERT_METADATA')
   expected_phase=cr['revision']-1;ck(phase==expected_phase and phase<=3,'CERT_CURRENT_CONTRACT')
   id='C6L:INITIAL:E1' if cr['revision']==1 else next(d['validations']['ALLOW']['id'] for d in sources.values() if d.get('revision')==cr['revision'])
   bound=paid[id];binding={'kind':'PAID_CONTRACT_BIND_NOT_ADMIN','source':id,'phase':phase,'receipt_sha':bound['receipt_sha']}
   ck(json.loads(bound['receipt'])['join_receipt']['phase']==phase and pf['phase_control_sha']==dg(binding) and pf['kind']=='C6M_TRUSTED_PRIVATE_JOIN_CONTRACT','CERT_CONTRACT_BOUND_TO_PAID')
   pts=region(box);ck(len(pts)==pf['points'] and 0<len(pts)<=250 and json.loads(anchor['coord']) in pts,'PROOF_REGION_NONEMPTY')
   for q in pts:
    flow=dinic(graph_from_spec(spec,q['graph'])) if deep else 1000
    g,s=q['graph'],q['sql'];gl='ALLOW' if g['vip'] and flow>=g['amount'] and g['balance']>=65 and g['balance']+g['credit']-g['amount']>=61 else 'DENY'
    sl='ALLOW' if s['stock']-s['reserved']-s['locked']>=s['requested'] else 'DENY'
    ck(truth(q,phase,gl,sl)==cr['label'] and all(pred(h,q)==cr['label'] for h in models),'REGION_INDEPENDENT_PHYSICAL_TRUTH')
   for pb in pf['parent_bindings']:
    rr=c.execute('SELECT * FROM certificates WHERE id=?',(pb['id'],)).fetchone();ck(rr and rr['epoch']==pb['epoch'] and dg(json.loads(rr['proof']))==pb['proof_sha'] and rr['source']==pb['source'],'PARENT_CERT_IDENTITY')
    own=json.loads(rr['box']);sub=box['graph' if pb['domain']=='GRAPH' else 'sql']
    ck(all(own[k][0]<=sub[k][0]<=sub[k][1]<=own[k][1] for k in sub if k!='vip'),'PARENT_SCOPE_NOT_WIDENED')
   points+=len(pts)
  outs=list(c.execute('SELECT * FROM l_outbox ORDER BY rowid'));remote={r['id']:r for r in jc.execute('SELECT * FROM receiver')}
  ck(len(outs)==len(remote)==7 and all(r['state']=='ACKED' for r in outs),'SEVEN_DURABLE_YCHILD_EFFECTS')
  ck({r['id'] for r in c.execute("SELECT id FROM issues WHERE domain='JOINT'")}=={r['id'] for r in outs},'NO_ORPHAN_OR_UNCERTIFIED_ISSUES')
  commits=[w for w in jw if w['op']=='/effect/commit'];flips=[w for w in jw if w['op']=='/control/advance']
  ck(len(commits)==8 and len(flips)==4,'PHYSICAL_COMMIT_AND_FLIP_COUNTS')
  for i,w in enumerate(flips,1):ck(w['response']['phase']==i and validmac(jkey,w['response']),'SIGNED_PHASE_CHANGE')
  for out in outs:
   id=out['id'];payload=json.loads(out['payload']);response=json.loads(out['response']);rr=remote[id]
   signed={k:v for k,v in response.items() if k!='reconciled'}
   ck(rr['receipt']==js(signed) and validmac(jkey,signed) and rr['phase']==payload['lease']['phase'],'REMOTE_COMMITTED_RECEIPT')
   ck(rr['label']==signed['label'] and rr['coord']==js(signed['coord']) and rr['cert_sha']==signed['cert_sha'] and rr['source_sha']==signed['source_sha'] and rr['lease_sha']==signed['lease_sha'],'REMOTE_PHYSICAL_COLUMNS_MATCH_SIGNED_RECEIPT')
   ck(all(response[k]==payload[k] for k in ('id','coord','label','cert_sha','source_sha')) and response['lease_sha']==dg(payload['lease']),'OUTBOX_PAYLOAD_EXACT')
   mon=paid.get(payload['lease']['monitor_id']);ck(mon and json.loads(mon['receipt'])['join_receipt']['lease']==payload['lease'],'LEASE_PHYSICAL_MONITOR')
   issue=c.execute('SELECT * FROM issues WHERE id=?',(id,)).fetchone();cert=c.execute('SELECT * FROM certificates WHERE id=?',(issue['certificate'],)).fetchone();src=paid[out['source_id']]
   ck(src['label']==payload['label']==issue['label'] and src['receipt_sha']==payload['source_sha'] and cert['source']==src['id'] and dg(json.loads(cert['proof']))==payload['cert_sha'],'YCHILD_IS_SOURCE_RESULT')
   ck(json.loads(cert['proof'])['phase']==payload['lease']['phase'] and issue['status']=='ACKED' and src['coord']!=js(payload['coord']),'CURRENT_GENERATION_NONEXACT')
   ck(response['label']==truth(payload['coord'],rr['phase']),'PHYSICAL_EFFECT_TRUTH_AT_COMMIT')
   ack=c.execute('SELECT * FROM receiver WHERE id=?',(id,)).fetchone()
   expected=dg({'id':id,'domain':'JOINT','revision':issue['revision'],'epoch':issue['epoch'],'label':issue['label'],'coord':json.loads(issue['coord']),'cert':issue['certificate']})
   ck(ack and ack['receipt_sha']==expected and ack['label']==response['label'],'LOCAL_ACK_REMOTE_BIND')
   wire=[w for w in commits if w['request']['id']==id]
   ck(len(wire)==(2 if id=='C6M:R1' else 1) and all(w['request']==payload for w in wire),'REMOTE_RETRY_IDENTICAL')
   if id=='C6M:R1':ck(wire[1]['response'].get('reconciled') is True and jw.index(wire[0])<jw.index(flips[1])<jw.index(wire[1]),'ACK_RECOVERY_AFTER_GENERATION_CHANGE')
   pend=next(e['seq'] for e in byop['CROSS_PENDING'] if json.loads(e['payload'])['id']==id)
   ackseq=next(e['seq'] for e in byop['DURABLE_ACK'] if json.loads(e['payload'])['id']==id)
   postid=out['request_id']+':POST';postseq=next(e['seq'] for e in byop['PAID'] if json.loads(e['payload'])['id']==postid)
   ck(pend<ackseq<postseq,'ISSUE_ACK_POST_CHRONOLOGY')
   if id=='C6M:LATE_LOSS':
    ck(payload['label']=='ALLOW' and paid[postid]['label']=='DENY' and rr['phase']==2 and json.loads(paid[postid]['receipt'])['join_receipt']['phase']==3,'LATE_POST_ACK_ACTUAL_MISMATCH')
    pr=sources['REPAIR:3'];ck(pr['e2_id']==postid and pr['resume_state']=='DONE','LATE_MISMATCH_TRIGGERED_SAME_REPAIR')
    pwire=next(w for w in jw if w['op']=='/join' and w['request']['id']==postid)
    ck(jw.index(wire[0])<jw.index(flips[2])<jw.index(pwire),'CHANGE_AFTER_CORRECT_EFFECT_BEFORE_POST')
   else:ck(paid[postid]['label']==payload['label'],'PAID_POST_MATCH')
   ck(not any(e['seq']<pend and e['domain']=='JOINT' and json.loads(e['payload'])['coord']==payload['coord'] for e in byop['PAID']),'SEMANTICALLY_NEW_BEFORE_ISSUE')
   ck(not any(e['domain']=='JOINT' and pend<e['seq']<ackseq for e in byop['PAID']),'NO_ORIGIN_DURING_REUSE')
  inbox={r['id']:r for r in c.execute('SELECT * FROM l_inbox')}
  ck(inbox['C6M:INVALID']['state']=='REJECTED' and not any(id.startswith('C6M:INVALID') for id in paid),'SCHEMA_REFUSED_WITHOUT_ORIGIN')
  for id in ('C6M:UNREPRESENTABLE','C6M:AFTER_EMPTY'):
   r=inbox[id];value=json.loads(r['result']);ck(r['state']=='DONE' and value['mode']=='PHYSICAL_FALLBACK' and value['physical_id'] in paid and value['label']==paid[value['physical_id']]['label'],'EMPTY_FAMILY_PHYSICAL_FALLBACK')
  for id in ('C6M:R4:ALLOW','C6M:R4:DENY'):
   r=inbox[id];value=json.loads(r['result']);ck(value['mode']=='YCHILD_REUSE' and value['effect_id'] in remote and remote[value['effect_id']]['phase']==3,'NEW_CAPABILITY_NOT_JUST_PREDICTION')
  states={r['key']:json.loads(r['value']) for r in c.execute('SELECT * FROM l_state')}
  ck(states['revision']==4 and states['mode']=='EXPERIMENT_CLOSED' and report['mode_before_shutdown']=='SAFE_FALLBACK','PERSISTENT_FINAL_MODE')
  faults=json.loads((work/'FAULT_RESULTS_C6M.json').read_text());boots=list(c.execute('SELECT * FROM l_boots ORDER BY id'))
  ck(len(faults)==4 and [f['where'] for f in faults]==['SUBSET_DURABLE','REMOTE_COMMIT','ACK_BEFORE_POST','LANGUAGE_EXPANDED_DURABLE'] and all(f['returncode']==-9 for f in faults),'FOUR_REAL_KILLS')
  ck(len(boots)>=10 and len({r['pid'] for r in boots})==len(boots),'RESTART_PIDS')
  for f in faults:
   marker=json.loads((work/('FAULT_'+f['where']+'.json')).read_text())
   ck(marker==f['marker'] and marker['pid']==f['pid'] and f['pid'] in {r['pid'] for r in boots},'FAULT_IDENTITY')
   pref=[list(e) for e in events if e['seq']<=marker['events_count']]
   ck(len(pref)==marker['events_count'] and dg(pref)==marker['events_digest'],'FAULT_PREFIX_IMMUTABLE')
  ck(sum(r['id']==faults[0]['marker']['paid_id'] for r in jr)==1,'NO_REPAID_DURABLE_SUBSET')
  mark=faults[3]['marker'];lr=languages[mark['job']]
  ck(mark['models_sha']==dg(json.loads(lr['models'])) and mark['models']==len(json.loads(lr['models'])),'DURABLE_LANGUAGE_REOPENED_NOT_RESET')
  ck(not c.execute("SELECT 1 FROM l_io WHERE state!='RECORDED'").fetchone(),'NO_UNCERTAIN_IO_SWALLOWED')
  services=json.loads((work/'SUPERVISOR_SERVICES.json').read_text())
  ck(services['starts']==1 and services['epochs']=={d:eps['JOINT' if d=='JOIN' else d]['epoch'] for d in ('GRAPH','SQL','JOIN')},'SAME_LIVE_SERVICES')
  fx=json.loads((work/'CP1_CONTEXT_C6M.json').read_text())
  ck(fx['selected_stage']==1 and fx['end']-fx['start']+1==3 and [w['service'] for w in gw[fx['start']-1:fx['end']]]==['context','prepare','opaque_origin'] and fx['receipt'] in gp,'ORIGINAL_CP1_PHYSICAL')
  ck(fx['context_plan']['error']=='NO_LEGAL_E1_CHECKPOINT','NO_CP_REFUSED')
  for name in ('CONTROLLER_C6M.py','LANGUAGE_C6M.py'):
   tree=ast.parse((code/name).read_text());imports=[]
   for node in ast.walk(tree):
    if isinstance(node,ast.Import):imports.extend(x.name for x in node.names)
    elif isinstance(node,ast.ImportFrom):imports.append(node.module or '')
   ck(not any('ADMIN' in n or 'JOIN_SERVICE' in n or n.startswith('RUN_') for n in imports),'LEARNER_INFORMATION_BOUNDARY')
  ck(report['physical_origins']=={'GRAPH':len(gp),'SQL':len(sr),'JOIN':len(jr)} and report['remote_effects']==len(remote),'REPORT_PHYSICAL_COUNTS')
  result={'status':'PASS_INDEPENDENT_OFFLINE_C6M','native_parent_pin':PIN,'source_pins':298,
    'physical_origins':{'GRAPH':len(gp),'SQL':len(sr),'JOIN':len(jr)},'repair_states':[r['stage'] for r in repairs],
    'subset_trials':subset_counts,'new_language_progress':{j:json.loads(l['derivation'])['candidate_count'] for j,l in languages.items()},
    'recovered_three_coordinate_rule':sources['REPAIR:3']['models'],'legacy_h_empty_verified':True,
    'unrepresentable_h_empty_verified':True,'new_ychild_effects_after_extension':2,'total_remote_effects':len(remote),
    'paid_postmatches':len(remote)-1,'post_ack_mismatches_repaired':1,'continued_paid_fallbacks_after_empty':2,'real_sigkills':[-9,-9,-9,-9],
    'controller_starts':len(boots),'certified_scope_points':points,'events_verified':len(events),
    'trust_limits':['KNOWN_LOCAL_POLICY_AT_SEPARATE_CERTIFIER','BOUNDED_MAX_THREE_FIELDS','NOT_UNBOUNDED_SYNTHESIS','NOT_FULL_ASFILED','NO_SOTA_COMPARISON']}
  (work/'AUDIT_RESULT_C6M.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js(result),flush=True);return result
 finally:c.close();sc.close();jc.close()

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);p.add_argument('--parent',required=True)
 a=p.parse_args();audit(a.work,a.code,a.parent)
