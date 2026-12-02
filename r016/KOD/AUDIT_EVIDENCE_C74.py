"""Offline provenance/coverage audit; no production evidence/runtime imports."""
import json,sqlite3
from pathlib import Path
from AUDIT_C71 import js,dg,sha,ck,db,pred,points,g1
from AUDIT_C73 import guard_audit

def consensus(hs,q):
 labels={pred(h,q) for h in hs};return next(iter(labels)) if hs and len(labels)==1 else None

def _audit_grid(work,code,runs=None):
 work=Path(work);code=Path(code);c=db(work/'MACHINE.sqlite');phys={r:db(work/('LIVE_'+r)/'PHYSICAL.sqlite') for r in ('A','B','TARGET')}
 try:
  guard_audit(work,code,runs)
  binding={n:sha((code/n).read_bytes()) for n in ('CONTROLLER_C74.py','RUNTIME_C74.py','EVIDENCE_C74.py')};b=c.execute('SELECT * FROM c74_binding').fetchall();ck(len(b)==1 and json.loads(b[0]['body'])==binding and b[0]['digest']==dg(binding),'74_CODE_BIND')
  boots=list(c.execute('SELECT * FROM c74_boots'));ck(all(b['source_sha']==binding['CONTROLLER_C74.py'] for b in boots),'74_BOOT_BYTES')
  if runs is not None:
   ck({b['pid'] for b in boots}=={r['pid'] for r in runs},'74_ALL_CURRENT_BOOTS')
   for r in runs:ck(next(b for b in boots if b['pid']==r['pid'])['state']==('CLOSED' if r['returncode']==0 else 'OPEN'),'74_BOOT_CLOSED_OR_KILLED')
  config=json.loads((work/'PUBLIC_CONTRACT.json').read_text());schema=config['schema'];source_row=c.execute('SELECT * FROM c70_original').fetchone();source=json.loads(source_row['body']);ck(source_row['digest']==dg(source),'74_SOURCE_DIGEST')
  ps={r['id']:r for r in c.execute("SELECT * FROM paid WHERE domain='JOINT'")};calls={r['id']:r for r in c.execute('SELECT * FROM c70_calls')};events=list(c.execute('SELECT * FROM events ORDER BY seq'));byseq={r['seq']:r for r in events};jobs={r['id']:r for r in c.execute('SELECT * FROM l_repairs')};families={r['revision']:r for r in c.execute("SELECT * FROM family WHERE domain='JOINT'")}
  def physical_context(ident):
   p=ps[ident];raw=json.loads(p['receipt']);b=json.loads(calls[ident]['body']);rec=raw['join_receipt'];ck(p['receipt_sha']==dg(raw) and calls[ident]['digest']==dg(b)==raw['request_sha'],'74_RECEIPT_PLAN_DIGEST')
   ck(p['coord']==js(rec['coord'])==js(b['coord']) and p['label']==rec['label'] and p['mode']==b['mode']==rec['mode'],'74_RECEIPT_CONTENT')
   rr={**b['upstream'],'TARGET':rec}
   for role in phys:
    x=phys[role].execute('SELECT receipt FROM origins WHERE id=?',(ident if role=='TARGET' else ident+'/'+role,)).fetchone();ck(x and json.loads(x[0])==rr[role],'74_ACTUAL_THREE_SERVICE_RECEIPTS')
   return {role:{k:rr[role][k] for k in ('role','epoch','version','context','schema_sha')} for role in phys}
  initial_context=physical_context(source['id']);contexts={r['id']:r for r in c.execute('SELECT * FROM c74_context')}
  for r in contexts.values():
   b=json.loads(r['body']);ev=byseq[r['event_seq']];payload={'job':r['job'],'stage':r['stage'],'boot':r['boot'],'body':b,'matches_source':b==initial_context}
   ck(r['digest']==dg(b) and ev['op']=='74_VALIDATION_CONTEXT' and json.loads(ev['payload'])==payload,'74_CONTEXT_EVENT')
   for role in phys:
    request={'c74_context':r['job']+'/'+str(r['boot'])+'/'+r['stage']};rows=list(phys[role].execute("SELECT * FROM wire WHERE path='/status' AND status=200 AND body=?",(js(request),)))
    ck(len(rows)==1 and json.loads(rows[0]['reply'])==b[role],'74_CONTEXT_ACTUAL_FRESH_STATUS')
  cache=list(c.execute('SELECT * FROM c74_reused_checks ORDER BY job,coord'));derived={};reused_events=[r for r in events if r['op']=='74_GRID_EVIDENCE_REUSED'];ck(len(cache)==len(reused_events),'74_REUSE_EVENT_COUNT')
  for r in cache:
   b=json.loads(r['body']);jd=json.loads(jobs[r['job']]['data']);hs=jd['models'];origin=c.execute('SELECT * FROM u_checks WHERE id=?',(b['paid_id'],)).fetchone();ck(origin and jobs[origin['job']]['stage']=='DONE' and origin['job']!=r['job'],'74_COMPLETED_ORIGIN');od=json.loads(jobs[origin['job']]['data']);rev=od['revision'];old=json.loads(families[jd['old_revision']]['models']);ph=ps[b['paid_id']];ctx=contexts[b['context_id']];trigger=ps[jd['e2_id']];hs=[h for h in old if pred(h,json.loads(trigger['coord']))==trigger['label']];ck(not jd['models'] or jd['models']==hs,'74_HISTORICAL_VALIDATION_H');ck(jd['models'] or (jobs[r['job']]['stage']=='OFF_FINAL' and any(not json.loads(x['after_h']) and json.loads(x['before_h'])==hs for x in c.execute('SELECT * FROM u_checks WHERE job=?',(r['job'],)))),'74_EMPTY_AFTER_ACTUAL_GRID_COUNTEREXAMPLE')
   ck(hs and {js(h) for h in hs}<={js(h) for h in old} and {js(h) for h in hs}<={js(h) for h in od['models']} and 1<rev<=jd['old_revision'],'74_NARROWING_ONLY')
   ck(od['source']==jd['source']==source and json.loads(families[rev]['models'])==od['models'] and json.loads(families[rev]['evidence'])==od['evidence'],'74_ORIGIN_FAMILY_AND_SOURCE')
   ck(ph['id'] in od['evidence'] and ph['id'] in jd['evidence'] and ph['id'] in json.loads(families[jd['old_revision']]['evidence']),'74_INHERITED_OBSERVATION')
   ck(ph['mode']=='PROSPECTIVE_GRID_VALIDATION' and ph['coord']==origin['coord']==r['coord'] and ph['label']==origin['expected']==origin['actual']==consensus(hs,json.loads(r['coord'])) and origin['before_h']==origin['after_h'],'74_PHYSICAL_GRID_RESULT')
   ck({js(h) for h in hs}<={js(h) for h in json.loads(origin['after_h'])},'74_GRID_H_BIND')
   ck(ctx['job']==r['job'] and ctx['stage']=='VALIDATE' and json.loads(ctx['body'])==initial_context==physical_context(ph['id']),'74_CONTEXT_CONTINUITY')
   expected={'job':r['job'],'coord':json.loads(r['coord']),'paid_id':ph['id'],'origin_job':origin['job'],'origin_revision':rev,'parent_revision':jd['old_revision'],'source_sha':dg(source),'parent_h_sha':dg(old),'h_sha':dg(hs),'receipt_sha':ph['receipt_sha'],'call_sha':calls[ph['id']]['digest'],'context_id':ctx['id'],'context_sha':ctx['digest'],'label':ph['label'],'fresh_physical_call':False}
   ck(b==expected and r['digest']==dg(b),'74_EXACT_CARRIED_BINDING')
   ev=next((e for e in reused_events if json.loads(e['payload'])=={'job':r['job'],'coord':b['coord'],'record_sha':dg(b),'paid_id':ph['id']}),None);ck(ev and ev['seq']>ctx['event_seq'],'74_REUSE_AFTER_CONTEXT')
   cert_events=[e for e in events if e['op']=='70_SCHEMA_REPAIR_COMPLETED' and json.loads(e['payload'])=={'job':origin['job'],'revision':rev}];ck(len(cert_events)==1 and cert_events[0]['seq']<ctx['event_seq'],'74_ORIGIN_VALIDATED_BEFORE_REUSE')
   derived.setdefault(r['job'],[]).append(dict(origin))
  cert_count=0
  for job,jrow in jobs.items():
   d=json.loads(jrow['data']);rev=d.get('revision')
   if not rev or jrow['stage']!='DONE':continue
   hs=json.loads(families[rev]['models']);evidence=json.loads(families[rev]['evidence']);ck(hs==d['models'] and evidence==d['evidence'] and len(evidence)==len(set(evidence)),'74_PUBLISHED_FAMILY')
   for ident in evidence:ck(ps[ident]['receipt_sha']==dg(json.loads(ps[ident]['receipt'])) and all(pred(h,json.loads(ps[ident]['coord']))==ps[ident]['label'] for h in hs),'74_EVIDENCE_CONSISTENT')
   fresh=list(c.execute('SELECT * FROM u_checks WHERE job=? ORDER BY rowid',(job,)));carried=[dict(r) for r in c.execute('SELECT * FROM c74_reused_checks WHERE job=? ORDER BY coord',(job,))];union=[r['coord'] for r in fresh]+[r['coord'] for r in carried];required={js(q) for q in points(schema,source['coord']) if g1(q,schema['g1']) and consensus(hs,q) is not None}
   ck(required==set(union) and required and len(union)==len(set(union)),'74_EXACT_GRID_COVERAGE')
   for r in fresh:ck(r['id'] in evidence and r['coord']==ps[r['id']]['coord'] and ps[r['id']]['mode']=='PROSPECTIVE_GRID_VALIDATION' and r['actual']==ps[r['id']]['label']==consensus(hs,json.loads(r['coord'])),'74_FRESH_GRID')
   ck(set(d['validations'])=={'ALLOW','DENY'},'74_TWO_FRESH_ANCHORS')
   for label,a in d['validations'].items():ck(a['id'].startswith(job+'/VALIDATE/') and ps[a['id']]['mode']=='PROSPECTIVE_VALIDATION' and ps[a['id']]['label']==label and ps[a['id']]['coord']==js(a['coord']) and a['id'] in evidence,'74_FRESH_ANCHOR')
   parents=[]
   for role in ('A','B'):
    pc=c.execute('SELECT * FROM certificates WHERE id=?',('C6D:PREP_'+role+':1:ALLOW',)).fetchone();parents.append({'domain':'PREP_'+role,'epoch':pc['epoch'],'certificate':pc['id'],'proof_sha':dg(json.loads(pc['proof']))})
   for cert in c.execute("SELECT * FROM certificates WHERE domain='JOINT' AND revision=?",(rev,)):
    box=json.loads(cert['box']);scope=list(points(schema,box=box));a=ps[cert['source']];label=cert['label'];ck(d['validations'][label]['id']==a['id'] and json.loads(a['coord']) in scope and scope and all(g1(q,schema['g1']) and consensus(hs,q)==label for q in scope),'74_CERTIFICATE_SCOPE')
    proof={'kind':'SCHEMA_C74_PHYSICAL_AND_CARRIED_GRID_AUTHORITY','schema_sha':dg(schema),'parent_bindings':parents,'phase':1,'epoch':a['epoch'],'revision':rev,'box':box,'label':label,'h_sha':dg(hs),'anchor_sha':a['receipt_sha'],'evidence_sha':dg([{'id':i,'receipt_sha':ps[i]['receipt_sha']} for i in evidence]),'grid_sha':dg([dict(r) for r in fresh]),'reused_grid_sha':dg(carried),'points':len(scope),'universal_equivalence_claim':False}
    ck(proof==json.loads(cert['proof']),'74_EXACT_AUTHORITY');cert_count+=1
  return {'reused_grid_observations':len(cache),'fresh_grid_observations':c.execute('SELECT count(*) FROM u_checks').fetchone()[0],'context_checks':len(contexts),'certificates':cert_count}
 finally:
  c.close()
  for q in phys.values():q.close()

def audit_grid(work,code,runs=None):
 try:return _audit_grid(work,code,runs)
 except (KeyError,TypeError,ValueError,IndexError) as e:ck(False,"74_MALFORMED_EVIDENCE_"+type(e).__name__)
