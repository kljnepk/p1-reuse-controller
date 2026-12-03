"""Physical grid observations may be carried, never relabeled as new calls.
Only completed repairs, unchanged source/generation and narrowing hypotheses.
This is empirical evidence under the service version contract, not a proof of
stationarity or a sandbox boundary.
"""
import json
from KERNEL_C6D import require,js,dg
from RELATIONS_C6Z import value,g1_ok
FIELDS=('role','epoch','version','context','schema_sha')
def schema(c):
 c.executescript("""
 CREATE TABLE IF NOT EXISTS c74_reused_checks(job TEXT,coord TEXT,body TEXT,digest TEXT,PRIMARY KEY(job,coord));
 CREATE TABLE IF NOT EXISTS c74_context(id INTEGER PRIMARY KEY,job TEXT,boot INTEGER,stage TEXT,body TEXT,digest TEXT,event_seq INTEGER);
 CREATE TABLE IF NOT EXISTS c74_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);
 CREATE TABLE IF NOT EXISTS c74_boots(pid INTEGER PRIMARY KEY,state TEXT,source_sha TEXT);
 """)
def context_of(raw,body):
 rs={**body['upstream'],'TARGET':raw['join_receipt']}
 return {r:{k:rs[r][k] for k in FIELDS} for r in ('A','B','TARGET')}
def physical(c,ident):
 p=c.execute('SELECT * FROM paid WHERE id=?',(ident,)).fetchone();b=c.execute('SELECT * FROM c70_calls WHERE id=?',(ident,)).fetchone()
 require(p and b,'74_PHYSICAL_MISSING');raw=json.loads(p['receipt']);body=json.loads(b['body'])
 require(p['domain']=='JOINT' and p['receipt_sha']==dg(raw) and b['digest']==dg(body)==raw['request_sha'],'74_PHYSICAL_DIGEST')
 rec=raw['join_receipt'];require(raw['id']==body['id']==rec['id']==ident and raw['coord']==body['coord']==rec['coord']==json.loads(p['coord']) and raw['label']==rec['label']==p['label'] and raw['mode']==body['mode']==rec['mode']==p['mode'] and raw['epoch']==rec['epoch']==p['epoch'],'74_PHYSICAL_BIND')
 require(rec['phase']==rec['version'],'74_PHYSICAL_GENERATION')
 for role in ('A','B'):
  r=body['upstream'][role];require(r['id']==ident+'/'+role and r['coord']==body['coord'] and r['mode']==p['mode'] and r['role']==role,'74_UPSTREAM_BIND')
 return p,raw,body

def reuse_body(c,sc,job,data,check,context_id):
 require(data['old_revision']>1 and data['models'],'74_REUSE_LATER_NONEMPTY')
 original=c.execute('SELECT * FROM c70_original WHERE id=1').fetchone();source=json.loads(original['body'])
 require(original['digest']==dg(source) and data['source']==source,'74_SOURCE_BIND')
 base,raw,call=physical(c,source['id']);require(base['receipt_sha']==source['receipt_sha'],'74_SOURCE_RECEIPT')
 ctx=c.execute('SELECT * FROM c74_context WHERE id=?',(context_id,)).fetchone();require(ctx and ctx['job']==job and ctx['stage']=='VALIDATE' and ctx['digest']==dg(json.loads(ctx['body'])) and json.loads(ctx['body'])==context_of(raw,call),'74_CONTEXT_WITNESS')
 parent=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(data['old_revision'],)).fetchone();require(parent,'74_PARENT_FAMILY')
 before=json.loads(parent['models']);now={js(h) for h in data['models']};require(now and now<={js(h) for h in before},'74_H_NOT_NARROWING')
 require(check['job']!=job,'74_SELF_REUSE')
 row=c.execute('SELECT * FROM l_repairs WHERE id=?',(check['job'],)).fetchone();require(row and row['stage']=='DONE','74_ORIGIN_NOT_COMPLETED');old=json.loads(row['data']);rev=old.get('revision')
 require(rev and rev<=data['old_revision'] and old['source']==source and now<={js(h) for h in old['models']},'74_ORIGIN_SCOPE')
 family=c.execute("SELECT * FROM family WHERE domain='JOINT' AND revision=?",(rev,)).fetchone();require(family and json.loads(family['models'])==old['models'] and json.loads(family['evidence'])==old['evidence'],'74_ORIGIN_FAMILY_BIND')
 require(c.execute("SELECT count(*) FROM certificates WHERE domain='JOINT' AND revision=?",(rev,)).fetchone()[0]==2,'74_ORIGIN_CERTIFICATES')
 ident=check['id'];require(ident in old['evidence'] and ident in json.loads(parent['evidence']) and ident in data['evidence'],'74_UNINHERITED_OBSERVATION')
 paid,raw,call=physical(c,ident);expected=sc.consensus(data['models'],json.loads(check['coord']))
 require(paid['mode']=='PROSPECTIVE_GRID_VALIDATION' and paid['coord']==check['coord'] and paid['label']==check['actual']==check['expected']==expected and expected is not None,'74_GRID_PHYSICAL_BIND')
 require(json.loads(check['before_h'])==json.loads(check['after_h']) and now<={js(h) for h in json.loads(check['after_h'])},'74_GRID_H_BIND')
 require(context_of(raw,call)==json.loads(ctx['body']),'74_STALE_PHYSICAL_CONTEXT')
 require(sc.valid(json.loads(check['coord'])) and g1_ok(json.loads(check['coord']),sc.g1) and all(not e['representative_fixed'] or value(json.loads(check['coord']),e['path'])==value(source['coord'],e['path']) for e in sc.entries),'74_OUTSIDE_GRID')
 return {'job':job,'coord':json.loads(check['coord']),'paid_id':ident,'origin_job':check['job'],'origin_revision':rev,'parent_revision':data['old_revision'],'source_sha':dg(source),'parent_h_sha':dg(before),'h_sha':dg(data['models']),'receipt_sha':paid['receipt_sha'],'call_sha':dg(call),'context_id':context_id,'context_sha':ctx['digest'],'label':expected,'fresh_physical_call':False}

def reused(c,sc,job,data):
 result=[]
 for row in c.execute('SELECT * FROM c74_reused_checks WHERE job=? ORDER BY coord',(job,)):
  b=json.loads(row['body']);check=c.execute('SELECT * FROM u_checks WHERE id=?',(b['paid_id'],)).fetchone();require(check,'74_REUSED_ORIGIN_MISSING')
  require(row['digest']==dg(b) and row['coord']==js(b['coord']) and b==reuse_body(c,sc,job,data,check,b['context_id']),'74_REUSED_RECORD_BIND');result.append(dict(row))
 return result
