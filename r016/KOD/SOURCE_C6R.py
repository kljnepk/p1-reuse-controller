"""Read-only original E1 binding checks. No service/policy/generator imports."""
import json
from KERNEL_C6D import require,js,dg

def schema(c):
 c.executescript('''
 CREATE TABLE IF NOT EXISTS p1_k1 (
 id TEXT PRIMARY KEY,e1_id TEXT NOT NULL,e1_receipt TEXT NOT NULL,
 e1_state TEXT NOT NULL,y1 TEXT NOT NULL,g1 TEXT NOT NULL,status TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS p1_y1_consumption (
 id TEXT PRIMARY KEY,source TEXT NOT NULL,coord TEXT NOT NULL,y1 TEXT NOT NULL,
 consumer_sha TEXT,receipt TEXT,reference_id TEXT,y2 TEXT,stage TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS r_original_e1 (
 source_id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
 ''')

def validate(c):
 rows=c.execute('SELECT * FROM r_original_e1').fetchall()
 require(len(rows)==1,'R_ORIGINAL_SOURCE_COUNT')
 row=rows[0];b=json.loads(row['body'])
 require(dg(b)==row['digest'] and b['source_id']==row['source_id'],'R_BINDING_DIGEST')
 p=c.execute("SELECT * FROM paid WHERE id=? AND domain='JOINT'",(b['source_id'],)).fetchone()
 require(p and p['coord']==js(b['coord']) and p['label']==b['y1'] and p['receipt_sha']==b['receipt_sha'],'R_SOURCE_PAID_BIND')
 receipt=json.loads(p['receipt']);bridge=b['bridge'];src=bridge['src']
 require(src['point']==b['coord'] and src['graph']==receipt['graph_receipt'] and src['sql']==receipt['sql_receipt'],'R_COMPONENT_SOURCE_BIND')
 gs=src['graph_source'];ss=src['sql_source']
 require(gs['request']==src['graph']['request'] and gs['source_id']==gs['request']['request_id'],'R_GRAPH_SOURCE_ID')
 require(ss['source_id']==src['sql']['id'] and ss['q']==b['coord']['sql'],'R_SQL_SOURCE_ID')
 require(ss['prepared']['prepared_sha']==src['sql']['prepared_sha'],'R_SQL_PREPARED_BIND')
 cps=src['graph_catalog'];require(len(cps)==3,'R_THREE_ORIGINAL_CHECKPOINTS')
 for cp in cps:
  require(cp['request_id']==gs['source_id'] and cp['epoch']==gs['epoch_id'],'R_CP_SOURCE_CONTEXT')
  require(cp['state_sha256']==dg(cp['state']),'R_CP_STATE_SHA')
  expected=gs['states'][cp['stage_index']-1][1] if cp['stage_index']<3 else gs['prepared']
  require(cp['state']==expected,'R_CP_ORIGINAL_STATE')
 seq=c.execute("SELECT seq,payload FROM events WHERE seq=? AND op='PAID' AND domain='JOINT'",(b['source_event'],)).fetchone()
 require(seq and json.loads(seq['payload'])['id']==b['source_id'],'R_SOURCE_EVENT')
 k=c.execute("SELECT * FROM p1_k1 WHERE id='K1:SOURCE'").fetchone()
 require(k and k['e1_id']==b['source_id'] and k['e1_receipt']==b['receipt_sha'] and k['e1_state']==js(b['coord']) and k['y1']==b['y1'],'R_K1_BIND')
 return b

def require_job(c,data):
 b=validate(c);s=data.get('source')
 if s is not None:
  require(s=={'id':b['source_id'],'coord':b['coord'],'label':b['y1'],'bridge':b['bridge']},'R_REPAIR_MUST_USE_ORIGINAL_E1')
 u=c.execute('SELECT * FROM p1_y1_consumption WHERE id=?',(data['request'],)).fetchone()
 require(u and u['source']==b['source_id'] and u['reference_id']==data['e2_id'] and u['coord']==js(data['e2']) and u['y2']!=b['y1'],'R_REPAIR_CAUSAL_BIND')
 return b
