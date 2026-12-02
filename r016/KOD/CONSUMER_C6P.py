"""Real durable isolated downstream consumer of cached Y1.
Does NOT invoke origin, learner or certifier. Append-only idempotent writes.
This is deliberately a sandboxed effect, never an external production action.
"""
from __future__ import annotations
import argparse,hashlib,json,sqlite3
from pathlib import Path

def js(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def dg(x):return hashlib.sha256(js(x).encode()).hexdigest()

def consume(db,op_id,source_id,source_receipt,request,y1):
 db=Path(db);db.parent.mkdir(parents=True,exist_ok=True)
 c=sqlite3.connect(db,timeout=25,isolation_level=None)
 try:
  c.execute('''CREATE TABLE IF NOT EXISTS effects (
    op_id TEXT PRIMARY KEY, source TEXT NOT NULL, source_receipt TEXT NOT NULL,
    request TEXT NOT NULL, reused_y1 TEXT NOT NULL, downstream_output TEXT NOT NULL,
    committed_sha TEXT NOT NULL)''')
  content={'op_id':op_id,'source':source_id,'source_receipt':source_receipt,
    'request':request,'reused_y1':y1,
    'downstream_output':{'status':'ACCEPTED' if y1=='ALLOW' else 'DECLINED',
     'from':'MEMORIZED_Y1','unverified_reference_at_consume':True}}
  proof=dg(content)
  c.execute('BEGIN IMMEDIATE')
  existing=c.execute('SELECT source,source_receipt,request,reused_y1,downstream_output,committed_sha FROM effects WHERE op_id=?',(op_id,)).fetchone()
  if existing:
   if tuple(existing)!=(source_id,source_receipt,js(request),y1,js(content['downstream_output']),proof):
    raise RuntimeError('STOP_C6P_CONSUMER_OP_ID_CONFLICT')
   result={'status':'RECONCILED','effect':content,'sha256':proof}
  else:
   c.execute('INSERT INTO effects VALUES(?,?,?,?,?,?,?)',(op_id,source_id,source_receipt,js(request),y1,js(content['downstream_output']),proof))
   result={'status':'COMMITTED','effect':content,'sha256':proof}
  c.commit();return result
 except BaseException:
  if c.in_transaction:c.rollback()
  raise
 finally:c.close()

if __name__=='__main__':
 p=argparse.ArgumentParser()
 for n in ('db','id','source','receipt','request','y1'):p.add_argument('--'+n,required=True)
 a=p.parse_args();print(js(consume(a.db,a.id,a.source,a.receipt,json.loads(a.request),a.y1)))
