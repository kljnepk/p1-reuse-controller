"""Full physical label evaluation or generation-bound exact-coordinate cache.
Comparator is a label service, not P1's durable downstream delivery protocol.
"""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,require
from RUNTIME_C70 import call
def run(work,request,mode):
 work=Path(work);item=json.loads(Path(request).read_text());q=item['coord'];ident=item['id'];ready={r:json.loads((work/('LIVE_'+r)/'READY.json').read_text()) for r in ('A','B','TARGET')};c=sqlite3.connect(work/'BASELINE.sqlite',isolation_level=None);c.row_factory=sqlite3.Row
 c.executescript('CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,coord TEXT,label TEXT,mode TEXT,source TEXT,receipt TEXT,generation TEXT);CREATE TABLE IF NOT EXISTS cache(key TEXT PRIMARY KEY,source TEXT,receipt TEXT);')
 require(not c.execute('SELECT 1 FROM requests WHERE id=?',(ident,)).fetchone(),'72_DUPLICATE_BASELINE_REQUEST')
 generation={r:call(ready[r],'/status',{}) for r in ready} if mode=='EXACT' else {};key=dg({'coord':q,'generation':generation});hit=c.execute('SELECT * FROM cache WHERE key=?',(key,)).fetchone() if mode=='EXACT' else None
 if hit:receipt=json.loads(hit['receipt']);source=hit['source'];route='EXACT_HIT'
 else:
  a=call(ready['A'],'/origin',{'id':ident+'/A','coord':q,'mode':'BASELINE_FULL'});b=call(ready['B'],'/origin',{'id':ident+'/B','coord':q,'mode':'BASELINE_FULL','prior_prepared':a['prepared']});body={'id':ident,'coord':q,'mode':'BASELINE_FULL','upstream':{'A':a,'B':b},'prepared':{**a['prepared'],**b['prepared']}};receipt=call(ready['TARGET'],'/origin',body);source=ident;route='FULL'
  if mode=='EXACT':c.execute('INSERT INTO cache VALUES(?,?,?)',(key,source,js(receipt)))
 require(receipt['coord']==q,'72_BASELINE_COORD');c.execute('INSERT INTO requests VALUES(?,?,?,?,?,?,?)',(ident,js(q),receipt['label'],route,source,js(receipt),js(generation)));c.close();print(js({'id':ident,'label':receipt['label'],'mode':route}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--request',required=True);p.add_argument('--mode',choices=['FULL','EXACT'],required=True);a=p.parse_args();run(a.work,a.request,a.mode)
