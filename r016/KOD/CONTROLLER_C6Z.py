"""C6Y machine with recorded parametric relational language; same recovery core."""
import argparse,json,hashlib,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from CONTROLLER_C6Y import Controller as Parent
from KERNEL_C6D import require,dg,js,event,txn
from RUNTIME_C6L import get,put
from RELATIONS_C6Z import grow_region
def bind_semantics(c,binding):
 require(binding['region_policy'] in ('REFERENCE_COMPATIBILITY','DECLARED_DOMAIN'),'Z_REGION_POLICY')
 require(type(binding['max_terms']) is int and binding['max_terms']>0 and type(binding['search_budget']) is int and binding['search_budget']>0,'Z_BUDGET')
 vocabulary=binding['coefficients'];require(isinstance(vocabulary,list) and vocabulary and all(type(x) is int and x!=0 and -x in vocabulary for x in vocabulary),'Z_VOCABULARY')
 c.execute('CREATE TABLE IF NOT EXISTS z_semantics(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT,digest TEXT)')
 def commit():
  old=c.execute('SELECT body,digest FROM z_semantics WHERE id=1').fetchone()
  if old:require(old['body']==js(binding) and old['digest']==dg(binding),'Z_RESTART_SEMANTICS_CHANGED')
  else:c.execute('INSERT INTO z_semantics VALUES(1,?,?)',(js(binding),dg(binding)));event(c,'JOINT','Z_SEMANTICS_BOUND',{'digest':dg(binding)})
 txn(c,commit)

class Controller(Parent):
 def __init__(self,code,work,fault=None):
  super().__init__(code,work,fault)
  spec=json.loads((self.work/'PUBLIC_CONTRACT.json').read_text())
  binding={'max_terms':spec.get('max_linear_terms',3),'coefficients':spec.get('linear_coefficients',[-2,-1,1,2]),'search_budget':spec.get('linear_search_budget',20000000),'region_policy':spec.get('region_policy','REFERENCE_COMPATIBILITY'),'source_hashes':{n:hashlib.sha256((self.code/n).read_bytes()).hexdigest() for n in ('CONTROLLER_C6Z.py','RELATIONS_C6Z.py','LANGUAGE_C6T.py','LANGUAGE_C6M.py','CONTROLLER_C6T.py')}}
  try:bind_semantics(self.c,binding);self.region_policy=binding['region_policy']
  except BaseException:self.close();raise
 def repair_step(self):
  row=self.c.execute('SELECT * FROM l_repairs WHERE id=?',(get(self.c,'job'),)).fetchone();data=json.loads(row['data'])
  if self.region_policy!='DECLARED_DOMAIN' or row['stage']!='CERTIFY' or not data.get('expanded'):return super().repair_step()
  self.j.bind_signed(self.k,data['validations']['ALLOW']['id']);parents=self.boxes()
  for label in ('ALLOW','DENY'):
   source=data['validations'][label];anchor=source['coord'];domains={d+'.'+f:v for d,b in parents.items() for f,v in b.items() if isinstance(v,list)}
   original_offset=data['source']['coord']['graph']['amount']-data['source']['coord']['sql']['requested']
   accept=lambda q:q['graph']['amount']-q['sql']['requested']==original_offset and self.j.consensus(data['models'],q)==label
   flat=grow_region(anchor,domains,accept,max_points=100000);box={d:{f:flat[d+'.'+f] for f in b if f!='vip'} for d,b in parents.items()};box['graph']['vip']=True
   require(self.j._active_parent(box),'Z_PARENT_SCOPE')
   ident='C6D:JOINT:'+str(data['revision'])+':'+label
   if not self.c.execute('SELECT 1 FROM certificates WHERE id=?',(ident,)).fetchone():self.k.certify(self.j,data['revision'],box,label,source['id'])
  put(self.c,'reference',data['validations']['ALLOW']['coord']);put(self.c,'canary',next(q for q in self.points(data['validations']['ALLOW']['coord']) if self.j.consensus(data['models'],q)=='ALLOW'));put(self.c,'revision',data['revision']);put(self.c,'mode','READY')
  self.c.execute('UPDATE l_inbox SET state=? WHERE id=?',(data.get('resume_state','NEW'),data['request']))
  self.c.execute("UPDATE m_languages SET state='RECOVERED' WHERE job=?",(row['id'],))
  self.mark(row['id'],'CAPABILITY_REGAINED',{'revision':data['revision'],'h_count':len(data['models']),'language':'DECLARED_FINITE_LINEAR','legacy_failure_preserved':True})
  self.c.execute("UPDATE l_repairs SET stage='DONE' WHERE id=?",(row['id'],));event(self.c,'JOINT','Z_DECLARED_DOMAIN_PUBLISHED',{'job':row['id'],'revision':data['revision']})
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--code',required=True);p.add_argument('--work',required=True);p.add_argument('--fault');a=p.parse_args();obj=Controller(a.code,a.work,a.fault)
 try:obj.drain()
 finally:obj.close()
