"""Mutates durable semantic bindings, including two resealed records."""
import argparse,hashlib,json,shutil,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C6Z import binding,js
from NEGATIVES_C6Y import run as parent

def run(work,code):
 work=Path(work);old=parent(work/'REFERENCE',code);source=work/'DECLARED_DOMAIN';binding(source,code);cases=[]
 names=['REMOVE_BINDING','FALSE_DIGEST','TERMS_RESEALED','SOURCE_RESEALED','CONFIG_BUDGET','CONFIG_REGION','MISSING_BIND_EVENT','DUPLICATE_BIND_EVENT']
 with tempfile.TemporaryDirectory(prefix='C6Z_MUTANTS_') as temp:
  for name in names:
   dst=Path(temp)/name;dst.mkdir();shutil.copy2(source/'PUBLIC_CONTRACT.json',dst/'PUBLIC_CONTRACT.json')
   src=sqlite3.connect(source/'MACHINE.sqlite');c=sqlite3.connect(dst/'MACHINE.sqlite');src.backup(c);src.close()
   if name=='REMOVE_BINDING':c.execute('DELETE FROM z_semantics')
   elif name=='FALSE_DIGEST':c.execute("UPDATE z_semantics SET digest='wrong'")
   elif name in ('TERMS_RESEALED','SOURCE_RESEALED'):
    body=json.loads(c.execute('SELECT body FROM z_semantics').fetchone()[0]);body.update({'max_terms':4} if name=='TERMS_RESEALED' else {'source_hashes':{}});h=hashlib.sha256(js(body).encode()).hexdigest();c.execute('UPDATE z_semantics SET body=?,digest=?',(js(body),h));c.execute("UPDATE events SET payload=? WHERE op='Z_SEMANTICS_BOUND'",(js({'digest':h}),))
    # Reseal the entire event chain, so checksum-only verification would pass.
    prev='0'*64
    for seq,domain,op,payload in c.execute('SELECT seq,domain,op,payload FROM events ORDER BY seq').fetchall():
     h=hashlib.sha256(js({'domain':domain,'op':op,'payload':json.loads(payload),'prev':prev}).encode()).hexdigest();c.execute('UPDATE events SET prev=?,digest=? WHERE seq=?',(prev,h,seq));prev=h
   elif name.startswith('CONFIG_'):
    p=dst/'PUBLIC_CONTRACT.json';body=json.loads(p.read_text());body.update({'linear_search_budget':7} if name=='CONFIG_BUDGET' else {'region_policy':'REFERENCE_COMPATIBILITY'});p.write_text(js(body)+'\n')
   elif name=='MISSING_BIND_EVENT':c.execute("DELETE FROM events WHERE op='Z_SEMANTICS_BOUND'")
   else:c.execute("INSERT INTO events(domain,op,payload,prev,digest) SELECT domain,op,payload,prev,digest FROM events WHERE op='Z_SEMANTICS_BOUND'")
   c.commit();c.close()
   try:binding(dst,code)
   except AssertionError as e:
    assert str(e).startswith('AUDIT_C6Z_');cases.append({'case':name,'rejected':True,'resealed':name.endswith('RESEALED'),'reason':str(e)})
   else:raise AssertionError('C6Z_MUTANT_ACCEPTED_'+name)
 result={'status':'PASS_C6Z_SEMANTIC_FALSIFICATIONS','count':old['count']+len(cases),'regression_count':old['count'],'new_count':len(cases),'resealed':old['resealed']+sum(c['resealed'] for c in cases),'new_cases':cases}
 (work/'NEGATIVE_RESULT_C6Z.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='new_cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
