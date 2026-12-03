"""Actual-run evidence gates; no service access and no fabricated positive fixture."""
import argparse,json,shutil,socket,sqlite3,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from EVIDENCE_C74 import reuse_body,reused
from SCHEMA_C70 import Schema
from KERNEL_C6D import js,dg

def run(work,code):
 work=Path(work);cases=[];network=[];old=socket.socket
 def deny(*a,**k):network.append(True);raise AssertionError('74_TEST_NETWORK')
 socket.socket=deny
 try:
  source=work/'LATE_EMPTY';spec=json.loads((source/'PUBLIC_CONTRACT.json').read_text());sc=Schema(spec['schema'])
  with tempfile.TemporaryDirectory(prefix='C74_GATES_') as tmp:
   def fixture():
    c=sqlite3.connect(':memory:',isolation_level=None);c.row_factory=sqlite3.Row;s=sqlite3.connect(source/'MACHINE.sqlite');s.backup(c);s.close();r=c.execute('SELECT * FROM c74_reused_checks ORDER BY rowid LIMIT 1').fetchone();b=json.loads(r['body']);d=json.loads(c.execute('SELECT data FROM l_repairs WHERE id=?',(r['job'],)).fetchone()[0]);return c,r,b,d
   c,r,b,d=fixture();check=c.execute('SELECT * FROM u_checks WHERE id=?',(b['paid_id'],)).fetchone();assert reuse_body(c,sc,r['job'],d,check,b['context_id'])==b;assert reused(c,sc,r['job'],d);c.close();cases+=['ACTUAL_PRIOR_PHYSICAL_GRID_ACCEPTED','REUSED_GRID_REVALIDATES']
   mutations=['EMPTY_H','EXPANDED_H','FIRST_REPAIR','OTHER_SOURCE','OTHER_SOURCE_RESEALED','ORIGIN_NOT_DONE','ORIGIN_LATER_REVISION','ORIGIN_OTHER_SOURCE','ORIGIN_FAMILY_CHANGED','ORIGIN_CERT_REMOVED','NOT_INHERITED','NOT_IN_JOB_EVIDENCE','WRONG_MODE','WRONG_COORD','WRONG_LABEL','WRONG_RECEIPT_HASH','WRONG_CALL_HASH','GRID_FALSE_EXPECTED','GRID_FALSE_AFTER_H','CONTEXT_REMOVED','CONTEXT_WRONG_JOB','CONTEXT_WRONG_STAGE','CONTEXT_RESEALED','SOURCE_RECEIPT_CHANGED','CARRIED_MISSING_PHYSICAL','CARRIED_FALSE_RECEIPT_RESEALED','CARRIED_FRESH_CLAIM_RESEALED','CARRIED_NEW_H_RESEALED','CARRIED_DIFFERENT_COORD_RESEALED']
   for name in mutations:
    c,r,b,d=fixture();ident=b['paid_id'];origin=b['origin_job'];job=r['job'];fn=lambda:reuse_body(c,sc,job,d,c.execute('SELECT * FROM u_checks WHERE id=?',(ident,)).fetchone(),b['context_id'])
    if name=='EMPTY_H':d['models']=[]
    elif name=='EXPANDED_H':d['models'].append({'kind':'INITIAL_G1','g1':sc.g1})
    elif name=='FIRST_REPAIR':d['old_revision']=1
    elif name=='OTHER_SOURCE':d['source']['id']='different'
    elif name=='OTHER_SOURCE_RESEALED':
     src=json.loads(c.execute('SELECT body FROM c70_original').fetchone()[0]);src['id']='different';c.execute('UPDATE c70_original SET body=?,digest=?',(js(src),dg(src)))
    elif name=='ORIGIN_NOT_DONE':c.execute("UPDATE l_repairs SET stage='CERTIFY' WHERE id=?",(origin,))
    elif name in ('ORIGIN_LATER_REVISION','ORIGIN_OTHER_SOURCE'):
     od=json.loads(c.execute('SELECT data FROM l_repairs WHERE id=?',(origin,)).fetchone()[0])
     if name=='ORIGIN_LATER_REVISION':od['revision']=999
     else:od['source']['id']='different'
     c.execute('UPDATE l_repairs SET data=? WHERE id=?',(js(od),origin))
    elif name=='ORIGIN_FAMILY_CHANGED':c.execute("UPDATE family SET models='[]' WHERE domain='JOINT' AND revision=?",(b['origin_revision'],))
    elif name=='ORIGIN_CERT_REMOVED':c.execute("DELETE FROM certificates WHERE domain='JOINT' AND revision=?",(b['origin_revision'],))
    elif name=='NOT_INHERITED':
     e=json.loads(c.execute("SELECT evidence FROM family WHERE domain='JOINT' AND revision=?",(d['old_revision'],)).fetchone()[0]);e.remove(ident);c.execute("UPDATE family SET evidence=? WHERE domain='JOINT' AND revision=?",(js(e),d['old_revision']))
    elif name=='NOT_IN_JOB_EVIDENCE':d['evidence'].remove(ident)
    elif name.startswith('WRONG_'):
     field={'WRONG_MODE':'mode','WRONG_COORD':'coord','WRONG_LABEL':'label','WRONG_RECEIPT_HASH':'receipt_sha'}.get(name)
     if field:c.execute('UPDATE paid SET '+field+'=? WHERE id=?',('{}' if field=='coord' else 'wrong',ident))
     else:c.execute("UPDATE c70_calls SET digest='wrong' WHERE id=?",(ident,))
    elif name=='GRID_FALSE_EXPECTED':c.execute("UPDATE u_checks SET expected='wrong' WHERE id=?",(ident,))
    elif name=='GRID_FALSE_AFTER_H':c.execute("UPDATE u_checks SET after_h='[]' WHERE id=?",(ident,))
    elif name=='CONTEXT_REMOVED':c.execute('DELETE FROM c74_context WHERE id=?',(b['context_id'],))
    elif name=='CONTEXT_WRONG_JOB':c.execute("UPDATE c74_context SET job='other' WHERE id=?",(b['context_id'],))
    elif name=='CONTEXT_WRONG_STAGE':c.execute("UPDATE c74_context SET stage='CERTIFY' WHERE id=?",(b['context_id'],))
    elif name=='CONTEXT_RESEALED':
     x=json.loads(c.execute('SELECT body FROM c74_context WHERE id=?',(b['context_id'],)).fetchone()[0]);x['TARGET']['version']+=1;c.execute('UPDATE c74_context SET body=?,digest=? WHERE id=?',(js(x),dg(x),b['context_id']))
    elif name=='SOURCE_RECEIPT_CHANGED':c.execute("UPDATE paid SET receipt_sha='wrong' WHERE id=?",(d['source']['id'],))
    elif name.startswith('CARRIED_'):
     fn=lambda:reused(c,sc,job,d)
     if name=='CARRIED_MISSING_PHYSICAL':c.execute('DELETE FROM u_checks WHERE id=?',(ident,))
     else:
      if name=='CARRIED_FALSE_RECEIPT_RESEALED':b['receipt_sha']='wrong'
      elif name=='CARRIED_FRESH_CLAIM_RESEALED':b['fresh_physical_call']=True
      elif name=='CARRIED_NEW_H_RESEALED':b['h_sha']=dg([])
      else:b['coord']={}
      c.execute('UPDATE c74_reused_checks SET body=?,digest=? WHERE job=? AND coord=?',(js(b),dg(b),job,r['coord']))
    before=list(c.iterdump())
    try:fn()
    except (RuntimeError,AssertionError) as e:assert '74_' in str(e),(name,str(e));assert before==list(c.iterdump());cases.append(name)
    else:raise AssertionError('74_UNEXPECTED_ACCEPT_'+name)
    finally:c.close()
  assert not network;cases.append('NO_NETWORK_IN_EVIDENCE_GATES')
 finally:socket.socket=old
 result={'status':'PASS_C74_PHYSICAL_EVIDENCE_GATES','count':len(cases),'cases':cases,'network_calls':len(network),'actual_run_fixture':True};(work/'SELFTEST_RESULT_C74.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(js({k:v for k,v in result.items() if k!='cases'}));return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--code',required=True);a=p.parse_args();run(a.work,a.code)
