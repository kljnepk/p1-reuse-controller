"""Value-enabled revision of the frozen C71 service with the same physical transport.
The controller never imports this module. HTTP receipts and effects are durable.
"""
import argparse,hashlib,hmac,http.client,json,secrets,sqlite3,sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,require
from SCHEMA_C70 import Schema

def sign(body,key):return hmac.new(key.encode(),js(body).encode(),hashlib.sha256).hexdigest()
def fetch(path):
 ready=json.loads(Path(path).read_text());c=http.client.HTTPConnection('127.0.0.1',ready['port'],timeout=10)
 try:c.request('POST','/status',b'{}',{'Content-Type':'application/json'});r=c.getresponse();b=json.loads(r.read());require(r.status==200,'70_PEER_STATUS');return b
 finally:c.close()
def serve(work,config):
 work=Path(work);cfg=json.loads(Path(config).read_text());sc=Schema(cfg['schema']);role=cfg['role'];key=cfg['key'];epoch=secrets.token_hex(16);version=1
 require(hashlib.sha256(Path(__file__).with_name('ARGPARSE_DOMAIN.py').read_bytes()).hexdigest()=='2682d57a632f724e04b2ef186cf0bc347ac5ead43e52550142f75fb17ea3c25b','CI_WORKER_PIN')
 from ARGPARSE_DOMAIN import in_service
 from VALUE_R013 import validate_spec,application_id,endpoint_code
 from PARSER_VALUE_R013 import ValueStages, attach_class, validate_delivery
 rule=validate_spec(sc.spec); service_sha=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
 job=cfg['git_spec']
 require(job.get('profile')=='parser_value_R013','R013_WRONG_ENDPOINT')
 require(application_id(job)==rule['application_sha256'],'R013_APPLICATION_ID')
 stages=ValueStages(job)
 live_context=sc.spec['context']
 c=sqlite3.connect(work/'PHYSICAL.sqlite',isolation_level=None);c.row_factory=sqlite3.Row
 c.executescript('CREATE TABLE origins(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE,request TEXT,request_sha TEXT,receipt TEXT);CREATE TABLE effects(id TEXT PRIMARY KEY,payload TEXT,receipt TEXT);CREATE TABLE checkpoints(id TEXT PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE wire(seq INTEGER PRIMARY KEY AUTOINCREMENT,path TEXT,body TEXT,status INTEGER,reply TEXT);CREATE TABLE transitions(seq INTEGER PRIMARY KEY AUTOINCREMENT,old_version INTEGER,new_version INTEGER);')
 def signed(body):return {**body,'signature':sign(body,key)}
 def upstream(receipt,which,q=None):
  b={k:v for k,v in receipt.items() if k!='signature'};require(receipt['signature']==sign(b,cfg['upstream_keys'][which]),'70_UPSTREAM_SIGNATURE')
  require(receipt['role']==which and receipt['schema_sha']==sc.digest and (q is None or receipt['coord']==q),'70_UPSTREAM_BIND')
 def cp_ok(cp,current):
  return cp['schema_sha']==sc.digest and cp['context']==sc.spec['context'] and all(
   current[k]['role']==k and current[k]['schema_sha']==cp['schema_sha'] and
   current[k]['context']==cp['context'] and current[k]['version']==v and current[k]['epoch']==cp['epochs'][k]
   for k,v in cp['versions'].items())
 def process(path,b):
  nonlocal version,live_context
  if path=='/status':return {'role':role,'epoch':epoch,'version':version,'context':live_context,'schema_sha':sc.digest}
  if path=='/test-context' and job.get('profile')=='file_read_R005':
   require(role in ('A','B') and b.get('token')==cfg['admin_token'] and isinstance(b.get('context'),str) and b['context'],'R005_CONTEXT_CONTROL')
   previous=live_context
   live_context=b['context']
   return {'old':previous,'new':live_context}
  if path=='/advance':
   require(b.get('token')==cfg['admin_token'],'70_ADMIN');old=version;version+=1;c.execute('INSERT INTO transitions(old_version,new_version) VALUES(?,?)',(old,version));return {'old':old,'new':version}
  if path=='/commit':
   require(role=='TARGET','70_COMMIT_ROLE');old=c.execute('SELECT * FROM effects WHERE id=?',(b['id'],)).fetchone()
   if old:require(old['payload']==js(b),'70_COMMIT_CONFLICT');return {**json.loads(old['receipt']),'reconciled':True}
   lease=b['lease'];paid=c.execute('SELECT receipt FROM origins WHERE id=?',(lease['paid_id'],)).fetchone();require(paid and lease==json.loads(paid[0])['lease'] and lease['epoch']==epoch and lease['phase']==version,'70_LEASE')
   reply={k:b[k] for k in ('id','coord','label','cert_sha','source_sha')};reply.update(validate_delivery(c,b,service_sha,rule,live_context,epoch,version));reply.update(status='COMMITTED',lease_sha=dg(lease),phase=version,reconciled=False);c.execute('INSERT INTO effects VALUES(?,?,?)',(b['id'],js(b),js(reply)));return reply
  require(path=='/origin' and sc.valid(b['coord']),'70_ORIGIN_INPUT');ident=b['id'];old=c.execute('SELECT * FROM origins WHERE id=?',(ident,)).fetchone()
  if old:require(old['request_sha']==dg(b),'70_ORIGIN_ID_CONFLICT');return json.loads(old['receipt'])
  q=b['coord'];base={'id':ident,'coord':q,'epoch':epoch,'role':role,'version':version,'context':live_context,'schema_sha':sc.digest,'mode':b['mode']}
  if role in ('A','B'):
   if role=='B':require(sc.coherent(q,b['prior_prepared'],('A',)),'70_PREPARED_A')
   base.update(label='ALLOW',prepared=sc.prepared(q,(role,)))
   base.update(stages.upstream(role,b))
  else:
   if b.get('checkpoint'):
    chosen=b['checkpoint'];r=c.execute('SELECT * FROM checkpoints WHERE id=?',(chosen['id'],)).fetchone();require(r and r['digest']==chosen['digest'],'70_ORIGINAL_CP_IDENTITY');cp=json.loads(r['body']);current={k:fetch(p) for k,p in cfg['peer_ready'].items()}
    require(cp_ok(cp,current),'70_CHECKPOINT_VERSION_CONTEXT');require(set(b['patch'])<=set(cp['mutable']),'70_PATCH_PERMISSION');require(sc.patch(cp['request'],b['patch'])==q,'70_CP_PATCH_COORD')
    require(sc.coherent(q,b['prepared']),'70_REPLAY_DUAL_FIELDS')
    if cp['stage']==1:
     fresh=b['fresh_b']
     upstream(fresh,'B',q)
     require(fresh['prepared']==sc.prepared(q,('B',)),'70_REPLAY_B_BIND')
     require(all(fresh[k]==current['B'][k] for k in ('version','epoch','context','schema_sha')),'R005_FRESH_B_CONTEXT')
    base['replay']={'checkpoint':chosen,'patch':b['patch'],'stage':cp['stage'],'prepared_sha':dg(b['prepared'])}
   else:
    upstream(b['upstream']['A'],'A',q);upstream(b['upstream']['B'],'B',q);require(sc.coherent(q,b['prepared']),'70_FULL_DUAL_FIELDS')
    require(b['prepared']=={**b['upstream']['A']['prepared'],**b['upstream']['B']['prepared']},'70_FULL_RECEIPTS')
    if b['mode']=='ORIGINAL_E1':
     cps=[]
     for stage in (1,2):
      roles=('A',) if stage==1 else ('A','B');cp={'id':ident+'/CP'+str(stage),'source':ident,'stage':stage,'request':q,'prepared':sc.prepared(q,roles),'mutable':list(sc.names),'schema_sha':sc.digest,'context':sc.spec['context'],'versions':{k:b['upstream'][k]['version'] for k in roles},'epochs':{k:b['upstream'][k]['epoch'] for k in roles},'upstream_receipts':{k:b['upstream'][k] for k in roles}}
      c.execute('INSERT INTO checkpoints VALUES(?,?,?)',(cp['id'],js(cp),dg(cp)));cps.append({'body':cp,'digest':dg(cp)})
     base['checkpoints']=cps
   # Decision is evaluated on the values actually delivered to the node.
   decoded={}
   from SCHEMA_C70 import set_value
   for e in sc.entries:
    v=b['prepared'][e['path']]-e['offset'];require(v%e['multiplier']==0,'70_WIRE_INTEGER');set_value(decoded,e['path'],v//e['multiplier'])
   require(decoded==q,'70_DECODED_REQUEST');base.update(prepared_sha=dg(b['prepared']),phase=version)
   base.update(in_service(stages,decoded,version,b,cp if b.get('checkpoint') else None))
   attach_class(c,base,rule)
   base['lease']={'epoch':epoch,'phase':version,'paid_id':ident,'nonce':secrets.token_hex(16),'schema_sha':sc.digest}
  receipt=signed(base);c.execute('INSERT INTO origins(id,request,request_sha,receipt) VALUES(?,?,?,?)',(ident,js(b),dg(b),js(receipt)));return receipt
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def do_POST(self):
   b={}
   try:
    n=int(self.headers.get('Content-Length','0'));require(0<n<2000000,'70_BODY');b=json.loads(self.rfile.read(n));c.execute('BEGIN IMMEDIATE')
    reply=process(self.path,b);c.commit();status=200
   except Exception as e:
    if c.in_transaction:c.rollback()
    reply={'error':str(e)};status=409
   c.execute('INSERT INTO wire(path,body,status,reply) VALUES(?,?,?,?)',(self.path,js(b),status,js(reply)));raw=js(reply).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
 server=HTTPServer(('127.0.0.1',0),Handler);ready={'protocol_files_sha':endpoint_code(Path(__file__).parent),'result_protocol':rule['kind'],'service_sha':service_sha,'port':server.server_address[1],'epoch':epoch,'role':role,'schema_sha':sc.digest};(work/'READY.json').write_text(js(ready)+'\n')
 try:server.serve_forever()
 finally:server.server_close();c.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',required=True);p.add_argument('--config',required=True);a=p.parse_args();serve(a.work,a.config)
