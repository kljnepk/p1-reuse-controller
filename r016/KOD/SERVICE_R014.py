"""One physical worker, one epoch, one parser and one origin/effect ledger across all local classes."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

from ARGPARSE_DOMAIN import in_service
from KERNEL_C6D import dg,js,require,sha
from LOCAL_CLASSES_R014 import Catalog,endpoint_code
from PARSER_VALUE_R013 import ValueStages
from RUNTIME_C71 import call,dispatch_binding,request_binding
from SCHEMA_C70 import Schema,set_value
from VALUE_R013 import application_id,receipt_value

def signature(body,key):
    return hmac.new(key.encode(),js(body).encode(),hashlib.sha256).hexdigest()

class Node:
    def __init__(self,work,cfg):
        self.work=work;self.cfg=cfg;self.schema=Schema(cfg['schema']);self.catalog=Catalog(self.schema)
        self.role=cfg['role'];self.service_sha=sha(Path(__file__).read_bytes())
        job=cfg['git_spec'];self.rule=self.catalog.rule
        require(application_id(job)==self.rule['application_sha256'] and job['profile']=='parser_value_R013','R014_PARSER_APPLICATION')
        self.stages=ValueStages(job)
        self.c=sqlite3.connect(work/'PHYSICAL.sqlite',isolation_level=None)
        self.c.row_factory=sqlite3.Row
        self.c.executescript('''
        CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY, config TEXT, epoch TEXT, version INTEGER);
        CREATE TABLE IF NOT EXISTS origins(seq INTEGER PRIMARY KEY AUTOINCREMENT,scope TEXT,id TEXT,request TEXT,request_sha TEXT,receipt TEXT,UNIQUE(scope,id));
        CREATE TABLE IF NOT EXISTS effects(scope TEXT,id TEXT,payload TEXT,receipt TEXT,PRIMARY KEY(scope,id));
        CREATE TABLE IF NOT EXISTS checkpoints(scope TEXT,id TEXT,body TEXT,digest TEXT,PRIMARY KEY(scope,id));
        CREATE TABLE IF NOT EXISTS controller_nonces(nonce TEXT PRIMARY KEY,path TEXT NOT NULL,request_sha TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS wire(seq INTEGER PRIMARY KEY AUTOINCREMENT,path TEXT,body TEXT,status INTEGER,reply TEXT);
        ''')
        identity=dg(dict(config={k:v for k,v in cfg.items() if k not in ('peer_ready','git_spec')},
                         code=endpoint_code(Path(__file__).parent),app=application_id(job)))
        self.c.execute('INSERT OR IGNORE INTO identity VALUES(1,?,?,1)',(identity,secrets.token_hex(16)))
        saved,self.epoch=self.c.execute('SELECT config,epoch FROM identity WHERE id=1').fetchone()
        require(saved==identity,'R014_DIFFERENT_PHYSICAL_NODE')

    def status(self):
        phase=self.c.execute('SELECT version FROM identity WHERE id=1').fetchone()[0]
        return dict(role=self.role,epoch=self.epoch,version=phase,context=self.schema.spec['context'],schema_sha=self.schema.digest)

    def upstream(self,receipt,role,q,scope):
        raw={k:v for k,v in receipt.items() if k!='signature'}
        require(receipt['signature']==signature(raw,self.cfg['upstream_keys'][role]) and receipt['role']==role and
                receipt['schema_sha']==self.schema.digest and receipt['coord']==q and receipt['class_id']==scope,'R014_UPSTREAM_BIND')
        return receipt

    def source(self,scope,ident):
        row=self.c.execute('SELECT receipt,request_sha FROM origins WHERE scope=? AND id=?',(scope,ident)).fetchone()
        require(row,'R014_NO_SCOPED_SOURCE')
        return json.loads(row['receipt']),row['request_sha']

    def authenticate(self,path,b,headers):
        if path not in ('/origin','/commit'):
            return
        nonce=headers.get('X-P1-Controller-Nonce');provided=headers.get('X-P1-Controller-MAC','')
        require(type(nonce) is str and len(nonce)==48 and all(c in '0123456789abcdef' for c in nonce),'R014_CONTROLLER_NONCE')
        expected=signature(request_binding(self.status(),path,b,nonce),self.cfg['controller_key'])
        require(hmac.compare_digest(provided,expected),'R014_CONTROLLER_AUTH')
        require(not self.c.execute('SELECT 1 FROM controller_nonces WHERE nonce=?',(nonce,)).fetchone(),'R014_CONTROLLER_REPLAY')
        if path=='/commit':
            expected=signature(dispatch_binding(self.status(),b),self.cfg['dispatch_key'])
            require(hmac.compare_digest(headers.get('X-P1-Dispatch-MAC',''),expected),'R014_DISPATCH_AUTH')
        self.c.execute('INSERT INTO controller_nonces VALUES(?,?,?)',(nonce,path,dg(b)))

    def target(self,scope,b,base):
        sc=self.schema;q=b['coord'];cp=None;ident=b['id']
        require(sc.coherent(q,b['prepared']),'R014_PREPARED_INPUT')
        if 'checkpoint' in b:
            chosen=b['checkpoint']
            saved=self.c.execute('SELECT body,digest FROM checkpoints WHERE scope=? AND id=?',(scope,chosen['id'])).fetchone()
            require(saved and saved['digest']==chosen['digest'],'R014_SCOPE_CHECKPOINT')
            cp=json.loads(saved['body']);current={k:call(json.loads(Path(p).read_text()),'/status',{}) for k,p in self.cfg['peer_ready'].items()}
            require(cp['schema_sha']==sc.digest and cp['class_id']==scope and cp['context']==base['context'] and
                    all(current[k]['role']==k and current[k]['schema_sha']==sc.digest and current[k]['version']==v and
                        current[k]['epoch']==cp['epochs'][k] and current[k]['context']==cp['context'] for k,v in cp['versions'].items()),
                    '70_CHECKPOINT_VERSION_CONTEXT')
            require(set(b['patch'])<=set(cp['mutable']) and sc.patch(cp['request'],b['patch'])==q,'R014_SUBSTITUTION')
            if cp['stage']==1:
                fresh=self.upstream(b['fresh_b'],'B',q,scope)
                require(fresh['prepared']==sc.prepared(q,('B',)) and
                        all(fresh[k]==current['B'][k] for k in ('epoch','version','context','schema_sha')),'R005_FRESH_B_CONTEXT')
            base['replay']=dict(checkpoint=chosen,patch=b['patch'],stage=cp['stage'],prepared_sha=dg(b['prepared']))
        else:
            a=self.upstream(b['upstream']['A'],'A',q,scope);bprep=self.upstream(b['upstream']['B'],'B',q,scope)
            require(b['prepared']=={**a['prepared'],**bprep['prepared']},'R014_FULL_PREPARATION')
            if b['mode']=='ORIGINAL_E1':
                require(ident==self.rule['source_id'],'R014_SOURCE_BIND')
                base['checkpoints']=[]
                for stage,roles in ((1,('A',)),(2,('A','B'))):
                    saved=dict(id=ident+'/CP'+str(stage),source=ident,class_id=scope,stage=stage,request=q,
                               prepared=sc.prepared(q,roles),mutable=[p for p in sc.names if p!=self.catalog.field],
                               schema_sha=sc.digest,context=base['context'],versions={k:b['upstream'][k]['version'] for k in roles},
                               epochs={k:b['upstream'][k]['epoch'] for k in roles},upstream_receipts={k:b['upstream'][k] for k in roles})
                    self.c.execute('INSERT INTO checkpoints VALUES(?,?,?,?)',(scope,saved['id'],js(saved),dg(saved)))
                    base['checkpoints'].append(dict(body=saved,digest=dg(saved)))
        decoded={}
        for e in sc.entries:
            n=b['prepared'][e['path']]-e['offset'];require(n%e['multiplier']==0,'R014_WIRE_INTEGER')
            set_value(decoded,e['path'],n//e['multiplier'])
        require(decoded==q and self.catalog.owner(decoded)==scope,'R014_WIRE_SCOPE')
        base.update(prepared_sha=dg(b['prepared']),phase=base['version'])
        base.update(in_service(self.stages,decoded,base['phase'],b,cp))
        actual=receipt_value(base)
        original=actual if b['mode']=='ORIGINAL_E1' else receipt_value(self.source(scope,self.rule['source_id'])[0])
        base.update(label='ALLOW' if actual==original else 'DENY',reference_value_sha256=dg(original),
                    lease=dict(epoch=self.epoch,phase=base['phase'],paid_id=ident,nonce=secrets.token_hex(16),
                               schema_sha=sc.digest,class_id=scope))

    def origin(self,scope,b):
        ident=b['id'];q=b['coord']
        old=self.c.execute('SELECT request_sha,receipt FROM origins WHERE scope=? AND id=?',(scope,ident)).fetchone()
        if old:
            require(old['request_sha']==dg(b),'R014_ORIGIN_CONFLICT')
            return json.loads(old['receipt'])
        base=dict(self.status(),id=ident,class_id=scope,coord=q,mode=b['mode'])
        if self.role=='TARGET':
            self.target(scope,b,base)
        else:
            if self.role=='B':
                require(self.schema.coherent(q,b['prior_prepared'],('A',)),'R014_PREPARED_A')
            base.update(label='ALLOW',prepared=self.schema.prepared(q,(self.role,)))
            base.update(self.stages.upstream(self.role,b))
        receipt=dict(base,signature=signature(base,self.cfg['key']))
        self.c.execute('INSERT INTO origins(scope,id,request,request_sha,receipt) VALUES(?,?,?,?,?)',(scope,ident,js(b),dg(b),js(receipt)))
        return receipt

    def commit(self,scope,b):
        require(self.role=='TARGET' and b['label']=='ALLOW','R014_COMMIT_TARGET')
        require(b.get('class_id')==scope and type(b.get('dispatch_revision')) is int and b['dispatch_revision']>0,
                'R014_DISPATCH_SCOPE')
        existing=self.c.execute('SELECT payload,receipt FROM effects WHERE scope=? AND id=?',(scope,b['id'])).fetchone()
        if existing:
            require(existing['payload']==js(b),'R014_EFFECT_ID_CONFLICT')
            return dict(json.loads(existing['receipt']),reconciled=True)
        lease=b['lease']
        require(lease.get('class_id')==scope,'R014_FOREIGN_LEASE')
        saved,_=self.source(scope,lease['paid_id'])
        phase=self.status()['version']
        require(lease==saved.get('lease') and lease['phase']==phase and lease['epoch']==self.epoch,'70_LEASE')
        anchor,rsha=self.source(scope,b['value_source']);original,_=self.source(scope,self.rule['source_id'])
        result=receipt_value(anchor)
        require(anchor['class_id']==scope and anchor['epoch']==self.epoch and anchor['version']==phase and
                anchor['context']==self.schema.spec['context'] and anchor['schema_sha']==lease['schema_sha'] and
                anchor['mode']=='PROSPECTIVE_VALIDATION' and anchor['label']=='ALLOW' and result==receipt_value(original),'R014_VALUE_SOURCE')
        raw=dict(id=anchor['id'],coord=anchor['coord'],label=anchor['label'],epoch=self.epoch,mode=anchor['mode'],
                 join_receipt=anchor,request_sha=rsha,source_sha=self.service_sha)
        require(dg(raw)==b['source_sha'] and b['client_value']==result and b['value_sha256']==dg(result),'R014_SCOPE_VALUE_BIND')
        ack={k:b[k] for k in ('id','coord','label','cert_sha','source_sha','value_source','client_value','value_sha256')}
        ack.update(class_id=scope,status='COMMITTED',lease_sha=dg(lease),phase=phase,reconciled=False)
        self.c.execute('INSERT INTO effects VALUES(?,?,?,?)',(scope,b['id'],js(b),js(ack)))
        return ack

    def exchange(self,path,b):
        if path=='/status':
            return self.status()
        if path=='/advance':
            require(b.get('token')==self.cfg['admin_token'],'R014_ADMIN')
            old=self.status()['version'];self.c.execute('UPDATE identity SET version=version+1 WHERE id=1')
            return dict(old=old,new=old+1)
        owner=self.catalog.owner(b['coord'])
        if path=='/origin':
            return self.origin(owner,b)
        require(path=='/commit','R014_ENDPOINT')
        return self.commit(owner,b)

def serve(work,config):
    work=Path(work);node=Node(work,json.loads(Path(config).read_text()))
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_POST(self):
            b={};authenticated=self.path not in ('/origin','/commit')
            try:
                n=int(self.headers.get('Content-Length','0'));require(0<n<2000000,'R014_BODY_LENGTH')
                b=json.loads(self.rfile.read(n));node.c.execute('BEGIN IMMEDIATE')
                node.authenticate(self.path,b,self.headers);authenticated=True;reply=node.exchange(self.path,b);status=200
                node.c.execute('INSERT INTO wire(path,body,status,reply) VALUES(?,?,?,?)',(self.path,js(b),status,js(reply)))
                node.c.commit()
            except Exception as error:
                node.c.rollback();status=409;reply={'error':str(error)}
                if authenticated:
                    node.c.execute('INSERT INTO wire(path,body,status,reply) VALUES(?,?,?,?)',(self.path,js(b),status,js(reply)))
            raw=js(reply).encode();self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    server=HTTPServer(('127.0.0.1',0),Handler)
    ready=dict(port=server.server_address[1],epoch=node.epoch,role=node.role,schema_sha=node.schema.digest,service_sha=node.service_sha,
               controller_auth=node.cfg['controller_auth_file'],
               protocol_files_sha=endpoint_code(Path(__file__).parent),result_protocol=node.rule['kind'],catalog_sha=node.catalog.digest,pid=os.getpid())
    tmp=work/'READY.partial';tmp.write_text(js(ready)+'\n');tmp.replace(work/'READY.json')
    try:
        server.serve_forever()
    finally:
        server.server_close();node.c.close()
