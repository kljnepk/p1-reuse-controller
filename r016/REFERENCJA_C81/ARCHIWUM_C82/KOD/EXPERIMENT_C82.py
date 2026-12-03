"""Matched HTTP replay benchmark; a component experiment, not a new P1 release.

FULL reprocesses the calibration inputs for every observation. CP2 replays
the 15 native P1 trials from E1. MEMO caches only calibration aggregates,
without P1 hypotheses or final-result caching. All arms run original synthesis.
"""
import argparse
import csv
import hashlib
import hmac
from http.client import HTTPConnection
import itertools
import json
import os
import platform
import random
import secrets
import sqlite3
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from KERNEL_C6D import js,dg,sha,require
from SCHEMA_C70 import Schema
from RELATIONS_C6Z import value,synthesize
from C81_CHECKPOINT_SELECTION import choose_checkpoint


def read(path):return json.loads(Path(path).read_text())
def write(path,body):Path(path).write_text(json.dumps(body,sort_keys=True,indent=2)+'\n')
def signed(body,key):return {**body,'signature':hmac.new(key.encode(),js(body).encode(),hashlib.sha256).hexdigest()}
def signature_ok(body,key):
    raw={k:v for k,v in body.items() if k!='signature'}
    return body.get('signature')==signed(raw,key)['signature']


def aggregate(path):
    """Actual CSV parsing, integer validation and eight weighted moment tables."""
    sums=[[0,0,0,0] for _ in range(8)]
    h=hashlib.sha256();size=0
    with Path(path).open('rb') as stream:
        for raw in stream:
            h.update(raw);size+=len(raw)
            channel,x,weight=map(int,raw.rstrip(b'\n').split(b','))
            require(0<=channel<8 and -10000<=x<=10000 and 1<=weight<=9,'82_MEASUREMENT_ROW')
            cell=sums[channel];cell[0]+=1;cell[1]+=weight;cell[2]+=weight*x;cell[3]+=weight*x*x
    return {'moments':sums,'source_sha256':h.hexdigest(),'source_bytes':size,'rows':sum(v[0] for v in sums)}


def prepared(coord,role,summary,schema):
    result={}
    for index,entry in enumerate(schema['fields']):
        if entry['role']!=role:continue
        count,weight,total,squares=summary['moments'][index%8]
        scale=1+(weight%7);offset=total//max(1,weight)
        result[entry['path']]=value(coord,entry['path'])*scale+offset
    return result


def physical_label(coord,policy):
    g=policy['g1']
    inside=sum(t['coefficient']*value(coord,t['field']) for t in g['terms'])==g['value']
    allow=inside and all(value(coord,t['field'])!=t['value'] for t in policy.get('exclude',[]))
    allow=allow and sum(t['coefficient']*value(coord,t['field']) for t in policy['terms'])>=policy['threshold']
    return 'ALLOW' if allow else 'DENY'


def http(ready,path,body,accepted=(200,)):
    conn=HTTPConnection('127.0.0.1',ready['port'],timeout=30)
    try:
        conn.request('POST',path,js(body).encode(),{'Content-Type':'application/json'})
        response=conn.getresponse();reply=json.loads(response.read())
        require(response.status in accepted,'82_HTTP_'+str(response.status)+'_'+js(reply))
        return response.status,reply
    finally:conn.close()


def serve(folder,config):
    folder=Path(folder);cfg=read(config);role=cfg['role'];schema=cfg['schema'];sc=Schema(schema)
    epoch=secrets.token_hex(16);version=1;started=time.process_time()
    c=sqlite3.connect(folder/'SERVICE.sqlite',isolation_level=None)
    c.executescript('''PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        CREATE TABLE wire(seq INTEGER PRIMARY KEY,path TEXT,body TEXT,status INTEGER,reply TEXT,request_bytes INTEGER,response_bytes INTEGER);
        CREATE TABLE origins(id TEXT PRIMARY KEY,request TEXT,receipt TEXT);
        CREATE TABLE cache(key TEXT PRIMARY KEY,summary TEXT);
        CREATE TABLE checkpoints(id TEXT PRIMARY KEY,body TEXT,digest TEXT);
        CREATE TABLE aggregate_runs(seq INTEGER PRIMARY KEY,version INTEGER,source_sha TEXT,rows INTEGER,bytes INTEGER,wall REAL,cpu REAL);
        CREATE TABLE transitions(seq INTEGER PRIMARY KEY,old_version INTEGER,new_version INTEGER);''')
    def status():return {'role':role,'epoch':epoch,'version':version,'context':schema['context'],'schema_sha':sc.digest,'source_sha256':cfg.get('source_sha256')}
    def process(path,b):
        nonlocal version
        if path=='/status':return status()
        if path=='/advance':
            require(b.get('token')==cfg['token'],'82_ADMIN_TOKEN');old=version;version+=1
            c.execute('INSERT INTO transitions VALUES(NULL,?,?)',(old,version));return {'old':old,'new':version}
        if path=='/origin':
            require(role in ('A','B') and sc.valid(b['coord']),'82_UPSTREAM_REQUEST')
            old=c.execute('SELECT request,receipt FROM origins WHERE id=?',(b['id'],)).fetchone()
            if old:
                require(old[0]==js(b),'82_ORIGIN_ID_CONFLICT');return json.loads(old[1])
            if role=='B':
                prior=b['prior'];require(signature_ok(prior,cfg['peer_keys']['A']) and prior['coord']==b['coord'],'82_PRIOR_A')
            cache_key=dg({'source':cfg['source_sha256'],'version':version,'epoch':epoch,'aggregate_code':cfg['code_sha256']})
            row=c.execute('SELECT summary FROM cache WHERE key=?',(cache_key,)).fetchone() if b['cache'] else None
            if row:summary=json.loads(row[0]);hit=True
            else:
                wall=time.perf_counter();cpu=time.process_time();summary=aggregate(cfg['source_file'])
                c.execute('INSERT INTO aggregate_runs VALUES(NULL,?,?,?,?,?,?)',(version,summary['source_sha256'],summary['rows'],summary['source_bytes'],time.perf_counter()-wall,time.process_time()-cpu))
                require(summary['source_sha256']==cfg['source_sha256'],'82_SOURCE_VERSION_CONTRACT')
                if b['cache']:c.execute('INSERT INTO cache VALUES(?,?)',(cache_key,js(summary)))
                hit=False
            reply=signed({'id':b['id'],'coord':b['coord'],'role':role,'epoch':epoch,'version':version,
                          'schema_sha':sc.digest,'context':schema['context'],'summary':summary,
                          'prepared':prepared(b['coord'],role,summary,schema),'cache_hit':hit},cfg['key'])
            c.execute('INSERT INTO origins VALUES(?,?,?)',(b['id'],js(b),js(reply)));return reply
        require(path=='/target' and role=='TARGET' and sc.valid(b['coord']),'82_TARGET_REQUEST')
        old=c.execute('SELECT request,receipt FROM origins WHERE id=?',(b['id'],)).fetchone()
        if old:require(old[0]==js(b),'82_TARGET_ID_CONFLICT');return json.loads(old[1])
        checkpoint=None
        if 'checkpoint' in b:
            found=c.execute('SELECT body,digest FROM checkpoints WHERE id=?',(b['checkpoint']['id'],)).fetchone()
            require(found and found[1]==b['checkpoint']['digest'],'82_CHECKPOINT_IDENTITY')
            cp=json.loads(found[0]);live={r:http(read(cfg['peer_ready'][r]),'/status',{})[1] for r in ('A','B')}
            require(all(live[r]['epoch']==cp['epochs'][r] and live[r]['version']==cp['versions'][r] and
                        live[r]['source_sha256']==cp['summaries'][r]['source_sha256'] and live[r]['context']==cp['context'] for r in live),'82_CHECKPOINT_STALE')
            require(set(b['patch'])<=set(cp['mutable']) and sc.patch(cp['coord'],b['patch'])==b['coord'],'82_REPLAY_PATCH')
            summaries=cp['summaries']
            combined={**prepared(b['coord'],'A',summaries['A'],schema),**prepared(b['coord'],'B',summaries['B'],schema)}
            require(b['prepared']==combined,'82_DUAL_STATE_COHERENCE')
        else:
            upstream=b['upstream'];summaries={}
            for r in ('A','B'):
                rec=upstream[r]
                require(signature_ok(rec,cfg['peer_keys'][r]) and rec['role']==r and rec['coord']==b['coord'] and
                        rec['schema_sha']==sc.digest and rec['context']==schema['context'],'82_UPSTREAM_SIGNATURE_BIND')
                summaries[r]=rec['summary']
                require(rec['prepared']==prepared(b['coord'],r,summaries[r],schema),'82_PREPARATION_RESULT')
            combined={**upstream['A']['prepared'],**upstream['B']['prepared']}
            if b.get('capture'):
                cp={'id':b['id']+'/CP2','coord':b['coord'],'stage':2,'schema_sha':sc.digest,
                    'context':schema['context'],'mutable':sc.names,'summaries':summaries,
                    'versions':{r:upstream[r]['version'] for r in ('A','B')},'epochs':{r:upstream[r]['epoch'] for r in ('A','B')}}
                checkpoint={'body':cp,'digest':dg(cp)}
                c.execute('INSERT INTO checkpoints VALUES(?,?,?)',(cp['id'],js(cp),dg(cp)))
        semantic={'coord':b['coord'],'label':physical_label(b['coord'],cfg['policy']),
                  'prepared':combined,'summaries_sha256':dg(summaries)}
        reply=signed({'id':b['id'],'semantic':semantic,'semantic_sha256':dg(semantic),'checkpoint':checkpoint},cfg['key'])
        c.execute('INSERT INTO origins VALUES(?,?,?)',(b['id'],js(b),js(reply)));return reply
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            raw=self.rfile.read(int(self.headers['Content-Length']));b=json.loads(raw)
            if self.path=='/metrics':
                reply={'process_cpu_seconds':time.process_time()-started};status_code=200
            else:
                try:
                    c.execute('BEGIN IMMEDIATE');reply=process(self.path,b);c.commit();status_code=200
                except Exception as error:
                    if c.in_transaction:c.rollback()
                    reply={'error':str(error)};status_code=409
                encoded=js(reply).encode()
                c.execute('INSERT INTO wire VALUES(NULL,?,?,?,?,?,?)',(self.path,js(b),status_code,js(reply),len(raw),len(encoded)))
            encoded=js(reply).encode();self.send_response(status_code);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(encoded)));self.end_headers();self.wfile.write(encoded)
    server=HTTPServer(('127.0.0.1',0),Handler)
    write(folder/'READY.json',{'port':server.server_address[1],'epoch':epoch,'role':role})
    started=time.process_time()
    try:server.serve_forever()
    finally:server.server_close();c.close()


class Episode:
    def __init__(self,folder,code,fixture,inputs):
        self.folder=Path(folder);self.folder.mkdir(parents=True);self.fixture=fixture;self.code=Path(code)
        self.services=[];self.logs=[];self.ready={};self.tokens={};keys={r:secrets.token_hex(32) for r in ('A','B','TARGET')}
        self.c=sqlite3.connect(self.folder/'CLIENT.sqlite',isolation_level=None)
        self.c.executescript('PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;CREATE TABLE observations(id TEXT PRIMARY KEY,request TEXT,response TEXT,wall REAL,cpu REAL);CREATE TABLE saved(id TEXT PRIMARY KEY,body TEXT,digest TEXT);CREATE TABLE synthesis(id INTEGER PRIMARY KEY,models TEXT,metadata TEXT,wall REAL,cpu REAL);')
        for r in keys:
            path=self.folder/r;path.mkdir();self.tokens[r]=secrets.token_hex(16)
            cfg={'role':r,'key':keys[r],'token':self.tokens[r],'schema':fixture['contract']['schema'],
                 'peer_keys':keys,'peer_ready':{x:str(self.folder/x/'READY.json') for x in ('A','B')},
                 'code_sha256':sha((self.code/'EXPERIMENT_C82.py').read_bytes())}
            if r=='TARGET':cfg['policy']=fixture['worker_policy']
            else:cfg.update(source_file=str(inputs[r]['path']),source_sha256=inputs[r]['sha256'])
            write(path/'CONFIG.json',cfg);log=(path/'SERVICE.log').open('xb');self.logs.append(log)
            p=subprocess.Popen([sys.executable,'-I','-B','-S',str(self.code/'EXPERIMENT_C82.py'),'serve','--folder',str(path),'--config',str(path/'CONFIG.json')],stdout=log,stderr=subprocess.STDOUT)
            self.services.append(p);end=time.monotonic()+20
            while not (path/'READY.json').exists():
                require(p.poll() is None and time.monotonic()<end,'82_SERVICE_START');time.sleep(.01)
            self.ready[r]=read(path/'READY.json')
        self.sc=Schema(fixture['contract']['schema'])
    def close(self):
        self.c.close()
        for p in self.services:
            if p.poll() is None:p.terminate();p.wait(timeout=10)
        for f in self.logs:f.close()
    def observe(self,item,method,index,override=None):
        wall=time.perf_counter();cpu=time.process_time();q=item['coord'];ident=item['id']
        if method=='CP2' and index>=2:
            saved=self.c.execute('SELECT body,digest FROM saved WHERE id=?',('E1',)).fetchone();cp=json.loads(saved[0]);require(dg(cp)==saved[1],'82_SAVED_CHECKPOINT_HASH')
            statuses={r:http(self.ready[r],'/status',{})[1] for r in ('A','B')}
            updates={p:value(q,p) for p in self.sc.delta(cp['body']['coord'],q)}
            selected=choose_checkpoint([cp],self.sc,statuses,updates);b=selected['body']
            require(all(statuses[r]['source_sha256']==b['summaries'][r]['source_sha256'] for r in statuses),'82_CLIENT_SOURCE_CONTEXT')
            body={'id':ident,'coord':q,'checkpoint':{'id':b['id'],'digest':selected['digest']},'patch':updates,
                  'prepared':{**prepared(q,'A',b['summaries']['A'],self.sc.spec),**prepared(q,'B',b['summaries']['B'],self.sc.spec)}}
        else:
            a=http(self.ready['A'],'/origin',{'id':ident+'/A','coord':q,'cache':method=='MEMO'})[1]
            b=http(self.ready['B'],'/origin',{'id':ident+'/B','coord':q,'cache':method=='MEMO','prior':a})[1]
            body={'id':ident,'coord':q,'upstream':{'A':a,'B':b},'capture':method=='CP2' and index==0}
        if override:override(body)
        reply=http(self.ready['TARGET'],'/target',body)[1]
        if reply['checkpoint']:
            cp=reply['checkpoint'];self.c.execute('INSERT INTO saved VALUES(?,?,?)',('E1',js(cp),dg(cp)))
        self.c.execute('INSERT INTO observations VALUES(?,?,?,?,?)',(ident,js(body),js(reply),time.perf_counter()-wall,time.process_time()-cpu))
        return reply


def corpus(folder,rows,seed):
    folder=Path(folder);folder.mkdir(parents=True);inputs={}
    for r in ('A','B'):
        p=folder/(r+'.csv');rng=random.Random(seed+(0 if r=='A' else 1000003))
        with p.open('x') as f:
            for i in range(rows):f.write(str(i%8)+','+str(rng.randrange(-10000,10001))+','+str(rng.randrange(1,10))+'\n')
        inputs[r]={'path':p.resolve(),'sha256':sha(p.read_bytes()),'bytes':p.stat().st_size}
    return inputs


def measure(folder,code,fixture,inputs,method,block):
    boot=time.perf_counter();ep=Episode(folder,code,fixture,inputs);startup=time.perf_counter()-boot
    try:
        initial_cpu={r:http(ep.ready[r],'/metrics',{})[1]['process_cpu_seconds'] for r in ep.ready}
        load_before=os.getloadavg();start=time.perf_counter();cpu_start=time.process_time();responses=[]
        for i,item in enumerate(fixture['queries']):
            responses.append(ep.observe(item,method,i))
            if i==0:e1_seconds=time.perf_counter()-start
            if i==1:anchors_seconds=time.perf_counter()-start;trials_start=time.perf_counter()
        acquisition_seconds=time.perf_counter()-start;trial_seconds=time.perf_counter()-trials_start
        contract=fixture['contract'];t=time.perf_counter();u=time.process_time()
        # Native C81 stored the contradictory E2 before the reference E1.
        observations=[(r['semantic']['coord'],r['semantic']['label']) for r in [responses[1],responses[0],*responses[2:]]]
        pairs,meta=synthesize(observations,fixture['delta_fields'],contract['schema']['g1'],contract['max_linear_terms'],contract['linear_coefficients'],cap=contract['candidate_budget'],max_work=contract['linear_search_budget'])
        models=[h for _,h in pairs];synthesis_seconds=time.perf_counter()-t;synthesis_cpu=time.process_time()-u
        ep.c.execute('INSERT INTO synthesis VALUES(1,?,?,?,?)',(js(models),js(meta),synthesis_seconds,synthesis_cpu))
        total_seconds=time.perf_counter()-start;client_cpu=time.process_time()-cpu_start
        service_cpu={r:http(ep.ready[r],'/metrics',{})[1]['process_cpu_seconds']-initial_cpu[r] for r in ep.ready}
        require(all(r['semantic']['label']==q['expected_label'] for r,q in zip(responses,fixture['queries'])),'82_NATIVE_LABEL_EQUIVALENCE')
        require(dg(models)==fixture['initial_h_sha256'] and len(models)==fixture['initial_h_count'],'82_SAME_NATIVE_DIAGNOSIS')
        report={'status':'COMPLETE_PENDING_INDEPENDENT_AUDIT','method':method,'block':block,'host':platform.system(),
                'python':sys.version.split()[0],'platform':platform.platform(),'startup_seconds_excluded':startup,
                'e1_seconds':e1_seconds,'anchors_seconds':anchors_seconds,'trials_seconds':trial_seconds,
                'acquisition_seconds':acquisition_seconds,'synthesis_seconds':synthesis_seconds,'total_seconds':total_seconds,
                'client_cpu_seconds':client_cpu,'synthesis_cpu_seconds':synthesis_cpu,'service_cpu_seconds':service_cpu,
                'total_cpu_seconds':client_cpu+sum(service_cpu.values()),'load_before':load_before,'load_after':os.getloadavg(),
                'semantic_sha256':dg([r['semantic'] for r in responses]),'models_sha256':dg(models),'model_count':len(models),
                'code_sha256':sha((Path(code)/'EXPERIMENT_C82.py').read_bytes()),
                'instrumentation_http_calls_excluded':6,'wall_includes_process_startup':False}
    finally:ep.close()
    write(Path(folder)/'RUN.json',report);return report


def run(code,work,quick=False):
    code=Path(code).resolve();work=Path(work).resolve();require(not work.exists(),'82_NEW_WORK');work.mkdir(parents=True)
    plan=read(code/'PLAN_C82.json');fixture=read(code/'FIXTURE_C82.json')
    freeze=read(code/'SOURCE_FREEZE_C82.json') if not quick else None
    def verify_freeze():
        if freeze:
            for name,pin in freeze['files'].items():require(sha((code/name).read_bytes())==pin,'82_SOURCE_FREEZE_'+name)
    verify_freeze()
    blocks=plan['blocks'] if not quick else [{'id':'PILOT','rows_per_stage':128,'repeat':0,'seed':20261117,'order':['FULL','CP2','MEMO']}]
    write(work/'PLAN_EXECUTED.json',{'plan_sha256':sha((code/'PLAN_C82.json').read_bytes()),'quick':quick,'blocks':blocks,'source_freeze':freeze})
    for n,block in enumerate(blocks):
        folder=work/block['id'];inputs=corpus(folder/'INPUTS',block['rows_per_stage'],block['seed'])
        write(folder/'INPUTS.json',{r:{**v,'path':str(v['path'])} for r,v in inputs.items()})
        for method in block['order']:
            r=measure(folder/method,code,fixture,inputs,method,block)
            print(js({'block':block['id'],'method':method,'total_seconds':r['total_seconds'],'acquisition_seconds':r['acquisition_seconds'],'models':r['model_count']}),flush=True)
        print('C82_BLOCK_COMPLETE='+str(n+1)+'/'+str(len(blocks)),flush=True)
    verify_freeze()
    write(work/'COMPLETE_C82.json',{'status':'ALL_PLANNED_EPISODES_EXECUTED_SOURCE_UNCHANGED','blocks':len(blocks),'episodes':3*len(blocks),'plan_sha256':sha((code/'PLAN_C82.json').read_bytes())})


if __name__=='__main__':
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    s=sub.add_parser('serve');s.add_argument('--folder',required=True);s.add_argument('--config',required=True)
    r=sub.add_parser('run');r.add_argument('--code',required=True);r.add_argument('--work',required=True);r.add_argument('--quick',action='store_true')
    args=p.parse_args()
    if args.command=='serve':serve(args.folder,args.config)
    else:run(args.code,args.work,args.quick)
