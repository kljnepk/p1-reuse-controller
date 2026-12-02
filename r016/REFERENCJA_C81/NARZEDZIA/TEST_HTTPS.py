"""Loopback tests of the two verified HTTPS paths. Only a temporary test CA is used."""
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
from unittest import mock
import zipfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('collect_ztm',HERE/'P1_C83T_POBIERZ_ZTM_R002.py')
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def run_tls_tests(folder):
    openssl=shutil.which('openssl')
    if not openssl:raise RuntimeError('openssl required for this optional integration test')
    def openssl_run(*args):
        subprocess.run([openssl,*args],cwd=folder,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    # Local OpenSSL config avoids relying on newer command-line addext support.
    cfg='[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=P1 Local QA CA\n[ext]\nbasicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n'
    (folder/'ca.cfg').write_text(cfg)
    openssl_run('req','-new','-x509','-nodes','-newkey','rsa:2048','-days','2','-sha256','-config','ca.cfg','-keyout','ca.key','-out','ca.pem')
    openssl_run('req','-new','-nodes','-newkey','rsa:2048','-subj','/CN=localhost','-keyout','leaf.key','-out','leaf.csr')
    (folder/'leaf.cfg').write_text('basicConstraints=critical,CA:false\nsubjectAltName=DNS:localhost\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    openssl_run('x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','2','-sha256','-extfile','leaf.cfg','-out','leaf.pem')
    stamp=module.service_epoch(module.date(2026,11,18),8*3600)
    def fixture_zip():
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:
            for name,body in {
                'agency':'agency_timezone\nEurope/Warsaw',
                'routes':'route_id,route_short_name\nr8,8\nr6,6',
                'stops':'stop_id,stop_code\nx,MILO42\ny,ROSR46\nz,RRAT73',
                'trips':'trip_id,service_id,route_id\nt8,s,r8\nt6,s,r6',
                'calendar_dates':'service_id,date,exception_type\ns,20261118,1',
                'stop_times':'trip_id,stop_sequence,stop_id,arrival_time,departure_time\nt8,7,x,08:00:00,08:00:00\nt8,8,y,08:07:00,08:07:00\nt6,1,y,08:14:00,08:14:00\nt6,2,z,08:19:00,08:19:00'
            }.items():z.writestr(name+'.txt',body+'\n')
        return f.getvalue()
    static=fixture_zip()
    def vi(value):
        out=bytearray()
        while value>127:out.append(128+(value&127));value>>=7
        out.append(value)
        return bytes(out)
    def field(n,v):
        return vi(n<<3)+vi(v) if isinstance(v,int) else vi((n<<3)|2)+vi(len(v))+v
    def fixture_rt(seq):
        header=field(1,b'2.0')+field(3,stamp+seq)
        entities=[]
        for trip,stop,number,when in [(b't8',b'y',8,stamp+420),(b't6',b'y',1,stamp+840)]:
            event=field(2,when+seq)
            upd=field(1,number)+field(4,stop)+field(2,event)+field(3,event)
            td=field(1,trip)+field(3,b'20261118')
            entities.append(field(2,field(1,trip)+field(3,field(1,td)+field(2,upd))))
        return field(1,header)+b''.join(entities)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            paths=self.server.counts
            paths[self.path]=paths.get(self.path,0)+1
            if self.path in ('/redirect','/downgrade'):
                self.send_response(302)
                self.send_header('Location','/ok' if self.path=='/redirect' else 'http://localhost/untrusted')
                self.end_headers();return
            if self.path=='/forbidden':
                self.send_error(403);return
            body={'/ok':b'ztm-test','/static':static}.get(self.path)
            if body is None:
                body=fixture_rt(paths[self.path]) if self.path=='/rt' else b'x'*512
            self.send_response(200)
            if self.path!='/unknown-size':self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
    srv=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    srv.counts={}
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder/'leaf.pem',folder/'leaf.key')
    srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    thread=threading.Thread(target=srv.serve_forever,daemon=True)
    thread.start()
    url='https://localhost:'+str(srv.server_port)
    def fails(func,kind):
        try:func()
        except module.SourcesFailed as e: assert e.attempts[-1]['kind']==kind,e.attempts; return e.attempts
        else:raise AssertionError('A failure was required: '+kind)
    results=[]
    try:
        base_env={k:v for k,v in os.environ.items() if k.upper() not in ('SSL_CERT_FILE','CURL_CA_BUNDLE','SSL_CERT_DIR')}
        base_env.update(NO_PROXY='localhost,127.0.0.1',no_proxy='localhost,127.0.0.1')
        with mock.patch.dict(os.environ,base_env,clear=True), mock.patch.object(module.platform,'system',return_value='Darwin'):
            # Use real curl and real Python and do not give either the temporary CA.
            logs=fails(lambda:module.fetch(url+'/ok',64),'TLS_CERTIFICATE')
            assert [a['client'] for a in logs]==['/usr/bin/curl','python-urllib']
            results.append('untrusted_chain_rejected_by_both_real_clients')
            # Only Python knows this temporary CA. A curl error must trigger the verified fallback.
            with mock.patch.dict(os.environ,{'SSL_CERT_FILE':str(folder/'ca.pem'),'CURL_CA_BUNDLE':str(folder/'missing-ca')}):
                body,info=module.fetch(url+'/ok',64)
                assert body==b'ztm-test' and info['client']=='python-urllib' and info['attempts'][0]['kind']=='TLS_CERTIFICATE'
                results.append('python_verified_fallback')
            with mock.patch.dict(os.environ,{'CURL_CA_BUNDLE':str(folder/'ca.pem'),'SSL_CERT_FILE':str(folder/'ca.pem')}):
                for client in ('Darwin','Linux'):
                    with mock.patch.object(module.platform,'system',return_value=client):
                        body,info=module.fetch(url+'/redirect',64)
                        assert (body,info['http'],info['url'])==(b'ztm-test',200,url+'/ok')
                        assert info['client']==('/usr/bin/curl' if client=='Darwin' else 'python-urllib')
                        assert len(info['attempts'])==1 and len(fails(lambda:module.fetch(url+'/forbidden',64),'HTTP'))==1
                        fails(lambda:module.fetch(url+'/downgrade',64),'REDIRECT_PROTOCOL')
                        fails(lambda:module.fetch(url+'/unknown-size',64),'SIZE_LIMIT')
                        results.append('redirect_http403_https_only_size_limit_'+client)
                # A complete four-snapshot archive from physical HTTPS loopback responses.
                dst=folder/'out'
                with mock.patch.object(module,'STATIC',url+'/static'), mock.patch.object(module,'LIVE',url+'/rt'),mock.patch.object(module.time,'sleep'),mock.patch.object(module.time,'time',return_value=stamp+5),mock.patch.object(module.platform,'system',return_value='Linux'):
                    assert module.collect(dst)==0
                with zipfile.ZipFile(next(dst.glob('*.zip'))) as z:
                    manifest=json.loads(z.read('SHA256.json'))
                    assert z.testzip() is None and all(module.sha(z.read(k))==v for k,v in manifest.items())
                    r=json.loads(z.read('ODBIOR.json'))
                    assert len(r['snapshots'])==4 and r['fresh_headers_with_both_lines']==4
                    assert r['changed_predictions_by_line']=={'6':6,'8':6}
                results.append('four_scored_synthetic_https_snapshots_manifest_and_resolved_routes')
    finally:
        srv.shutdown();srv.server_close();thread.join()
    return results

if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='c83t-https-') as temp:
        print(json.dumps(run_tls_tests(Path(temp)),indent=2))
