"""Launch the original P1 worker on numeric loopback and report its startup phases."""
import json
import faulthandler
import os
from pathlib import Path
import signal
import socketserver
import sys
import threading
from http.server import HTTPServer

def phase(name):
    print('R007B_PHASE='+name,flush=True)

class LocalHTTPServer(HTTPServer):
    def server_bind(self):
        if self.server_address[0]!='127.0.0.1':
            raise ValueError('expected a numeric loopback address')
        phase('binding_loopback')
        socketserver.TCPServer.server_bind(self)
        self.server_name,self.server_port=self.server_address[:2]
        phase('bound_loopback')

    def server_activate(self):
        super().server_activate()
        phase('listening')

def watch_parent(fd):
    # Only the supervising process owns the write end. EOF also occurs after SIGKILL.
    try:
        while os.read(fd,64):
            pass
    finally:
        os.close(fd)
        os._exit(0)

def launch(code,work,config,parent_fd):
    faulthandler.enable()
    faulthandler.register(signal.SIGUSR1,all_threads=True)
    phase('stack_dump_ready')
    threading.Thread(target=watch_parent,args=(parent_fd,),daemon=True).start()
    sys.path.insert(0,str(code))
    phase('importing_service')
    schema=json.loads(config.read_text())['schema']
    if 'local_classes_r014' in schema:
        import SERVICE_R014 as service
    elif "result_contract" in schema:
        import SERVICE_R013 as service
    else:
        import SERVICE_C71 as service
    # All paid observations, commits, schema checks and receipts still run in the supplied service.
    service.HTTPServer=LocalHTTPServer
    phase('initializing_service')
    service.serve(work,config)

if __name__=='__main__':
    launch(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]))
