"""Supervision before a client is admitted to a fresh A/B/TARGET worker group."""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid

HERE=Path(__file__).resolve().parent
READY_SECONDS=60.0

class WorkerStartError(RuntimeError):
    def __init__(self,detail):
        self.detail=detail
        code=detail['returncode_before_cleanup']
        status=detail.get('signal') or (str(code) if code is not None else 'jeszcze działał' if detail['pid'] is not None else 'nieuruchomiony')
        super().__init__('start usługi %s, %s, PID %s, stan %s, %.2f s, etap %s. %s' %
                         (detail['role'],detail['reason'],detail['pid'],status,detail['elapsed_s'],detail['phase'],detail['message']))

def log_tail(path):
    try:
        with path.open('rb') as f:
            f.seek(0,os.SEEK_END)
            f.seek(max(0,f.tell()-12000))
            return f.read().decode('utf-8','replace')
    except OSError:
        return ''

def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    else:
        process.wait()

def cleanup(process,write_fd):
    try:
        stop(process)
    finally:
        os.close(write_fd)

def wait_ready(process,path,role,schema_sha,seconds):
    deadline=time.monotonic()+seconds
    partial=''
    while True:
        code=process.poll()
        if code is not None:
            return None,'process_exit','proces zakończył się przed potwierdzeniem gotowości'
        try:
            raw=path.read_bytes()
        except FileNotFoundError:
            raw=None
        if raw is not None:
            try:
                ready=json.loads(raw)
            except (ValueError,UnicodeError) as e:
                partial=type(e).__name__
            else:
                if (not isinstance(ready,dict) or ready.get('role')!=role or ready.get('schema_sha')!=schema_sha
                        or type(ready.get('port')) is not int or not 0<ready['port']<65536
                        or not isinstance(ready.get('epoch'),str) or not ready['epoch']):
                    return None,'invalid_ready','niezgodny port, rola, generacja lub identyfikator schematu'
                return ready,None,''
        remaining=deadline-time.monotonic()
        if remaining<=0:
            return None,'deadline','upłynął limit gotowości'+(' przy niepełnym READY.json ('+partial+')' if partial else '')
        time.sleep(min(.03,remaining))

def start_role(stack,code,work,role,cfg,conf,attempts,seconds=READY_SECONDS,launcher=None):
    if attempts<1:
        raise ValueError('attempts must be positive')
    live=work/('LIVE_'+role)
    live.mkdir()
    schema_hash=hashlib.sha256(json.dumps(cfg['schema'],sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    secret_values=[cfg['key'],cfg['admin_token'],*cfg.get('upstream_keys',{}).values(),
                   *[cfg[k] for k in ('controller_key','dispatch_key') if k in cfg]]
    for number in range(1,attempts+1):
        started=time.monotonic()
        logfile=live/'worker.log'
        env={**os.environ,'P1_CI_GIT_TRACE_FILE':str(live/'GIT_TRACE.jsonl')}
        rd,wr=os.pipe()
        proc=None
        admitted=False
        reason='spawn_error';message='';observed_code=None;phase='before_python';elapsed=0.
        try:
            cmd=[sys.executable,'-u','-I','-B','-S',str(launcher or HERE/'local_service.py'),str(code),str(live),str(conf),str(rd)]
            with logfile.open('xb') as out:
                try:
                    proc=subprocess.Popen(cmd,stdout=out,stderr=subprocess.STDOUT,env=env,pass_fds=(rd,))
                finally:
                    os.close(rd)
                    rd=None
                ready,reason,message=wait_ready(proc,live/'READY.json',role,schema_hash,seconds)
                if ready is not None:
                    stack.callback(cleanup,proc,wr)
                    admitted=True
                    return ready
                observed_code=proc.poll()
                elapsed=time.monotonic()-started
                before=log_tail(logfile)
                phases=[line.split('=',1)[1] for line in before.splitlines() if line.startswith('R007B_PHASE=')]
                phase=phases[-1] if phases else 'before_python'
                if reason=='deadline' and observed_code is None and 'R007B_PHASE=stack_dump_ready' in before:
                    try:
                        proc.send_signal(signal.SIGUSR1)
                        time.sleep(.12)
                    except ProcessLookupError:
                        pass
        except OSError as e:
            reason='spawn_error' if proc is None else 'startup_io_error'
            message=type(e).__name__+' '+str(e)
            observed_code=None if proc is None else proc.poll()
        finally:
            if rd is not None:
                os.close(rd)
            if not admitted:
                try:
                    if proc is not None:
                        stop(proc)
                finally:
                    os.close(wr)
        tail=log_tail(logfile)
        for secret in secret_values:
            tail=tail.replace(secret,'[redacted]')
            message=message.replace(secret,'[redacted]')
        sig=None
        if observed_code is not None and observed_code<0:
            try:
                sig=signal.Signals(-observed_code).name
            except ValueError:
                sig=str(-observed_code)
        detail=dict(role=role,attempt=number,pid=proc.pid if proc is not None else None,reason=reason,signal=sig,
                    elapsed_s=round(elapsed or time.monotonic()-started,4),limit_s=seconds,phase=phase,message=message,
                    returncode_before_cleanup=observed_code,returncode_after_cleanup=proc.returncode if proc is not None else None,
                    log_tail=tail,utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))
        diagnostics=os.environ.get('P1_R007B_DIAGNOSTICS')
        if diagnostics:
            dest=Path(diagnostics)/('start-'+uuid.uuid4().hex+'.json')
            temp=dest.with_suffix('.tmp')
            with temp.open('x',encoding='utf-8') as f:
                json.dump(detail,f,ensure_ascii=False,indent=2)
                f.flush();os.fsync(f.fileno())
            os.replace(temp,dest)
        error=WorkerStartError(detail)
        print('R007B_START '+str(error),flush=True)
        if number>=attempts:
            raise error
        # No client ran. Leave this attempt intact, then start from an empty database.
        live.rename(work/('START_FAILED_'+role+'_'+str(number)))
        live.mkdir()
