"""Diagnostic run outside timed pairs. Count actual validated old records at normal client boundaries."""
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protocol import canonical,contract,digest,requests

def instrument(code,work):
    sys.path.insert(0,str(code))
    import CONTROLLER_C81 as runtime
    from client import serve
    original=runtime.stored
    inside_finalize=runtime.Controller.finalize_results.__code__
    inside_result=runtime.Controller.result.__code__
    old={rid:0 for rid,_ in requests()}
    client={rid:0 for rid,_ in requests()}
    def observe(db,row):
        result=original(db,row)
        origin=sys._getframe(1).f_code
        if origin is inside_finalize:
            old[row['id']]+=1
        elif origin is inside_result:
            client[row['id']]+=1
        return result
    runtime.stored=observe
    try:
        serve(code,work,'P1','all_stops')
    finally:
        runtime.stored=original
    counts={'old_by_request':old,'revalidated_old':sum(old.values()),'client_result_reads':sum(client.values())}
    (work/'history.json').write_text(canonical(counts),encoding='utf-8')

def diagnostic(code,base,feed,oracle,inventory,reference):
    from audit import check,audit
    from run_ci import workers
    q='all_stops'
    cfg=contract(q)
    work=base/'history-diagnostic'
    work.mkdir()
    (work/'PUBLIC_CONTRACT.json').write_text(canonical(cfg),encoding='utf-8')
    job={'profile':'gtfs_R006','question':q,'feed':str(feed),'folder':str(work/'PRIVATE')}
    print('R006 osobne liczenie powtórnych kontroli starych wyników',flush=True)
    with workers(code,work,cfg['schema'],job):
        with (work/'count.log').open('wb') as log:
            proc=subprocess.run([sys.executable,'-I','-B','-S',str(HERE/'diagnose_history.py'),str(code),str(work)],
                                stdout=log,stderr=subprocess.STDOUT,timeout=1800)
        if proc.returncode:
            raise RuntimeError((work/'count.log').read_text()[-2600:])
    body,_,trace=audit(work,'P1',q,oracle,inventory)
    check(body==reference and digest(canonical(trace).encode())==reference['trace_sha256'],'same result and trace with diagnostic counter')
    result=json.loads((work/'history.json').read_text())
    check(result['client_result_reads']==len(requests()),'individual result deliveries counted')
    result['matched_timed_trace_sha256']=reference['trace_sha256']
    result['requests']=len(requests())
    return result

if __name__=='__main__':
    instrument(Path(sys.argv[1]),Path(sys.argv[2]))
