"""Remove only the parser's private input for one client, keeping control and receiver online."""
import json
from pathlib import Path
import sqlite3
from contextlib import closing
import sys
import tempfile

def check(v,why):
    if not v:raise ValueError(why)
def run(root):
    sys.path.insert(0,str(root/'POROWNANIE_R015'))
    from plan_r015 import contract,laboratory,save,stream,rule_file
    from measure_r015 import invoke,committed,cut
    from design import workers
    from evidence_r014 import argv
    out={}
    with tempfile.TemporaryDirectory(prefix='p1-r018-dostep-') as td:
        base=Path(td);code=base/'kod';laboratory(code)
        for method in ('P1_post3','CACHE_fresh_seen','P1_before','DIRECT'):
            print('R018_DOSTEP='+method,flush=True)
            work=base/method;work.mkdir()
            cfg,job=contract(method,work);save(work/'PUBLIC_CONTRACT.json',cfg)
            row=stream('unseen')[7];warm=stream('unseen')[:6]
            with workers(code,work,cfg['schema'],job):
                rule_file(work,'staly',False);invoke(code,work,method)
                for q in warm:invoke(code,work,method,q)
                def wire():
                    with closing(sqlite3.connect(work/'LIVE_TARGET/PHYSICAL.sqlite')) as db:
                        return [(seq,path,status,json.loads(body),json.loads(reply)) for seq,path,status,body,reply in db.execute('select seq,path,status,body,reply from wire order by seq')]
                old=wire();prior=sum(q[1]=='/origin' and q[3].get('coord')==row['point'] for q in old)
                check(prior==0,'żądanie ma być nowe')
                source=Path(job['r015_private_table']);saved=source.with_suffix('.offline');source.rename(saved)
                try:
                    try:_,raw=invoke(code,work,method,row)
                    except RuntimeError:raw=None
                    during=wire()[len(old):]
                    reply=committed(work,method,row,raw) if raw is not None else None
                finally:
                    saved.rename(source)
                _,resumed=invoke(code,work,method,row)
                end=committed(work,method,row,resumed)
                wrong_status=[e for e in during if e[2]!=200]
                refusal=all(e[1]=='/origin' and 'R015_data.json' in e[4].get('error','') and 'No such file' in e[4]['error'] for e in wrong_status)
                reads=[e for e in during if e[1]=='/origin' and e[2]==200]
                sent=[e for e in during if e[1] in ('/commit','/cache-commit') and e[2]==200]
                check(not reads and refusal and bool(wrong_status)==(reply is None),'rodzaj odmowy')
                check(end['value']=={'kind':'number','binary64':float(94).hex()},'rzeczywista wartość po przywróceniu')
                if reply is not None:
                    check(len(sent)==1 and sent[0][3]['coord']==row['point'] and reply['value']==end['value'] and not reply['paid'],'trwałe wydanie')
                else:check(not sent,'wysłana niepotwierdzona wartość przed odmową')
                out[method]=dict(available=reply is not None,delivered=float.fromhex(reply['value']['binary64']) if reply else None,
                    after_restore=float.fromhex(end['value']['binary64']),fresh_executions=len(reads),failed_reads=len(wrong_status),
                    sends=len(sent),prior_exact=prior,request=row['point'],warm_origins=sum(e[1]=='/origin' for e in old),
                    wire=[[e[1],e[2],e[3].get('id'),e[3].get('mode'),e[3].get('coord')] for e in during],returned_status=reply.get('status',reply.get('mode')) if reply else None)
    return out

if __name__=='__main__':
    root,dest=map(Path,sys.argv[1:]);d=run(root.resolve());dest.write_text(json.dumps(d));print({k:v['available'] for k,v in d.items()})
