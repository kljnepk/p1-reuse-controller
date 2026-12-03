"""Run either client on the same durable transport. No access to the private source or SQL index."""
import json
from pathlib import Path
import sqlite3
import sys
from time import perf_counter_ns

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from protocol import canonical, requests, digest

def serve(code,work,arm,question):
    sys.path.insert(0,str(code))
    from CONTROLLER_C81 import Controller
    sink=sqlite3.connect(work/'client.sqlite')
    sink.execute('PRAGMA synchronous=FULL')
    sink.execute('CREATE TABLE delivered(id TEXT PRIMARY KEY,body TEXT NOT NULL)')
    c=Controller(str(code),str(work))
    try:
        c.init()
        for rid,q in requests():
            direct_formula=None
            if arm=='P1':
                with c.c:
                    c.c.execute("INSERT INTO l_inbox(id,coord,state) VALUES(?,?,'NEW')",(rid,canonical(q)))
                c.drain()
                record=c.result(rid)
                label=record['verified_label']
                observed=record['verified_observation']['paid_id']
                effects=[{k:e[k] for k in ('kind','effect_id','historical_label','matches_verification','committed','compensated')}
                         for e in record['effects']]
                state=record['status']
            elif arm=='INDEX':
                if question=='all_stops':
                    item=q['range']
                    direct_formula='ALLOW' if q['input']['present'] and item['offset']+item['length']<=q['trip']['size'] else 'DENY'
                observed=rid+'/SQL'
                label=c.paid(observed,q,'ACTIVE_CHECKPOINT')
                effects=[]
                state='VERIFIED_THEN_COMMITTED'
            else:
                raise ValueError(arm)
            # The common client publishes a verified business answer once in both arms.
            # Earlier P1 effects are separate durable history and may conflict with it.
            paid=c.c.execute('SELECT receipt,receipt_sha FROM paid WHERE id=?',(observed,)).fetchone()
            receipt=json.loads(paid['receipt'])['join_receipt']
            if receipt['label']!=label or receipt['coord']!=q or digest(paid['receipt'].encode())!=paid['receipt_sha']:
                raise ValueError('final observation identity')
            final_id=rid+'/R006_FINAL'
            status,ack,_=c.j.remote_commit(final_id,q,label,paid['receipt_sha'],c.j.source_sha,receipt['lease'])
            if status!=200 or ack['status']!='COMMITTED' or ack['id']!=final_id or ack['coord']!=q or ack['label']!=label:
                raise ValueError('final publication')
            with sink:
                sink.execute('INSERT INTO delivered VALUES(?,?)',(rid,canonical(dict(id=rid,q=q,label=label,paid_id=observed,effects=effects,status=state,final_id=final_id,direct_formula=direct_formula))))
            if rid=='training':
                (work/'training.ns').write_text(str(perf_counter_ns()))
    finally:
        c.close()
        sink.close()

if __name__=='__main__':
    serve(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],sys.argv[4])
