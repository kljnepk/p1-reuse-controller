"""A CI client obtains its release decision only from a durable verified result."""
from contextlib import closing
from hashlib import sha256
import json,sqlite3
from pathlib import Path


def publish(work,request_id,coord,generation):
    from KERNEL_C6D import js
    from OUTCOMES_C81 import stored
    target=Path(work)/'MACHINE.sqlite'
    with closing(sqlite3.connect(target.resolve().as_uri()+'?mode=ro',uri=True)) as core:
        core.row_factory=sqlite3.Row
        core.execute('BEGIN')
        row=core.execute('SELECT * FROM l_inbox WHERE id=?',(request_id,)).fetchone()
        if row is None or row['state']!='DONE':
            return None
        if not core.execute('SELECT 1 FROM c76_results WHERE request_id=?',(request_id,)).fetchone():
            return None
        r=stored(core,row)
        v=r['verified_observation']
        if r['coord']!=coord or v['generation']['version']!=generation:
            raise ValueError('CI request or generation mismatch')
        paid=core.execute("SELECT receipt FROM paid WHERE id=? AND domain='JOINT'",(v['paid_id'],)).fetchone()
        if not paid or sha256(paid[0].encode()).hexdigest()!=v['receipt_sha']:
            raise ValueError('CI physical receipt mismatch')
        physical=json.loads(paid[0])['join_receipt']
        if (physical['version']!=generation or physical['coord']!=coord or physical['label']!=r['verified_label']
            or physical['git_rc'] not in (0,128) or (physical['git_rc']==0)!=(physical['label']=='ALLOW')
            or bool(physical['git_name'])!=(physical['git_rc']==0)):
            raise ValueError('CI result not bound to Git')
        value={'request':request_id,'coord':coord,'generation':generation,'head':physical['head'],
               'decision':('HOLD' if not r['ok'] or r.get('denied_effect_attempts') or r['verified_label']!='ALLOW' else 'RELEASE'),
               'version_name':physical['git_name'],'git_label':r['verified_label'],'internal_status':r['status'],
               'receipt_sha256':v['receipt_sha'],'result_sha256':sha256(js(r).encode()).hexdigest()}
    return persist(work,request_id,value)


def persist(work,request_id,value):
    from KERNEL_C6D import js
    out=Path(work)/'DECYZJE_KLIENTA.sqlite'
    with closing(sqlite3.connect(out,timeout=30)) as db,db:
        db.execute('CREATE TABLE IF NOT EXISTS releases(id TEXT PRIMARY KEY,body TEXT NOT NULL)')
        for op in ('UPDATE','DELETE'):
            db.execute("CREATE TRIGGER IF NOT EXISTS immutable_"+op+" BEFORE "+op+" ON releases BEGIN SELECT RAISE(ABORT,'IMMUTABLE'); END")
        db.execute('INSERT INTO releases VALUES(?,?) ON CONFLICT(id) DO NOTHING',(request_id,js(value)))
        if db.execute('SELECT body FROM releases WHERE id=?',(request_id,)).fetchone()[0]!=js(value):
            raise ValueError('conflicting CI publication')
    return value
