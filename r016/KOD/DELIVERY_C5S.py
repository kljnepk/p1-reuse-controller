"""C5S extends the C5R two-commit receiver only for explicit physical-origin
fallbacks in OFF_EMPTY_H. Certified reuse still requires ACTIVE exact revision.
The original C5R file is retained byte-identical next to this extension.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ISSUER_C5R import step as inherited_step


def js(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def digest(value):
    return hashlib.sha256(js(value).encode()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError('C5Q_GATE_' + message)


def connect(path):
    c = sqlite3.connect(str(path), timeout=20, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA busy_timeout=20000')
    c.execute('PRAGMA synchronous=FULL')
    return c


def event(c, op, rid, detail=None):
    c.execute('INSERT INTO events(op,rid,detail) VALUES(?,?,?)',
              (op, rid, js({'pid': os.getpid(), **(detail or {})})))


def payload(effect):
    return {k: (json.loads(effect[k]) if k == 'coord' else effect[k])
            for k in ('id', 'tenant', 'epoch', 'revision', 'cert_id', 'coord', 'label', 'h_sha')}


def barrier(stage, selected, ready, go, rid):
    if selected != stage:
        return
    require(ready is not None and go is not None, 'HOOK_ARGUMENTS')
    marker = {'stage': stage, 'pid': os.getpid(), 'rid': rid}
    with Path(ready).open('x', encoding='utf-8') as f:
        f.write(js(marker) + '\n')
        f.flush()
        os.fsync(f.fileno())
    deadline = time.monotonic() + 30
    while not Path(go).exists():
        require(time.monotonic() < deadline, 'BARRIER_TIMEOUT')
        time.sleep(.01)


def deliver(path, rid, pause=None, ready=None, go=None):
    """Two commits by design; a terminated process never gets to the second one."""
    c = connect(path)
    created = False
    try:
        c.execute('BEGIN IMMEDIATE')
        e = c.execute('SELECT * FROM effects WHERE id=?', (rid,)).fetchone()
        r = c.execute('SELECT * FROM receiver WHERE id=?', (rid,)).fetchone()
        if e is None:
            event(c, 'Q_DELIVERY_DENIED', rid, {'reason': 'NO_EFFECT'})
            c.execute('COMMIT')
            return {'status': 'DENIED', 'effect_created': False}
        expected = payload(e)
        receipt = c.execute('SELECT * FROM delivery_receipts WHERE id=?', (rid,)).fetchone()
        if r is not None:
            require((r['epoch'], r['label']) == (e['epoch'], e['label']), 'RECEIVER_MISMATCH')
            require(receipt is not None and receipt['payload'] == js(expected)
                    and receipt['sha256'] == digest(expected), 'DURABLE_RECEIPT_MISMATCH')
            require(e['status'] in ('PENDING', 'ACKED'), 'DELIVERED_BUT_CANCELLED')
            event(c, 'Q_RECEIVER_ALREADY_DURABLE', rid)
        else:
            require(receipt is None, 'ORPHAN_DELIVERY_RECEIPT')
            f = c.execute('SELECT epoch,revision,status FROM fences WHERE tenant=?',
                          (e['tenant'],)).fetchone()
            allowed = f is not None and tuple(f) == (e['epoch'], e['revision'], 'ACTIVE')
            if not allowed and f is not None and tuple(f) == (e['epoch'], e['revision'], 'OFF_EMPTY_H'):
                kind = c.execute('SELECT kind,evidence_id FROM effect_kinds WHERE id=?', (rid,)).fetchone()
                src = c.execute('SELECT epoch,coord,label FROM paid WHERE id=?', (kind['evidence_id'],)).fetchone() if kind else None
                allowed = bool(kind and kind['kind']=='PAID_ORIGIN' and src and
                    tuple(src)==(e['epoch'],e['coord'],e['label']) and e['cert_id']=='PAID:'+kind['evidence_id'])
            if e['status'] != 'PENDING' or not allowed:
                c.execute("UPDATE effects SET status='CANCELLED' WHERE id=? AND status='PENDING'", (rid,))
                event(c, 'Q_DELIVERY_DENIED', rid, {'reason': 'FENCE_OR_STATUS'})
                c.execute('COMMIT')
                return {'status': 'DENIED', 'effect_created': False}
            c.execute('INSERT INTO receiver VALUES(?,?,?)', (rid, e['epoch'], e['label']))
            c.execute('INSERT INTO delivery_receipts VALUES(?,?,?)',
                      (rid, js(expected), digest(expected)))
            event(c, 'Q_RECEIVER_COMMITTED', rid, {'payload_sha256': digest(expected)})
            created = True
        # The first hook is INSIDE an uncommitted real SQLite transaction.
        barrier('BEFORE_RECEIVER_COMMIT', pause, ready, go, rid)
        c.execute('COMMIT')
        # The second hook is AFTER the receiver commit and BEFORE any ACK.
        barrier('AFTER_RECEIVER_COMMIT', pause, ready, go, rid)
        c.execute('BEGIN IMMEDIATE')
        e2 = c.execute('SELECT * FROM effects WHERE id=?', (rid,)).fetchone()
        r2 = c.execute('SELECT * FROM receiver WHERE id=?', (rid,)).fetchone()
        receipt2 = c.execute('SELECT * FROM delivery_receipts WHERE id=?', (rid,)).fetchone()
        require(e2 is not None and r2 is not None and receipt2 is not None, 'ACK_EVIDENCE_MISSING')
        require(payload(e2) == expected and receipt2['payload'] == js(expected)
                and receipt2['sha256'] == digest(expected)
                and (r2['epoch'], r2['label']) == (e2['epoch'], e2['label']), 'ACK_PAYLOAD')
        require(e2['status'] in ('PENDING', 'ACKED'), 'ACK_STATUS')
        if e2['status'] == 'PENDING':
            c.execute("UPDATE effects SET status='ACKED',ack=1 WHERE id=? AND status='PENDING'", (rid,))
            require(c.execute('SELECT changes()').fetchone()[0] == 1, 'ACK_CAS')
            event(c, 'Q_ACK_COMMITTED', rid, {'payload_sha256': digest(expected)})
            status = 'DELIVERED' if created else 'RECONCILED'
        else:
            require(e2['ack'] == 1, 'ACK_FLAG')
            event(c, 'Q_ACK_REPEAT', rid)
            status = 'DELIVERED' if created else 'ALREADY_ACKED'
        c.execute('COMMIT')
        return {'status': status, 'effect_created': created}
    except BaseException:
        if c.in_transaction:
            c.execute('ROLLBACK')
        raise
    finally:
        c.close()


def execute(db, role, rid, proof=None, coord=None, pause=None, ready=None, go=None):
    require(isinstance(rid, str) and 0 < len(rid) < 200, 'REQUEST_ID')
    require(role in ('issue', 'deliver', 'revoke'), 'ROLE')
    if role == 'deliver':
        result = deliver(db, rid, pause, ready, go)
    else:
        require(pause in (None, 'ISSUE_PREFLIGHT') and (pause is None or role == 'issue'), 'HOOK_ROLE')
        barrier('ISSUE_PREFLIGHT', pause, ready, go, rid)
        result = {'status': inherited_step(db, role, rid, proof, coord), 'effect_created': False}
    c = connect(db)
    try:
        event(c, 'Q_ACTOR_FINISHED', rid, {'role': role, **result})
    finally:
        c.close()
    return {**result, 'pid': os.getpid()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--db', required=True)
    p.add_argument('--role', choices=['issue', 'deliver', 'revoke'], required=True)
    p.add_argument('--rid', required=True)
    p.add_argument('--proof')
    p.add_argument('--coord')
    p.add_argument('--pause', choices=['BEFORE_RECEIVER_COMMIT', 'AFTER_RECEIVER_COMMIT', 'ISSUE_PREFLIGHT'])
    p.add_argument('--ready')
    p.add_argument('--go')
    p.add_argument('--start')
    a = p.parse_args()
    if a.start:
        deadline = time.monotonic() + 25
        while not Path(a.start).exists():
            require(time.monotonic() < deadline, 'START_TIMEOUT')
            time.sleep(.01)
    print(js(execute(a.db, a.role, a.rid, a.proof, json.loads(a.coord) if a.coord else None,
                     a.pause, a.ready, a.go)), flush=True)


if __name__ == '__main__':
    main()
