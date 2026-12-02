"""Full Git name and decision with explicit result provenance."""
from contextlib import closing
from pathlib import Path
import sqlite3
from client_gate import persist, publish as physical


def submit(work, rid, point, *, accept_exact_tag=False):
    """Choose the result contract before processing. Legacy requests default to a fresh observation."""
    from KERNEL_C6D import js
    if type(accept_exact_tag) is not bool:
        raise ValueError('invalid result contract')
    payload=js(point)
    with closing(sqlite3.connect(Path(work)/'MACHINE.sqlite',timeout=30)) as c,c:
        c.execute('BEGIN IMMEDIATE')
        existing=c.execute('select coord from l_inbox where id=?',(rid,)).fetchone()
        if existing is not None:
            option=c.execute('select coord,accept_exact_tag from r003_options where request_id=?',(rid,)).fetchone()
            if existing[0]!=payload or (option is not None and option[0]!=payload) or bool(option and option[1])!=accept_exact_tag:
                raise ValueError('conflicting request or result contract')
            return
        c.execute("insert into l_inbox(id,coord,state) values(?,?,'NEW')",(rid,payload))
        c.execute('insert into r003_options values(?,?,?)',(rid,payload,int(accept_exact_tag)))


def publish(work, rid, point, generation):
    from GIT_RESULT_R003 import stored_result
    from KERNEL_C6D import dg
    with closing(sqlite3.connect((Path(work)/'MACHINE.sqlite').resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.row_factory=sqlite3.Row
        c.execute('BEGIN')
        row=c.execute('select * from l_inbox where id=?',(rid,)).fetchone()
        if row is None or row['state']!='DONE':
            return None
        has_profile=c.execute("select 1 from sqlite_master where type='table' and name='r003_named_results'").fetchone()
        r=stored_result(c,row) if has_profile else None
    if r is None:
        return physical(work,rid,point,generation)
    if r['coord']!=point or r['generation']!=generation:
        raise ValueError('CI request or generation mismatch')
    value={'request':rid,'coord':point,'generation':generation,'head':r['head'],'decision':'RELEASE',
           'version_name':r['version_name'],'git_label':r['label'],'internal_status':'CLASS_RESULT_EXACT_TAG',
           'source_paid_id':r['witness_id'],'receipt_sha256':r['witness_sha256'],
           'result_sha256':dg(r),'fresh_physical_for_request':False}
    return persist(work,rid,value)
