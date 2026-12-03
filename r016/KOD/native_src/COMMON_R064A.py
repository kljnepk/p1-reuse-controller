"""Protocol and exact deterministic evidence comparison, no runtime imports."""
from __future__ import annotations
import collections, hashlib, json, sqlite3
from pathlib import Path
from COMMON_R063A import canonical, digest, sha, load, save, need, verify_blob, regular, semantic_signature
ID='R064A_P1_STATE_READ_OPT_20261020_R001'
PREVIOUS='R063A_P1_COST_PROFILE_20261020_R001'
PREVIOUS_SHA='a6260bd53a50769da7a09a553a488bbef2ab0167a171dbec7b897c26a6be7a18'
R062='R062A_P1_FULL_CYCLE_COST_20261020_R001'
R062_SHA='c27749f60917f46a9c44e21880e5d8e31f62b5169b4f598f7fd8782ac2a36e8b'
# Two counterbalanced pairs per task; every step is a new cold process.
PLAN=[(0,1,'BASE'),(0,1,'OPT'),(1,1,'OPT'),(1,1,'BASE'),
      (0,2,'OPT'),(0,2,'BASE'),(1,2,'BASE'),(1,2,'OPT')]

def key(task, block, version):
    return 'MESH_'+str(task+1)+'__B'+str(block)+'__'+version

def db_evidence(path):
    """Keep full semantic data, normalize ONLY randomly named checkpoint/pair IDs.
    Timestamps in SQL creation columns are outside this signature. No JSON
    fields are pruned. Each checkpoint is tied to request_id + stage_index.
    """
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        need(db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DB_INTEGRITY')
        cp=db.execute('SELECT checkpoint_id,request_id,stage_index,stage_name,state_json,trace_json,safe FROM checkpoints ORDER BY request_id,stage_index').fetchall()
        need(len({(r[1],r[2]) for r in cp})==len(cp),'AMBIGUOUS_CHECKPOINT_NORMALIZATION')
        mapping={r[0]:'@CHECKPOINT:'+canonical([r[1],r[2]]) for r in cp}
        branches=db.execute('SELECT id,data_json FROM p1_branches ORDER BY id').fetchall()
        for ident,raw in branches:
            pair=json.loads(raw).get('pair')
            if pair:
                mapping[pair['id']]='@PAIR:'+canonical([ident,pair['first_execution_id'],pair['second_execution_id'],pair['reference_execution_id']])
        def norm(x):
            if isinstance(x,str):return mapping.get(x,x)
            if isinstance(x,list):return [norm(v) for v in x]
            if isinstance(x,dict):return {k:norm(v) for k,v in x.items()}
            return x
        tables={}
        for name in ('branches','classes','executions','cycles'):
            rows=db.execute('SELECT id,data_json FROM p1_'+name+' ORDER BY id').fetchall()
            tables[name]=[digest([ident,norm(json.loads(raw))]) for ident,raw in rows]
        tables['checkpoints']=[digest([norm(r[0]),r[1],r[2],r[3],norm(json.loads(r[4])),norm(json.loads(r[5])),r[6]]) for r in cp]
        tables['events']=[digest([seq,claim,kind,norm(json.loads(raw))]) for seq,claim,kind,raw in
            db.execute('SELECT seq,claim_step,event_type,payload_json FROM events ORDER BY seq')]
        return dict(row_counts={k:len(v) for k,v in tables.items()},tables={k:digest(v) for k,v in tables.items()})
    finally:db.close()
