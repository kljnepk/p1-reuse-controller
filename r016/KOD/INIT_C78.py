"""Initialize the inherited lifecycle with a declared ACTIVE or CONSENSUS policy.

The C70 kernel constructor remains authoritative. This replaces only the
C71--C77 constructor chain, whose C71 constructor rejected ACTIVE. All their
operational methods and their immutable source files remain inherited.
"""
import os
import sys

from CONTROLLER_SCHEMA_C70 import Controller as KernelController
from RUNTIME_C71 import lifecycle_schema, policy
from RUNTIME_C6X import schema as context_schema
from RUNTIME_C74 import Adapter
from EVIDENCE_C74 import schema as grid_schema
from OUTCOMES_C76 import schema as outcome_schema
from GUARD_C73 import CallGuard
from KERNEL_C6D import require, js, dg, sha, event, txn


def initialize(self, code, work, fault):
    KernelController.__init__(self, code, work, fault)
    try:
        lifecycle_schema(self.c)
        context_schema(self.c)
        grid_schema(self.c)
        outcome_schema(self.c)
        self.c.executescript('''
        CREATE TABLE IF NOT EXISTS c71_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);
        CREATE TABLE IF NOT EXISTS c71_boots(pid INTEGER PRIMARY KEY,state TEXT,source_sha TEXT);
        CREATE TABLE IF NOT EXISTS c73_binding(id INTEGER PRIMARY KEY,body TEXT,digest TEXT);
        CREATE TABLE IF NOT EXISTS c73_boots(pid INTEGER PRIMARY KEY,state TEXT,controller_sha TEXT,guard_sha TEXT,stats TEXT);
        CREATE TABLE IF NOT EXISTS c77_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS c77_boots(pid INTEGER PRIMARY KEY,state TEXT NOT NULL,source_sha TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS c77_checkpoint_refusals(job TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL,event_seq INTEGER NOT NULL UNIQUE);
        CREATE TRIGGER IF NOT EXISTS c77_no_refusal_update BEFORE UPDATE ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'C77_IMMUTABLE_REFUSAL'); END;
        CREATE TRIGGER IF NOT EXISTS c77_no_refusal_delete BEFORE DELETE ON c77_checkpoint_refusals BEGIN SELECT RAISE(ABORT,'C77_IMMUTABLE_REFUSAL'); END;
        ''')

        def bind(version, names, operation):
            body = {name: sha((self.code / name).read_bytes()) for name in names}
            old = self.c.execute('SELECT * FROM c' + version + '_binding WHERE id=1').fetchone()
            if old:
                require(old['body'] == js(body) and old['digest'] == dg(body), '78_INHERITED_BINDING_' + version)
            else:
                def commit():
                    self.c.execute('INSERT INTO c' + version + '_binding VALUES(1,?,?)', (js(body), dg(body)))
                    event(self.c, 'JOINT', operation, body)
                txn(self.c, commit)
            return body

        b71 = bind('71', ('CONTROLLER_C71.py', 'RUNTIME_C71.py', 'SERVICE_C71.py',
                         'CONTROLLER_SCHEMA_C70.py', 'SCHEMA_C70.py', 'RELATIONS_C6Z.py',
                         'RUNTIME_C6U.py', 'RUNTIME_C6X.py'), '71_CODE_BOUND')
        self.query_policy = policy(self.c, self.spec['hypothesis_mode'])
        self.c.execute('INSERT INTO c71_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', b71['CONTROLLER_C71.py']))
        b73 = bind('73', ('CONTROLLER_C73.py', 'GUARD_C73.py'), '73_EQUIVALENT_GUARD_BOUND')
        self.profile_guard = CallGuard(self.oracle_guard)
        sys.setprofile(self.profile_guard)
        self.c.execute('INSERT INTO c73_boots VALUES(?,?,?,?,?)',
                       (os.getpid(), 'OPEN', b73['CONTROLLER_C73.py'], b73['GUARD_C73.py'], None))
        b74 = bind('74', ('CONTROLLER_C74.py', 'RUNTIME_C74.py', 'EVIDENCE_C74.py'), '74_GRID_REUSE_BOUND')
        self.j = Adapter(self.code, self.work, self.k, self.spec)
        self.sc = self.j.schema
        self.checked_context = {}
        self.c.execute('INSERT INTO c74_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', b74['CONTROLLER_C74.py']))
        b76 = bind('76', ('CONTROLLER_C76.py', 'OUTCOMES_C76.py'), '76_RESULT_CONTRACT_BOUND')
        self.c.execute('INSERT INTO c76_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', b76['CONTROLLER_C76.py']))
        b77 = bind('77', ('CONTROLLER_C77.py', 'CONTROLLER_C76.py', 'RUNTIME_C71.py',
                         'RUNTIME_C74.py', 'CONTROLLER_SCHEMA_C70.py'), '77_CHECKPOINT_REFUSAL_BOUND')
        self.c.execute('INSERT INTO c77_boots VALUES(?,?,?)', (os.getpid(), 'OPEN', b77['CONTROLLER_C77.py']))
    except BaseException:
        self.guard_active = False
        sys.setprofile(None)
        self.k.close()
        self.owner.close()
        raise
