"""Advance pinned code bindings without changing the registered public contract."""
from KERNEL_C6D import dg, event, js, require, sha
import UPGRADE_R010 as r010
from UPGRADE_SCOPE_R009 import TABLES, equal

PREVIOUS = {'CONTROLLER_SCHEMA_C70.py': 'ffd944d96dde1b06999252d93ef271dcacc8e2b831cb6e8e68c94bccd70e6e66', 'REPAIR_SCOPE_R009.py': '10c8a92e6b02b85a6aa9eb2113f609629f4cece69f00ca396fb42b5d653f07ee', 'AUTHORITY_R010.py': '13545d7148b79cd8c000b694436c28228b25aa01bfda6effed14f852c4de96d7'}
CURRENT = {'CONTROLLER_SCHEMA_C70.py': '03c756066009efc46da5ca890708530c3e3f1a7f6830313bfc5791589a2061c1', 'REPAIR_SCOPE_R009.py': 'd5d135edab6eacf08b79070d4169a8643c070565a3a08b6b1548fd8db5c8a95b', 'AUTHORITY_R010.py': '4293ccf8244f13ccd918590059ccff84564bd4f4b040ad9a364603a1ba6d3421', 'VALIDATION_R011.py': '78813a84d5823d1b7219d31b6efb18653ba275ab90a990878adc0a0804b5af7a'}


def versions(current):
    parent = {k: PREVIOUS.get(k, v) for k, v in current.items() if k not in ('VALIDATION_R011.py', 'UPGRADE_R011.py')}
    return {'R010': parent, **r010.versions(parent)}


def upgrade(db, code, old, binding, pause):
    require(db.in_transaction and all(sha((code/n).read_bytes()) == h for n,h in CURRENT.items()),
            'R011_MIGRATION_DESTINATION')
    possible = versions(binding['source_sha256'])
    matches = [k for k,v in possible.items() if equal(old, dict(binding,source_sha256=v))]
    require(len(matches) == 1, '70_RESTART_CONTRACT_OR_CODE_CHANGED')
    # An older binary could ignore a then-unknown schema key. Its old proofs must never
    # be silently reinterpreted under the new, sampled contract.
    require('validation_sampling' not in binding['contract']['schema'], 'R011_NEW_CRITERION_REQUIRES_NEW_CONTRACT')
    source = matches[0]
    changes = [('c70_binding', dict(binding,source_sha256=possible[source]), binding)]
    for table, names in TABLES.items():
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
            continue
        row = db.execute('SELECT body,digest FROM '+table+' WHERE id=1').fetchone()
        if row is None:
            continue
        new = {name:sha((code/name).read_bytes()) for name in names}
        previous = versions(new)[source]
        if table == 'c78_binding':
            mode = binding['contract']['hypothesis_mode']
            previous,new = ({'mode':mode,'source_sha256':item} for item in (previous,new))
        if table == 'c81_binding' and source == 'R007B' and not equal(row,previous):
            from RESULT_REVIEW_R007 import PARENT_CONTROLLER
            for item in (previous,new):
                item.pop('RESULT_REVIEW_R007.py')
                item['CONTROLLER_C81.py'] = PARENT_CONTROLLER
        require(equal(row,previous), 'R010_PREDECESSOR_'+table if source != 'R010' else 'R011_PREDECESSOR_'+table)
        changes.append((table,previous,new))
    require(not db.execute("SELECT 1 FROM events WHERE op='R011_VALIDATION_UPGRADE'").fetchone(),'R011_DUPLICATE_UPGRADE')
    for table, prev, new in changes:
        n = db.execute('UPDATE '+table+' SET body=?,digest=? WHERE id=1 AND body=? AND digest=?',
                       (js(new),dg(new),js(prev),dg(prev))).rowcount
        require(n == 1,'R011_BINDING_CHANGED_'+table)
    if source in ('R007B','R008'):
        require(not db.execute("SELECT 1 FROM events WHERE op='R009_VERIFIED_SCOPE_UPGRADE'").fetchone(), 'R011_SCOPE_LINEAGE')
        jobs = [i for (i,) in db.execute('SELECT id FROM l_repairs ORDER BY rowid')]
        event(db,'JOINT','R009_VERIFIED_SCOPE_UPGRADE',{'from':source,'legacy_jobs':jobs,'via':'R011'})
    if source != 'R010':
        require(not db.execute("SELECT 1 FROM events WHERE op='R010_AUTHORITY_UPGRADE'").fetchone(), 'R011_AUTHORITY_LINEAGE')
        event(db,'JOINT','R010_AUTHORITY_UPGRADE',{'from':source,'via':'R011'})
        pause('R010_UPGRADE_BEFORE_COMMIT',{'from':source})
    event(db,'JOINT','R011_VALIDATION_UPGRADE',{'from':source,
          'bindings':{table:[dg(prev),dg(new)] for table,prev,new in changes}})
    pause('R011_UPGRADE_BEFORE_COMMIT',{'from':source})
