"""Advance recognized predecessor code bindings in the owning SQLite transaction."""
from KERNEL_C6D import dg, event, js, require, sha
import UPGRADE_SCOPE_R009 as earlier
import UPGRADE_E1_R008 as e1

PREVIOUS = {'CONTROLLER_SCHEMA_C70.py': '69d31b1cd25a11794c893067eb07bf77e1f4c48aae44373e9a24e9ac6d4b28c8', 'CONTROLLER_C74.py': 'c5beec4d6c922fa7d1facab4d7c2a8fba6be7ce6b40d3493ddfaa7883d4c0242', 'RUNTIME_C74.py': '38d419c972ebf47c2cccfe170dba96af4915aa7c0def097bfd4525ebbd91164d'}
CURRENT = {'CONTROLLER_SCHEMA_C70.py': 'ffd944d96dde1b06999252d93ef271dcacc8e2b831cb6e8e68c94bccd70e6e66', 'CONTROLLER_C74.py': '799f5af48aed98998c670a90d2fdb6c432c33b15c847929fbfde6e1a4ee600e9', 'RUNTIME_C74.py': 'c4ad91e6309ddc6d2633b802c5c451fd7863885b45f5cba112ba93c300cbd62e', 'AUTHORITY_R010.py': '13545d7148b79cd8c000b694436c28228b25aa01bfda6effed14f852c4de96d7'}


def versions(current):
    r009 = {k: PREVIOUS.get(k, v) for k, v in current.items() if k not in ('AUTHORITY_R010.py', 'UPGRADE_R010.py')}
    r008 = {k: earlier.PIN_PREVIOUS.get(k, v) for k, v in r009.items()
            if k not in ('REPAIR_SCOPE_R009.py', 'UPGRADE_SCOPE_R009.py')}
    r007 = {k: e1.PREVIOUS.get(k, v) for k, v in r008.items() if k != 'UPGRADE_E1_R008.py'}
    return {'R009': r009, 'R008': r008, 'R007B': r007}


def upgrade(db, code, old, binding, pause):
    require(db.in_transaction, 'R010_BINDING_TRANSACTION')
    require(all(sha((code/name).read_bytes())==pin for name,pin in CURRENT.items()), 'R010_DESTINATION')
    possible = versions(binding['source_sha256'])
    matching = [name for name,values in possible.items() if earlier.equal(old, dict(binding,source_sha256=values))]
    require(len(matching)==1, '70_RESTART_CONTRACT_OR_CODE_CHANGED')
    source = matching[0]
    changes = [('c70_binding', dict(binding,source_sha256=possible[source]), binding)]
    for table, names in earlier.TABLES.items():
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            continue
        row = db.execute('SELECT body,digest FROM '+table+' WHERE id=1').fetchone()
        if row is None:
            continue
        new = {name:sha((code/name).read_bytes()) for name in names}
        previous = versions(new)[source]
        if table=='c78_binding':
            mode=binding['contract']['hypothesis_mode']
            previous={'mode':mode,'source_sha256':previous}
            new={'mode':mode,'source_sha256':new}
        if table=='c81_binding' and source=='R007B' and not earlier.equal(row,previous):
            from RESULT_REVIEW_R007 import PARENT_CONTROLLER
            for item in (previous,new):
                item.pop('RESULT_REVIEW_R007.py')
                item['CONTROLLER_C81.py']=PARENT_CONTROLLER
        require(earlier.equal(row,previous),'R010_PREDECESSOR_'+table)
        changes.append((table,previous,new))
    require(not db.execute("SELECT 1 FROM events WHERE op='R010_AUTHORITY_UPGRADE'").fetchone(),'R010_DUPLICATE_UPGRADE')
    for table, before, after in changes:
        count=db.execute('UPDATE '+table+' SET body=?,digest=? WHERE id=1 AND body=? AND digest=?',
                         (js(after),dg(after),js(before),dg(before))).rowcount
        require(count==1,'R010_CONCURRENT_CHANGE_'+table)
    if source!='R009':
        require(not db.execute("SELECT 1 FROM events WHERE op='R009_VERIFIED_SCOPE_UPGRADE'").fetchone(),
                'R010_INCONSISTENT_SCOPE_LINEAGE')
        jobs=[i for (i,) in db.execute('SELECT id FROM l_repairs ORDER BY rowid')]
        event(db,'JOINT','R009_VERIFIED_SCOPE_UPGRADE',{'from':source,'legacy_jobs':jobs,'via':'R010'})
    event(db,'JOINT','R010_AUTHORITY_UPGRADE',{'from':source,
          'bindings':{table:[dg(before),dg(after)] for table,before,after in changes}})
    pause('R010_UPGRADE_BEFORE_COMMIT',{'from':source})
