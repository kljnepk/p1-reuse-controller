"""Bind the R008/R007B predecessor and transfer only recognized source pins atomically."""
from KERNEL_C6D import js,dg,sha,event,require
import UPGRADE_E1_R008 as e1

PIN_PREVIOUS = {'CONTROLLER_SCHEMA_C70.py': '58270e9907d6894260e66adb73e7ca6f2362117d406233aded8856ef147a2164', 'CONTROLLER_C74.py': 'a26c90a51348f46273c6a434e21af9f29b873ce1060887f0b5508213228f752c', 'CONTROLLER_C78.py': '105bc164c99f8f86be008c12e3b37213044ec017e03f250313d7a3ec92a65007', 'RUNTIME_C74.py': '0d6cdff08b8e9812eaefd6b9e8a3fdcd3ea709d7e6850ca4d1b2afbc2309fd57'}
PIN_CURRENT = {'CONTROLLER_SCHEMA_C70.py': '69d31b1cd25a11794c893067eb07bf77e1f4c48aae44373e9a24e9ac6d4b28c8', 'CONTROLLER_C74.py': 'c5beec4d6c922fa7d1facab4d7c2a8fba6be7ce6b40d3493ddfaa7883d4c0242', 'CONTROLLER_C78.py': '1ed30b8dfcef8dae506d70f4407d5206bedf15314cc77202bc09b553ad365a1f', 'RUNTIME_C74.py': '38d419c972ebf47c2cccfe170dba96af4915aa7c0def097bfd4525ebbd91164d', 'REPAIR_SCOPE_R009.py': '10c8a92e6b02b85a6aa9eb2113f609629f4cece69f00ca396fb42b5d653f07ee'}
TABLES = {
    'c71_binding':e1.DEPENDENTS['c71_binding'],
    'c74_binding':('CONTROLLER_C74.py','RUNTIME_C74.py','EVIDENCE_C74.py'),
    'c77_binding':e1.DEPENDENTS['c77_binding'],
    'c78_binding':('CONTROLLER_C78.py','INIT_C78.py','CONTROLLER_C77.py'),
    'c81_binding':('CONTROLLER_C81.py','RUNTIME_C81.py','OUTCOMES_C81.py','CONTROLLER_C78.py',
                   'INIT_C78.py','SERVICE_C71.py','RESULT_REVIEW_R007.py')}


def equal(row, item):
    return row['body']==js(item) and row['digest']==dg(item)


def upgrade(db,code,old,binding,pause):
    require(db.in_transaction,'R009_ATOMIC_BINDING')
    require(all(sha((code/n).read_bytes())==v for n,v in PIN_CURRENT.items()),'R009_UNRECOGNIZED_DESTINATION')
    current=binding['source_sha256']
    r008={n:PIN_PREVIOUS.get(n,h) for n,h in current.items() if n not in ('REPAIR_SCOPE_R009.py','UPGRADE_SCOPE_R009.py')}
    r007={n:e1.PREVIOUS.get(n,h) for n,h in r008.items() if n!='UPGRADE_E1_R008.py'}
    older=not equal(old,dict(binding,source_sha256=r008))
    previous=dict(binding,source_sha256=r007 if older else r008)
    require(equal(old,previous),'70_RESTART_CONTRACT_OR_CODE_CHANGED')
    require(not db.execute("SELECT 1 FROM events WHERE op='R009_VERIFIED_SCOPE_UPGRADE'").fetchone(),'R009_REPEAT_UPGRADE')
    changes=[('c70_binding',previous,binding)]
    for table,names in TABLES.items():
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            continue
        row=db.execute('SELECT body,digest FROM '+table+' WHERE id=1').fetchone()
        if row is None:
            continue
        new={n:sha((code/n).read_bytes()) for n in names}
        prior={n:PIN_PREVIOUS.get(n,v) for n,v in new.items()}
        if older:
            prior.update({n:v for n,v in e1.PREVIOUS.items() if n in prior})
        if table=='c78_binding':
            mode=binding['contract']['hypothesis_mode']
            new={'mode':mode,'source_sha256':new}
            prior={'mode':mode,'source_sha256':prior}
        if table=='c81_binding' and older and not equal(row,prior):
            # ResultReview still owns migration of its old structures and result guards.
            from RESULT_REVIEW_R007 import PARENT_CONTROLLER
            for item in (prior,new):
                item.pop('RESULT_REVIEW_R007.py')
                item['CONTROLLER_C81.py']=PARENT_CONTROLLER
        require(equal(row,prior),'R009_PRIOR_BINDING_'+table)
        changes.append((table,prior,new))
    jobs=[row[0] for row in db.execute('SELECT id FROM l_repairs ORDER BY rowid')]
    for table,prev,new in changes:
        replaced=db.execute('UPDATE '+table+' SET body=?,digest=? WHERE id=1 AND body=? AND digest=?',
                            (js(new),dg(new),js(prev),dg(prev)))
        require(replaced.rowcount==1,'R009_BINDING_CHANGED_'+table)
    event(db,'JOINT','R009_VERIFIED_SCOPE_UPGRADE',{'from':'R007B_or_prior_review' if older else 'R008',
          'legacy_jobs':jobs,'bindings':{t:[dg(a),dg(b)] for t,a,b in changes}})
    pause('R009_UPGRADE_BEFORE_COMMIT',{'bindings':len(changes)})
