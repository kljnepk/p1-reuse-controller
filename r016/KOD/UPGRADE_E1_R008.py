"""Advance only the recognized C70/C71/C77 source bindings in their owner's transaction."""
from KERNEL_C6D import require,js,dg,sha,event

PREVIOUS={'CONTROLLER_SCHEMA_C70.py':'e6ff7724aafad41eeccac040b5daa67d6aed18820b3fd6cdcd1b3ca498e56560',
          'SCHEMA_C70.py':'8bec448c10f03aabd308b6f7cd89dd7f3b5e7ce253099c749241878ea4f05286'}
CURRENT={'CONTROLLER_SCHEMA_C70.py':'58270e9907d6894260e66adb73e7ca6f2362117d406233aded8856ef147a2164','SCHEMA_C70.py':'df9de96ec2762dbd45b84fdcb9291fbdf720dce6502c3223844ea674b31c0bbc'}
DEPENDENTS={
    'c71_binding':('CONTROLLER_C71.py','RUNTIME_C71.py','SERVICE_C71.py','CONTROLLER_SCHEMA_C70.py',
                   'SCHEMA_C70.py','RELATIONS_C6Z.py','RUNTIME_C6U.py','RUNTIME_C6X.py'),
    'c77_binding':('CONTROLLER_C77.py','CONTROLLER_C76.py','RUNTIME_C71.py','RUNTIME_C74.py','CONTROLLER_SCHEMA_C70.py'),
}


def upgrade(db,code,old,binding):
    require(db.in_transaction,'R008_BINDING_REQUIRES_OWNER_TRANSACTION')
    active=binding['source_sha256']
    require(all(active.get(n)==v for n,v in CURRENT.items()),'R008_UNRECOGNIZED_DESTINATION')
    old_sources=dict(active)
    del old_sources['UPGRADE_E1_R008.py']
    old_sources.update(PREVIOUS)
    prior=dict(binding,source_sha256=old_sources)
    require(old['body']==js(prior) and old['digest']==dg(prior),'70_RESTART_CONTRACT_OR_CODE_CHANGED')
    changes=[('c70_binding',prior,binding)]
    for table,names in DEPENDENTS.items():
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            continue
        row=db.execute('SELECT body,digest FROM '+table+' WHERE id=1').fetchone()
        if row is None:
            continue
        current={n:sha((code/n).read_bytes()) for n in names}
        prev={n:PREVIOUS.get(n,v) for n,v in current.items()}
        require(row['body']==js(prev) and row['digest']==dg(prev),'R008_PRIOR_BINDING_'+table)
        changes.append((table,prev,current))
    for table,previous,current in changes:
        replaced=db.execute('UPDATE '+table+' SET body=?,digest=? WHERE id=1 AND body=? AND digest=?',
                            (js(current),dg(current),js(previous),dg(previous)))
        require(replaced.rowcount==1,'R008_BINDING_CHANGED_'+table)
    event(db,'JOINT','R008_VERIFIED_SOURCE_UPGRADE',{'old_sources':PREVIOUS,'new_sources':CURRENT,
          'bindings':{t:{'previous':dg(a),'current':dg(b)} for t,a,b in changes}})
