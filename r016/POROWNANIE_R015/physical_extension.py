"""Functions included in the temporary workload service. The resulting server has its own verified code digest."""
import json
from pathlib import Path
from KERNEL_C6D import dg,js,require
from VALUE_R013 import receipt_value

def set_private_converter(node,scope):
    # Read the same private data once per actual parser execution in every arm.
    with Path(node.cfg['git_spec']['r015_private_table']).open(encoding='utf-8') as f:
        setting=json.load(f)
    node.stages.control=setting['literal'] if setting['class_id']==scope else None
    node.stages.control_active='declared_exception'

def classic_delivery(node,scope,body):
    require(node.role=='TARGET','R015_RECEIVER_ROLE')
    ident=body['id']
    row=node.c.execute('SELECT payload,receipt FROM effects WHERE scope=? AND id=?',(scope,ident)).fetchone()
    if row:
        require(row['payload']==js(body),'R015_RECEIVER_ID_CONFLICT')
        return dict(json.loads(row['receipt']),reconciled=True)
    origin,_=node.source(scope,body['value_source'])
    value=receipt_value(origin)
    require(origin['class_id']==scope and origin['schema_sha']==node.schema.digest and origin['epoch']==node.epoch and
            origin['version']==node.status()['version'] and origin['context']==node.schema.spec['context'] and
            origin['lease']==body['lease'] and body['lease']['class_id']==scope and body['source_digest']==dg(origin) and
            value==body['client_value'] and dg(value)==body['value_sha256'],'R015_RECEIVER_SOURCE')
    ack={k:body[k] for k in ('id','coord','value_source','source_digest','client_value','value_sha256')}
    ack.update(status='COMMITTED',class_id=scope,lease_sha=dg(body['lease']),reconciled=False)
    node.c.execute('INSERT INTO effects VALUES(?,?,?,?)',(scope,ident,js(body),js(ack)))
    return ack
