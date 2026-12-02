"""Independent physical audit, allowing only observed rollback lease refusals."""
import json,hashlib,hmac
from AUDIT_CHECKPOINTS_C77 import read,ck,dg,js,get,encoded,truth

def audit_physical(work, contract, services):
    schema = contract['schema']
    fields = schema['fields']
    configs = {role: read(work / 'PRIVATE' / (role + '.json')) for role in services}
    ready = {role: read(work / ('LIVE_' + role) / 'READY.json') for role in services}
    origins, wire, transitions = {}, {}, {}
    for role, connection in services.items():
        ck(configs[role]['schema'] == schema and configs[role]['role'] == role, 'PHYSICAL_SCHEMA_BIND')
        ck(ready[role]['schema_sha'] == dg(schema), 'READY_SCHEMA_BIND')
        origins[role] = {row['id']: dict(row) for row in connection.execute('SELECT * FROM origins ORDER BY seq')}
        wire[role] = [dict(row) for row in connection.execute('SELECT * FROM wire ORDER BY seq')]
        transitions[role] = [dict(row) for row in connection.execute('SELECT * FROM transitions ORDER BY seq')]
        for ident, row in origins[role].items():
            request, receipt = json.loads(row['request']), json.loads(row['receipt'])
            unsigned = {key: value for key, value in receipt.items() if key != 'signature'}
            signed = hmac.new(configs[role]['key'].encode(), js(unsigned).encode(), hashlib.sha256).hexdigest()
            ck(row['request_sha'] == dg(request) and receipt['signature'] == signed, 'PHYSICAL_REQUEST_SIGNATURE')
            ck(receipt['id'] == ident == request['id'] and receipt['coord'] == request['coord'], 'PHYSICAL_COORD_ID')
            ck(receipt['epoch'] == ready[role]['epoch'] and receipt['schema_sha'] == dg(schema), 'PHYSICAL_EPOCH_SCHEMA')
            ck(all(type(get(request['coord'], field['path'])) is int and
                   get(request['coord'], field['path']) in field['values'] for field in fields), 'PHYSICAL_DOMAIN')
            matches = [entry for entry in wire[role] if entry['path'] == '/origin' and entry['status'] == 200
                       and json.loads(entry['body']) == request and json.loads(entry['reply']) == receipt]
            ck(matches, 'PHYSICAL_HTTP_ORIGIN_REQUIRED')
            if role == 'TARGET':
                ck(request['prepared'] == encoded(request['coord'], fields), 'TARGET_PREPARED_COHERENCE')
                ck(receipt['prepared_sha'] == dg(request['prepared']) and
                   receipt['label'] == truth(request['coord'], configs[role]['policy']), 'PHYSICAL_TARGET_TRUTH')
                ck(receipt['phase'] == receipt['version'], 'TARGET_GENERATION')
            else:
                ck(receipt['label'] == 'ALLOW' and receipt['prepared'] == encoded(request['coord'], fields, (role,)), 'UPSTREAM_PREPARATION')
                if role == 'B':
                    ck(request['prior_prepared'] == encoded(request['coord'], fields, ('A',)), 'UPSTREAM_B_INPUT')
        # Every successful physical call is bound to an origin; repeated transport
        # calls must reproduce the exact request and receipt, never a new effect.
        for entry in wire[role]:
            if entry['status'] != 200:
                request=json.loads(entry['body'])
                ck(role=='TARGET' and entry['path']=='/commit' and entry['status']==409 and json.loads(entry['reply'])=={'error':'KERNEL_C6D_70_LEASE'} and not connection.execute('SELECT 1 FROM effects WHERE id=?',(request['id'],)).fetchone(), '81_ONLY_BOUND_LEASE_REFUSALS')
            if entry['path'] == '/origin':
                request, receipt = json.loads(entry['body']), json.loads(entry['reply'])
                actual = origins[role].get(request['id'])
                ck(actual and json.loads(actual['request']) == request and json.loads(actual['receipt']) == receipt, 'WIRE_ORIGIN_EXACT')
    return configs, ready, origins, wire, transitions
