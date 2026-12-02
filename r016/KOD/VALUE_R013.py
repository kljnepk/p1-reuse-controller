"""Exact result contract shared by the client, verifier and the physical receiver."""
import json
import math
from pathlib import Path
from KERNEL_C6D import dg, js, require, sha

KIND = 'PARSER_FULL_VALUE_R013'
PARSER_SHA='7cc582dcb3b76e2c957f78a3f74e9809d6c311d6aab7bcaa2c9954d0cbff5f30'

def endpoint_code(folder):
    files=('SERVICE_R013.py','VALUE_R013.py','PARSER_VALUE_R013.py','ARGPARSE_DOMAIN.py')
    return dg({n:sha((Path(folder)/n).read_bytes()) for n in files})

def application_id(config):
    return dg(dict(parser=PARSER_SHA,converter='float',literal=config.get('control_literal'),variant=config.get('control_on','')))

def validate_spec(schema):
    rule=schema['result_contract']
    require(isinstance(rule,dict) and {'kind','source_id','audit_every','application_sha256'}<=set(rule)<={'kind','source_id','audit_every','delivery','application_sha256'} and rule['kind']==KIND
            and isinstance(rule['source_id'],str) and rule['source_id'] and type(rule['audit_every']) is int
            and type(rule['application_sha256']) is str and len(rule['application_sha256'])==64
            and all(c in '0123456789abcdef' for c in rule['application_sha256']) and rule['audit_every']>=1 and rule.get('delivery','before') in ('before','sampled'),'R013_RESULT_CONTRACT')
    return rule

def number(x):
    require(type(x) is float and math.isfinite(x),'R013_FINITE_BINARY64')
    return {'kind':'number','binary64':x.hex()}

def validate(payload):
    require(isinstance(payload,dict),'R013_VALUE_OBJECT')
    if payload.get('kind')=='number':
        require(set(payload)=={'kind','binary64'} and type(payload['binary64']) is str and
                number(float.fromhex(payload['binary64']))==payload,'R013_NUMERIC_VALUE')
    else:
        require(set(payload)=={'kind','type','argument','message'} and payload['kind']=='error' and
                payload['type']=='ArgumentError' and type(payload['argument']) is str and
                type(payload['message']) is str,'R013_ERROR_VALUE')
    return payload

def receipt_value(receipt):
    value=validate(receipt['client_value'])
    require(receipt['value_sha256']==dg(value) and receipt['parser_status']==('ALLOW' if value['kind']=='number' else 'DENY'),
            'R013_RECEIPT_VALUE')
    return value

def observation(db,ident):
    row=db.execute("SELECT * FROM paid WHERE domain='JOINT' AND id=?",(ident,)).fetchone()
    require(row is not None,'R013_MISSING_OBSERVATION')
    raw=json.loads(row['receipt']);rec=raw['join_receipt']
    require(row['receipt_sha']==dg(raw) and row['coord']==js(rec['coord']) and rec['id']==raw['id']==ident
            and row['label']==raw['label']==rec['label'] and row['epoch']==raw['epoch']==rec['epoch']
            and rec['mode']==row['mode'],'R013_ANCHOR_RECEIPT')
    return row,rec,receipt_value(rec)

def same_context(a,b):
    return all(a[k]==b[k] for k in ('epoch','version','context','schema_sha'))

def audit_slot(db,effect,every):
    dispatch=db.execute('SELECT revision,event_seq FROM u_dispatch WHERE id=?',(effect,)).fetchone()
    require(dispatch is not None,'R013_MISSING_DISPATCH')
    n=db.execute("SELECT count(*) FROM u_dispatch d JOIN l_outbox o ON o.id=d.id WHERE d.revision=? AND d.event_seq<=? AND o.state='ACKED'",
                 tuple(dispatch)).fetchone()[0]
    require(n>=1,'R013_MISSING_ACK')
    return n,(n-1)%every==0
