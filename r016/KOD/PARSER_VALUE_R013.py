"""Real CPython parser for a finite numeric input grammar; only the physical worker uses it."""
from ARGPARSE_DOMAIN import ParserStages, SOURCE_SHA
from KERNEL_C6D import dg,require
from VALUE_R013 import number,receipt_value,validate
import json
from time import perf_counter_ns

class ValueStages(ParserStages):
    def __init__(self,config):
        super().__init__(config)
        self.control=config.get('control_literal')
        self.control_active=config.get('control_on','')

    def target(self,point,version,artifact):
        start=perf_counter_ns()
        require(self.prepare()==artifact,'R013_PINNED_PARSER')
        settings=point['number']; cli=point['cli']
        spelling=('-' if settings['negative'] else '')+str(settings['magnitude'])+'.'+'0'*settings['zeros']
        if settings['exponent']:
            spelling+='e0'
        opt='-a' if cli['alias'] else '--Value'
        argv=[opt,spelling] if cli['separate'] else [opt+'='+spelling]
        parser=self.module.ArgumentParser(prog='p1-value',add_help=False,allow_abbrev=False,exit_on_error=False)
        converter=float
        if self.control is not None:
            # A declared, isolated application variant for late discrepancy tests.
            def converter(token):
                return float(token)+(1.0 if token==self.control and self.control_active=='declared_exception' else 0.0)
        parser.add_argument('-a','--Value',dest='value',required=True,type=converter)
        try:
            value=number(parser.parse_args(argv).value)
        except self.module.ArgumentError as err:
            value=validate(dict(kind='error',type='ArgumentError',argument=err.argument_name,message=err.message))
        return dict(client_value=value,value_sha256=dg(value),parser_status='ALLOW' if value['kind']=='number' else 'DENY',
                    argv=argv,parser_sha256=SOURCE_SHA,stage_ns=perf_counter_ns()-start)

def attach_class(db,response,rule):
    if response['mode']=='ORIGINAL_E1':
        require(response['id']==rule['source_id'],'R013_SOURCE_ID')
        original=receipt_value(response)
    else:
        row=db.execute('SELECT receipt FROM origins WHERE id=?',(rule['source_id'],)).fetchone()
        require(row is not None,'R013_SOURCE_ABSENT')
        original=receipt_value(json.loads(row[0]))
    response['label']='ALLOW' if receipt_value(response)==original else 'DENY'
    response['reference_value_sha256']=dg(original)

def validate_delivery(db,body,source_sha,rule,live_context,epoch,version):
    require(body['label']=='ALLOW','R013_COMPLEMENT_HAS_NO_STORED_VALUE')
    row=db.execute('SELECT receipt,request_sha FROM origins WHERE id=?',(body['value_source'],)).fetchone()
    original=db.execute('SELECT receipt FROM origins WHERE id=?',(rule['source_id'],)).fetchone()
    require(row and original,'R013_UNKNOWN_DELIVERY_SOURCE')
    rec=json.loads(row[0]);value=receipt_value(rec)
    require(rec['epoch']==epoch and rec['version']==version and rec['context']==live_context
            and rec['schema_sha']==body['lease']['schema_sha'] and rec['label']=='ALLOW'
            and rec['mode']=='PROSPECTIVE_VALIDATION' and value==receipt_value(json.loads(original[0])),
            'R013_DELIVERY_CONTEXT_OR_SOURCE')
    outer=dict(id=rec['id'],coord=rec['coord'],label=rec['label'],epoch=epoch,mode=rec['mode'],
               join_receipt=rec,request_sha=row[1],source_sha=source_sha)
    require(dg(outer)==body['source_sha'] and body['client_value']==value and
            body['value_sha256']==dg(value),'R013_DELIVERY_BYTES')
    return {key:body[key] for key in ('value_source','client_value','value_sha256')}
