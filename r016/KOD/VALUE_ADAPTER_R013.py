"""Send the observed payload across the existing durable outbox and lease protocol."""
import http.client
import json
from KERNEL_C6D import dg,js,sha,require
from RUNTIME_C71 import auth_headers
from RUNTIME_C81 import Adapter as Base,DefiniteNoEffect
from VALUE_R013 import KIND,PARSER_SHA,observation,receipt_value,endpoint_code

SERVICE_PIN='817cd7ee2bece2b3b1896c07232b84005e2653c780c33d2817fbd6da151d2659'

class Adapter(Base):
    service_pin=SERVICE_PIN
    service_file="SERVICE_R013.py"
    endpoint_digest=staticmethod(endpoint_code)

    def __init__(self,code,work,k,contract):
        super().__init__(code,work,k,contract)
        self.source_sha=sha((self.code/self.service_file).read_bytes())
        worker_files=self.endpoint_digest(self.code)
        require(self.source_sha==self.service_pin and all(r.get('result_protocol')==KIND and
                r.get('service_sha')==self.source_sha and r.get('protocol_files_sha')==worker_files for r in self.ready.values()),'R013_PHYSICAL_ENDPOINT')

    def physical(self,ident,q,mode,source):
        lab,raw=super().physical(ident,q,mode,source)
        rec=raw['join_receipt']; full=receipt_value(rec)
        original=full if mode=='ORIGINAL_E1' else observation(self.k.c,self.contract['source_id'])[2]
        require(rec['reference_value_sha256']==dg(original) and lab==('ALLOW' if original==full else 'DENY')
                and rec['parser_sha256']==PARSER_SHA and rec['context']==self.schema.spec['context'],'R013_PHYSICAL_EQUIVALENCE')
        return lab,raw

    def make_proof(self,box,label,epoch,revision,hsha,anchor):
        proof=super().make_proof(box,label,epoch,revision,hsha,anchor)
        db=self.k.c
        matches=list(db.execute("SELECT id FROM paid WHERE domain='JOINT' AND mode='PROSPECTIVE_VALIDATION' AND receipt_sha=?",(anchor,)))
        require(len(matches)==1,'R013_UNIQUE_VALUE_ANCHOR')
        source,_,value=observation(db,matches[0][0])
        ref,_,original=observation(db,self.contract['source_id'])
        require(source['label']==label and (value==original)==(label=='ALLOW'),'R013_CERTIFIED_VALUE_PREDICATE')
        proof['full_result']=dict(contract=KIND,reference=ref['id'],reference_sha=dg(original),
                                  anchor_sha=dg(value),authorizes_cached_value=label=='ALLOW')
        return proof

    def remote_commit(self,ident,q,label,cert_sha,source_sha,lease):
        row=self.k.c.execute('SELECT source_id,payload,revision,state FROM l_outbox WHERE id=?',(ident,)).fetchone()
        require(row is not None and label=='ALLOW','R013_MISSING_VALUE_INTENT')
        source,_,value=observation(self.k.c,row['source_id'])
        require(source['receipt_sha']==source_sha and source['mode']=='PROSPECTIVE_VALIDATION'
                and value==observation(self.k.c,self.contract['source_id'])[2],'R013_WRONG_CACHE_SOURCE')
        base=dict(id=ident,coord=q,label=label,cert_sha=cert_sha,source_sha=source_sha,lease=lease)
        require(js(base)==row['payload'],'R013_PAYLOAD_BIND')
        payload={**base,'value_source':source['id'],'client_value':value,'value_sha256':dg(value)}
        if self.ready['TARGET'].get('controller_auth'):
            dispatch=self.k.c.execute('SELECT payload_sha,revision FROM u_dispatch WHERE id=?',(ident,)).fetchone()
            require(row['state']=='SENDING' and dispatch and dispatch['payload_sha']==dg(base) and
                    dispatch['revision']==row['revision'],'R014_DURABLE_DISPATCH')
            payload.update(class_id=self.catalog.owner(q),dispatch_revision=row['revision'])
        conn=http.client.HTTPConnection('127.0.0.1',self.ready['TARGET']['port'],timeout=20)
        try:
            conn.request('POST','/commit',js(payload).encode(),auth_headers(self.ready['TARGET'],'/commit',payload))
            reply=conn.getresponse();data=json.loads(reply.read())
            if reply.status==200:
                require(all(data.get(k)==payload[k] for k in ('value_source','client_value','value_sha256')),
                        'R013_RECEIVER_VALUE_ACK')
                return 200,data,None
            if reply.status==409 and data=={'error':'KERNEL_C6D_70_LEASE'}:
                raise DefiniteNoEffect(dict(status='DENIED_LEASE_NO_EFFECT',id=ident,payload_sha=dg(base),
                    wire_status=409,wire_reply=data,service_sha256=self.service_pin,committed=False,
                    basis='TRUSTED_FROZEN_SERVICE_CHECKS_EXISTING_EFFECT_BEFORE_LEASE_AND_ROLLS_BACK'))
            require(False,'R013_UNCLASSIFIED_RECEIVER_'+str(reply.status)+js(data))
        finally:
            conn.close()
