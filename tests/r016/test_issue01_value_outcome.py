import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import sqlite3
import unittest

ROOT=Path(__file__).resolve().parents[2]
VARIANT=ROOT/'variants/issue-01-idempotent-dispatch'
VARIANT_KOD=VARIANT/'sources/r016/KOD'
BASE_KOD=ROOT/'r016/KOD'
sys.path.insert(0,str(BASE_KOD))
import KERNEL_C6D as kernel
import OUTCOMES_C81 as outcomes
import RUNTIME_C6L as runtime_c6l
import RUNTIME_C6U as runtime_c6u
import VALUE_R013 as value
variant_spec=importlib.util.spec_from_file_location('p1_issue01_variant_outcome',VARIANT_KOD/'VALUE_OUTCOME_R013.py')
issue_outcome=importlib.util.module_from_spec(variant_spec)
variant_spec.loader.exec_module(issue_outcome)

spec=importlib.util.spec_from_file_location('p1_issue01_baseline_outcome',BASE_KOD/'VALUE_OUTCOME_R013.py')
baseline=importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)
PINS=json.loads((VARIANT/'source-pins.json').read_text(encoding='utf-8'))
KIND='PARSER_FULL_VALUE_R013'


def fixture(case):
    c=sqlite3.connect(':memory:',isolation_level=None)
    c.row_factory=sqlite3.Row
    kernel.init(c)
    runtime_c6l.schema(c)
    runtime_c6u.schema(c)
    outcomes.schema(c)
    c.executescript('''
        CREATE TABLE c70_binding(id INTEGER PRIMARY KEY,body TEXT NOT NULL);
        CREATE TABLE c70_initial(id TEXT PRIMARY KEY);
        CREATE TABLE c70_calls(id TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);
    ''')
    js,dg,event=kernel.js,kernel.dg,kernel.event
    rid='request-'+case
    different=case=='sampled_different_effect_id'
    effect_id=rid+':RETRY:1' if different else rid
    selected=case!='unsampled_existing_result'
    point={'x':2}
    value_number=value.number(2.0)
    epoch='component-epoch'
    revision=2
    c.execute('INSERT INTO epochs VALUES(?,?,?,?)',('JOINT',epoch,'component-source','ACTIVE'))
    c.execute('INSERT INTO c70_binding VALUES(1,?)',(js({'contract':{'source_id':'original','schema':{'result_contract':{'audit_every':2}}}}),))

    def add_paid(ident,coord,mode):
        call={'id':ident,'coord':coord,'mode':mode}
        receipt={'id':ident,'coord':coord,'label':'ALLOW','epoch':epoch,'mode':mode,'version':1,
                 'context':'component-context','schema_sha':'component-schema','client_value':value_number,
                 'value_sha256':dg(value_number),'parser_status':'ALLOW'}
        raw={'id':ident,'coord':coord,'label':'ALLOW','epoch':epoch,'mode':mode,'join_receipt':receipt,
             'request_sha':dg(call),'source_sha':'component-source'}
        c.execute('INSERT INTO paid VALUES(?,?,?,?,?,?,?,?)',(ident,'JOINT',epoch,js(coord),'ALLOW',mode,dg(raw),js(raw)))
        c.execute('INSERT INTO c70_calls VALUES(?,?,?)',(ident,js(call),dg(call)))
        event(c,'JOINT','PAID',{'id':ident})
        return dg(raw)

    add_paid('original',{'x':0},'SOURCE')
    source_sha=add_paid('anchor',{'x':1},'PROSPECTIVE_VALIDATION')
    proof={'full_result':{'contract':KIND,'reference':'original','reference_sha':dg(value_number),
                          'anchor_sha':dg(value_number),'authorizes_cached_value':True}}
    c.execute('INSERT INTO certificates VALUES(?,?,?,?,?,?,?,?,?)',
              ('certificate','JOINT',revision,epoch,'ALLOW','{}',js(proof),'anchor','ACTIVE'))

    def add_dispatch(request_id,operation_id,coord,state='ACKED'):
        lease={'epoch':epoch,'phase':1}
        payload={'id':operation_id,'coord':coord,'label':'ALLOW','cert_sha':dg(proof),
                 'source_sha':source_sha,'lease':lease}
        ack={key:payload[key] for key in ('id','coord','label','cert_sha','source_sha')}
        ack.update(status='COMMITTED',value_source='anchor',client_value=value_number,
                   value_sha256=dg(value_number),lease_sha=dg(lease),phase=1)
        c.execute('INSERT INTO issues VALUES(?,?,?,?,?,?,?,?)',
                  (operation_id,'JOINT',revision,epoch,js(coord),'ALLOW','certificate',state))
        c.execute('INSERT INTO l_outbox VALUES(?,?,?,?,?,?,?)',
                  (operation_id,request_id,state,js(payload),js(ack) if state=='ACKED' else None,revision,'anchor'))
        if state=='ACKED':
            seq=event(c,'JOINT','U_SEND_STARTED',{'id':operation_id,'payload_sha':dg(payload),'revision':revision})
            c.execute('INSERT INTO u_dispatch VALUES(?,?,?,?)',(operation_id,dg(payload),revision,seq))
            receipt=dg({'id':operation_id,'domain':'JOINT','revision':revision,'epoch':epoch,
                        'label':'ALLOW','coord':coord,'cert':'certificate'})
            c.execute('INSERT INTO receiver VALUES(?,?,?,?)',(operation_id,'JOINT','ALLOW',receipt))
        else:
            seq=event(c,'JOINT','R013_RETIRED_CONTEXT',{'id':request_id})
            c.execute('INSERT INTO u_cancelled VALUES(?,?,?,?,?,?)',
                      (operation_id,request_id,revision,dg(payload),'original',seq))

    if not selected:
        add_dispatch('earlier-request','earlier-effect',{'x':3})
    if different:
        add_dispatch(rid,rid,point,'CANCELLED')
    add_dispatch(rid,effect_id,point)
    if effect_id==rid:
        post_id=rid+':POST'
    else:
        suffix=hashlib.sha256(effect_id.encode()).hexdigest()[:16]
        post_id=rid+':POST:'+suffix
    if selected:
        add_paid(post_id,point,'AFTER_DURABLE_EFFECT')
        c.execute('INSERT INTO l_decisions(kind,body) VALUES(?,?)',
                  ('POST_RESULT',js({'id':rid,'label':'ALLOW','expected':'ALLOW','match':True})))
    mode='YCHILD_REUSE' if selected else 'FULL_VALUE_CACHED'
    history={'mode':mode,'effect_id':effect_id,'label':'ALLOW'}
    c.execute('INSERT INTO l_inbox VALUES(?,?,?,?,?)',(rid,js(point),'DONE',1,js(history)))
    row=c.execute('SELECT * FROM l_inbox WHERE id=?',(rid,)).fetchone()
    meta={'request_id':rid,'effect_id':effect_id,'selected':selected,'post_id':post_id,
          'post_count':c.execute('SELECT count(*) FROM paid WHERE id=?',(post_id,)).fetchone()[0]}
    return c,row,meta


def persist_result(db,row,body):
    digest=kernel.dg(body)
    seq=kernel.event(db,'JOINT','76_RESULT_COMMITTED',
                     {'request_id':row['id'],'result_sha':digest,'status':body['status']})
    db.execute('INSERT INTO c76_results VALUES(?,?,?,?)',(row['id'],kernel.js(body),digest,seq))


class Issue01OutcomeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        expected=PINS['files']['r016/KOD/VALUE_OUTCOME_R013.py']['variant_sha256']
        cls.source=Path(issue_outcome.__file__).resolve()
        if hashlib.sha256(cls.source.read_bytes()).hexdigest()!=expected:
            raise AssertionError('test did not import the pinned Issue 01 variant')

    def tearDown(self):
        db=getattr(self,'db',None)
        if db is not None:
            db.close()
            self.db=None

    def test_unsampled_effect_has_no_phantom_post_reference(self):
        self.db,row,meta=fixture('unsampled_existing_result')
        body=issue_outcome.build(self.db,row)
        self.assertIsNone(body['effects'][0]['reference'])
        self.assertEqual(meta['post_count'],0)
        persist_result(self.db,row,body)
        self.assertEqual(issue_outcome.stored(self.db,row),body)

    def test_old_durable_unsampled_result_remains_readable(self):
        self.db,row,meta=fixture('unsampled_existing_result')
        old_body=baseline.build(self.db,row)
        self.assertIsNone(old_body['effects'][0]['reference'])
        persist_result(self.db,row,old_body)
        self.assertEqual(issue_outcome.stored(self.db,row),old_body)

    def test_audited_equal_request_and_effect_id(self):
        self.db,row,meta=fixture('sampled_first_effect')
        body=issue_outcome.build(self.db,row)
        self.assertEqual(body['effects'][0]['id'],meta['request_id'])
        self.assertEqual(body['effects'][0]['reference'],meta['post_id'])
        self.assertEqual(body['verified_observation']['paid_id'],meta['post_id'])
        persist_result(self.db,row,body)
        self.assertEqual(issue_outcome.stored(self.db,row),body)

    def test_audited_distinct_effect_id_remains_bound_to_request(self):
        self.db,row,meta=fixture('sampled_different_effect_id')
        body=issue_outcome.build(self.db,row)
        self.assertNotEqual(meta['request_id'],meta['effect_id'])
        self.assertEqual(body['request_id'],meta['request_id'])
        self.assertEqual(body['effects'][0]['id'],meta['effect_id'])
        self.assertEqual(body['effects'][0]['reference'],meta['post_id'])
        self.assertEqual(body['verified_observation']['paid_id'],meta['post_id'])
        persist_result(self.db,row,body)
        self.assertEqual(issue_outcome.stored(self.db,row),body)

    def test_base_builder_regression_is_exposed_for_distinct_effect_id(self):
        self.db,row,meta=fixture('sampled_different_effect_id')
        with self.assertRaisesRegex(Exception,'KERNEL_C6D_76_PAID_COORD_AND_MODE'):
            baseline.build(self.db,row)


if __name__=='__main__':
    unittest.main()
