"""Corrupt proposed regions against the actual authority and its frozen paid evidence."""
import copy
import json
from contextlib import closing
import sqlite3
from types import SimpleNamespace


def check_publication(code, work, spec):
    from RUNTIME_C81 import Adapter
    from KERNEL_C6D import dg
    from study_design import coord
    with closing(sqlite3.connect((work/'MACHINE.sqlite').resolve().as_uri()+'?mode=ro', uri=True)) as db:
        db.row_factory = sqlite3.Row
        adapter = Adapter(code,work,SimpleNamespace(c=db),spec)
        cert = db.execute("select * from certificates where domain='JOINT' and label='ALLOW' and status='ACTIVE'").fetchone()
        family = db.execute("select models from family where domain='JOINT' and revision=?", (cert['revision'],)).fetchone()
        hsha = dg(json.loads(family['models']))
        src = db.execute('select coord,receipt_sha from paid where id=?',(cert['source'],)).fetchone()
        anchor = adapter.schema._cell_number(json.loads(src['coord']))
        box = json.loads(cert['box'])
        proof = json.loads(cert['proof'])
        args = (cert['epoch'],cert['revision'],hsha,src['receipt_sha'])
        if not adapter.verify_proof(proof,box,'ALLOW',*args):
            raise ValueError('unaltered proof rejected')
        wrong = [c for c in box['cells'] if c != anchor][0]
        bad_label = adapter.schema._cell_number(coord(separate=1,exponent=1,negative=1))
        out_of_scope = adapter.schema._cell_number(coord(spelling=1))
        outside_g1 = adapter.schema._cell_number(coord(present=0))
        def altered(cells):
            return {'kind':'unanimous_cells_v1','cells':cells}
        variants = {'removed_unanimous_cell':altered([i for i in box['cells'] if i!=wrong]),
                    'disagreeing_label':altered(sorted(box['cells']+[bad_label])),
                    'unvalidated_spelling':altered(sorted(box['cells']+[out_of_scope])),
                    'outside_G1':altered(sorted(box['cells']+[outside_g1])),
                    'duplicate_cell':altered(sorted(box['cells']+[anchor])),
                    'unsorted':altered(list(reversed(box['cells']))),
                    'rectangle_downgrade':{e['path']:[min(e['values']),max(e['values'])] for e in adapter.schema.entries}}
        variants['rectangle_downgrade']['number.spelling'] = [0,0]
        reasons = {'removed_unanimous_cell':'R004_INCOMPLETE_OR_FOREIGN_REGION',
                   'disagreeing_label':'R004_INCOMPLETE_OR_FOREIGN_REGION',
                   'unvalidated_spelling':'P1_CERTIFICATE_OUTSIDE_VALIDATION_SLICE',
                   'outside_G1':'R004_INCOMPLETE_OR_FOREIGN_REGION',
                   'duplicate_cell':'R004_INVALID_CELL_INDEX','unsorted':'R004_INVALID_CELL_INDEX',
                   'rectangle_downgrade':'R004_INCOMPLETE_OR_FOREIGN_REGION'}
        for key, proposal in variants.items():
            # Reissue a fresh proof from real evidence, rather than relying on a stale digest.
            try:
                adapter.make_proof(proposal,'ALLOW',*args)
            except AssertionError as err:
                if str(err) != 'KERNEL_C6D_'+reasons[key]:
                    raise
            else:
                raise ValueError('accepted modified condition: '+key)
        for key, position, value in [('wrong_epoch',0,'foreign'),('wrong_revision',1,999),
                                      ('wrong_family',2,'foreign'),('wrong_anchor',3,'foreign')]:
            changed = list(args)
            changed[position] = value
            if adapter.verify_proof(proof,box,'ALLOW',*changed):
                raise ValueError('accepted '+key)
            variants[key] = None
        changed_proof = copy.deepcopy(proof)
        changed_proof['parent_bindings'] = {}
        if adapter.verify_proof(changed_proof,box,'ALLOW',*args):
            raise ValueError('accepted unbound parent')
        invalid = {'extra_empty_object':{**coord(),'unlisted':{}},
                   'literal_dotted_duplicate':{**coord(),'cli.alias':0},
                   'boolean_as_integer':{**coord(),'data':{'sample':True}},
                   'unknown_declared_value':{**coord(),'data':{'sample':99}}}
        for key, point in invalid.items():
            if adapter.schema.valid(point) or adapter.contains(point,box):
                raise ValueError('invalid input admitted: '+key)
        from SCHEMA_C70 import Schema
        from study_design import contract
        sample_schema = Schema(contract('relation')['schema'])
        first, second = 'cli.separate','number.negative'
        hypotheses = [dict(kind='RELATIONAL_LINEAR',terms=[{'field':field,'coefficient':1}],
                           op='<=',threshold=0,g1=sample_schema.g1) for field in (first,second)]
        disagreement = coord(separate=1)
        for lab, base in [('ALLOW',coord()),('DENY',coord(separate=1,negative=1))]:
            region = sample_schema.region(base,hypotheses,lab)
            if sample_schema.contains(disagreement,region):
                raise ValueError('divergent hypotheses authorized')
        return sorted([*variants,*invalid,'wrong_parent_bindings','hypothesis_disagreement'])
