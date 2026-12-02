"""Contract, model and packaging regression tests for the full implementation."""
import ast
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'reproduction'),str(ROOT/'r016/KOD')]
import audit_fixture
import RELATIONS_C6Z as relation
import VALIDATION_R011 as sampling
import verify


class RelationTests(unittest.TestCase):
    def setUp(self):
        self.gate={'terms':[{'field':'on','coefficient':1}],'value':1}
        self.rows=[({'on':1,'x':i},'ALLOW' if i<=1 else 'DENY') for i in range(4)]

    def test_learned_boundary_and_disabled_gate(self):
        models,stats=relation.synthesize(self.rows,['x'],self.gate,1,[-1,1])
        self.assertEqual(stats['candidate_count'],1)
        model=models[0][1]
        for point,label in self.rows:
            self.assertEqual(relation.predict(model,point),label)
        self.assertEqual(relation.predict(model,{'on':0,'x':0}),'DENY')

    def test_unobserved_contrast_is_refused(self):
        with self.assertRaisesRegex(ValueError,'NO_G1_CONTRAST'):
            relation.synthesize(self.rows[:2],['x'],self.gate,1,[-1,1])

    def test_search_budget_is_enforced(self):
        with self.assertRaisesRegex(ValueError,'BUDGET_EXHAUSTED'):
            relation.synthesize(self.rows,['x'],self.gate,1,[-1,1],max_work=1)


class SamplingTests(unittest.TestCase):
    def setUp(self):
        spec={'certificate_region':'unanimous_cells_v1','fields':[{'path':'x','values':[0,1,2,3,4]}],
              sampling.KEY:{'kind':sampling.KIND,'axis':'x','calibration':[1,3]}}
        self.schema=SimpleNamespace(spec=spec,entries=spec['fields'],names=['x'])

    def test_no_extrapolation_or_bridge_over_a_hole(self):
        sampling.validate(self.schema.spec)
        self.assertEqual(sampling.brackets(self.schema,[0,1,2,3,4]),{1:[1,1],2:[1,3],3:[3,3]})
        self.assertEqual(sampling.brackets(self.schema,[1,3]),{1:[1,1],3:[3,3]})

    def test_measured_endpoints_required(self):
        with self.assertRaisesRegex(Exception,'MISSING_PHYSICAL_BRACKET'):
            sampling.bind(self.schema,[1,2,3],{1})
        self.assertIn([2,1,3],sampling.bind(self.schema,[1,2,3],{1,3})['cell_witnesses'])

    def test_duplicate_calibration_refused(self):
        spec=copy.deepcopy(self.schema.spec)
        spec[sampling.KEY]['calibration']=[1,1]
        with self.assertRaisesRegex(Exception,'CALIBRATION_VALUES'):
            sampling.validate(spec)


class PublicationTests(unittest.TestCase):
    def test_all_reference_core_python_files_match(self):
        files=json.loads((ROOT/'provenance/r016/source-manifest.json').read_bytes())['files']
        core={p:h for p,h in files.items() if p.startswith('KOD/') and p.endswith('.py')}
        self.assertEqual(len(core),500)
        for name,pin in core.items():
            raw=(ROOT/'r016'/name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),pin,name)
            ast.parse(raw,filename=name)

    def test_zipped_adapter_has_only_the_original_module(self):
        pin='2785fe8966e75ef7d4924ec9b5462f9be633504a92945bb1bb133cea55b62f27'
        archive=ROOT/'r016'/audit_fixture.NAME
        with ZipFile(archive) as z:
            self.assertEqual(z.namelist(),['odtworz.py'])
            self.assertEqual(hashlib.sha256(z.read('odtworz.py')).hexdigest(),pin)
        self.assertEqual(archive.read_bytes(),audit_fixture.archive())

    def test_safe_paths_and_missing_dependency(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve()
            (root/'source').write_text('input')
            (root/'link').symlink_to(root/'source')
            for name in ('../source','/source','link','absent'):
                with self.subTest(name=name),self.assertRaises(ValueError):
                    verify.member(root,name)

    def test_changed_bytes_fail_verification(self):
        with tempfile.TemporaryDirectory() as td:
            top=Path(td).resolve()
            (top/'provenance').mkdir()
            (top/'input').write_text('changed')
            (top/verify.MANIFEST).write_text(json.dumps({'files':{'input':'0'*64}}))
            with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
                verify.verify(top)

