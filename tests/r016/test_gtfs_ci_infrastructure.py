import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'reproduction'))
import r006_ready
import suite
from suite import sanitize_log_text


class TestGtfsCiInfrastructure(unittest.TestCase):
    def _materialize_required_sources(self,tree):
        profile=json.loads((ROOT/'provenance/r006-profile.json').read_text())
        required=('KOD/SERVICE_C71.py','KOD/RUNTIME_C81.py','CI_GIT/run_ci.py','POMIAR_R006/measure.py')
        for relative in required:
            source=ROOT/profile['files'][relative]['from']
            target=tree/relative
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(source,target)
        return required

    def test_atomic_launch_wrapper_preserves_required_profile_source_pins(self):
        with tempfile.TemporaryDirectory() as td:
            tree=Path(td)
            required=self._materialize_required_sources(tree)
            before={relative:hashlib.sha256((tree/relative).read_bytes()).hexdigest() for relative in required}
            result=r006_ready.verify_r006_runtime_sources(ROOT,tree)
            measure_wrapper,worker_wrapper=r006_ready.launcher_sources()
            after={relative:hashlib.sha256((tree/relative).read_bytes()).hexdigest() for relative in required}
        self.assertEqual(before,after)
        self.assertTrue(result['runtime_service_pin_matches'])
        self.assertEqual(set(result['verified_files']),set(required))
        self.assertIn("self.resolve()==work/'READY.json'",worker_wrapper)
        self.assertIn('temporary.replace(self)',worker_wrapper)
        self.assertIn("Path(args[4]).name=='SERVICE_C71.py'",measure_wrapper)

    def test_runtime_wrapper_fails_closed_if_materialized_source_is_not_pinned(self):
        with tempfile.TemporaryDirectory() as td:
            tree=Path(td)
            self._materialize_required_sources(tree)
            target=tree/'KOD/SERVICE_C71.py'
            target.write_bytes(target.read_bytes()+b'\n')
            before=target.read_bytes()
            with self.assertRaisesRegex(ValueError,'pinned profile'):
                r006_ready.verify_r006_runtime_sources(ROOT,tree)
            self.assertEqual(target.read_bytes(),before)

    def test_diagnostic_log_redacts_common_credentials_without_truncating_context(self):
        raw='''profile=gtfs\nAuthorization: Bearer abc.def.ghi\n{"token":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890","password":"swordfish"}\n-----BEGIN PRIVATE KEY-----\nsecret-material\n-----END PRIVATE KEY-----\nend-of-log\n'''
        clean=sanitize_log_text(raw)
        for secret in ('abc.def.ghi','ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890','swordfish','secret-material'):
            self.assertNotIn(secret,clean)
        self.assertIn('profile=gtfs',clean)
        self.assertIn('end-of-log',clean)

    def test_failed_profile_preserves_complete_sanitized_diagnostic_log(self):
        raw='begin-of-log\n'+('diagnostic context\n'*120)+'Authorization: Bearer abc.def.ghi\nend-of-log\n'
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);work=root/'results';diagnostics=root/'diagnostics'
            work.mkdir();diagnostics.mkdir()
            def failing_process(command,*,cwd,stdout,stderr,env):
                stdout.write(raw.encode('utf-8'))
                return SimpleNamespace(returncode=1)
            terminal=io.StringIO()
            with patch.object(suite.subprocess,'run',side_effect=failing_process),redirect_stdout(terminal):
                result=suite.run('unit',work,diagnostics)
            saved=(diagnostics/'unit.log').read_text()
        self.assertEqual(result['exit'],1)
        self.assertEqual(saved,sanitize_log_text(raw))
        self.assertIn('begin-of-log',saved)
        self.assertIn('end-of-log',saved)
        self.assertNotIn('abc.def.ghi',saved)
        self.assertNotIn('abc.def.ghi',terminal.getvalue())


if __name__=='__main__':
    unittest.main()
