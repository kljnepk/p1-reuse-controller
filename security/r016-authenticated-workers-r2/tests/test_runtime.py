"""Isolated integration gate for the assembled R016 authenticated-workers variant."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(os.environ["R016_AUTH_R2_ROOT"]).resolve()
if not (ROOT / "r016/KOD/SERVICE_R014.py").is_file():
    raise RuntimeError("R016_AUTH_R2_ROOT is not an assembled revision-2 tree")
sys.path[:0] = [str(ROOT / "r016/KLASY_R014"), str(ROOT / "r016/KOD")]

from gates_r014 import shared


class AuthenticatedWorkerIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sandbox = tempfile.TemporaryDirectory(prefix="p1-r016-auth-r2-")
        cls.evidence = shared(Path(cls.sandbox.name))

    @classmethod
    def tearDownClass(cls):
        cls.sandbox.cleanup()

    def test_unauthorized_requests_leave_no_state(self):
        self.assertTrue(self.evidence["unsigned_origin_commit_rejected"])
        self.assertTrue(self.evidence["forged_dispatch_rejected"])
        self.assertEqual(self.evidence["extra_origins_and_effects_on_refusal"], [0, 0])

    def test_nonce_replay_is_rejected(self):
        self.assertTrue(self.evidence["nonce_replay_rejected"])

    def test_authenticated_operations_and_retries(self):
        self.assertTrue(self.evidence["authenticated_origin_commit"])
        self.assertTrue(self.evidence["idempotent_retry"])
        self.assertEqual(self.evidence["duplicate_deliveries"], 0)

    def test_durable_dispatch_recovers_after_restart(self):
        self.assertTrue(self.evidence["durable_dispatch_recovered"])
        self.assertEqual(self.evidence["stale_attempts_without_effect"], 1)

    def test_existing_r016_flow_remains_compatible(self):
        self.assertTrue(self.evidence["conflicting_id_refused"])
        self.assertTrue(self.evidence["interrupted_publication"])
        self.assertTrue(self.evidence["shared_generation_checked_in_both_classes"])
        self.assertTrue(self.evidence["missing_history_refused"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AuthenticatedWorkerIntegration)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"testsRun": result.testsRun, "failures": len(result.failures),
                      "errors": len(result.errors), "successful": result.wasSuccessful()}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
