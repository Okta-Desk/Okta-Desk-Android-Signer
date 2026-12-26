"""Test the closed fixture registration with synthetic modules, without a server."""

import hashlib
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


REHEARSE = runpy.run_path(str(Path(__file__).with_name("rehearse.py")))
REGISTER = REHEARSE["register_mobile21_fixture_module"]
SOURCE = "130443e8676251df2efd7fda16ada1bc4d2b463b"
PIN = "6d299168e7e8ee76f7968bf5db88bc697ecec763113c7888519defee586aea87"


class RehearsalFixture(unittest.TestCase):
    def test_exact_source_registers_verified_client_module(self):
        content = b"export const synthetic = true;\n"
        with tempfile.TemporaryDirectory() as tmp:
            client = Path(tmp)
            module = client / "read-recovery.js"
            module.write_bytes(content)
            existing = {"/api.js": client / "api.js"}
            fixture = SimpleNamespace(CLIENT=client, MODULES=existing)
            self.assertEqual(REGISTER.__globals__["READ_RECOVERY_SHA256"], PIN)
            with patch.dict(REGISTER.__globals__, READ_RECOVERY_SHA256=hashlib.sha256(content).hexdigest()):
                self.assertTrue(REGISTER(fixture, 21, SOURCE))
            self.assertIs(fixture.MODULES, existing)
            self.assertEqual(existing, {"/api.js": client / "api.js", "/read-recovery.js": module})

    def test_other_versions_and_revisions_leave_fixture_untouched(self):
        for code, source in ((12, SOURCE), (20, SOURCE), (22, SOURCE), (21, "0" * 40)):
            with self.subTest(code=code, source=source):
                # No CLIENT: unrelated inputs must not even inspect a source file.
                fixture = SimpleNamespace(MODULES={"/api.js": "unchanged"})
                self.assertFalse(REGISTER(fixture, code, source))
                self.assertEqual(fixture.MODULES, {"/api.js": "unchanged"})

    def test_wrong_file_refuses_before_changing_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = Path(tmp)
            (client / "read-recovery.js").write_bytes(b"incorrect synthetic module")
            fixture = SimpleNamespace(CLIENT=client, MODULES={"/api.js": "unchanged"})
            with self.assertRaisesRegex(ValueError, "Pinned read-recovery.js differs"):
                REGISTER(fixture, 21, SOURCE)
            self.assertEqual(fixture.MODULES, {"/api.js": "unchanged"})

    def test_missing_file_refuses_before_changing_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = SimpleNamespace(CLIENT=Path(tmp), MODULES={})
            with self.assertRaises(FileNotFoundError):
                REGISTER(fixture, 21, SOURCE)
            self.assertEqual(fixture.MODULES, {})
