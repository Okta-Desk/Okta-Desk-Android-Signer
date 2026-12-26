"""Exercise CLI parsing without starting a build, key operation or network call."""
import ast
import contextlib
import io
from pathlib import Path
import re
import runpy
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import mobile


class RehearsalPolicy(unittest.TestCase):
    def test_allowed_codes_stop_before_any_rehearsal_action(self):
        class Parsed(Exception):
            pass
        for code in range(13, 22):
            with self.subTest(code=code), patch.object(
                sys, "argv", ["rehearse.py", "unused-checkout", "--version-name", "2.0.9", "--version-code", str(code)]
            ), patch.object(mobile, "version", side_effect=Parsed) as version, patch.object(mobile, "quiet") as quiet:
                with self.assertRaises(Parsed):
                    runpy.run_path(str(ROOT / "tests/rehearse.py"), run_name="__main__")
                version.assert_called_once_with("2.0.9", code)
                quiet.assert_not_called()

    def test_code_22_rejected_before_actions(self):
        with patch.object(sys, "argv", ["rehearse.py", "unused-checkout", "--version-code", "22"]), \
             patch.object(mobile, "version") as version, patch.object(mobile, "quiet") as quiet, \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                runpy.run_path(str(ROOT / "tests/rehearse.py"), run_name="__main__")
            self.assertEqual(result.exception.code, 2)
            version.assert_not_called()
            quiet.assert_not_called()

    def test_workflow_choices_match_cli_and_preserve_default(self):
        workflow = (ROOT / ".github/workflows/rehearse.yml").read_text()
        choices = ast.literal_eval(re.search(r"options: (\[[^\n]+\])", workflow)[1])
        self.assertEqual(choices, [str(code) for code in range(13, 22)])
        self.assertIn("OKTA_REHEARSAL_VERSION_CODE: ${{ inputs.version_code || 13 }}", workflow)
        with patch.object(sys, "argv", ["rehearse.py", "unused-checkout"]), \
             patch.object(mobile, "version", side_effect=RuntimeError("parsed")) as version:
            with self.assertRaisesRegex(RuntimeError, "parsed"):
                runpy.run_path(str(ROOT / "tests/rehearse.py"), run_name="__main__")
            version.assert_called_once_with("2.0.1", 13)
