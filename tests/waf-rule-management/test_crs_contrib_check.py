import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "src" / "waf-rule-management" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import crs_contrib_check  # noqa: E402

LINT_YAML = """env:
  CRS_TOOLCHAIN_VERSION: '2.10.0'
  SECRULES_PARSING_VERSION: '0.4.2'
  CRS_LINTER_VERSION: "1.3.0"
"""
TEST_YML = """env:
  # renovate: datasource=github-releases depName=coreruleset/go-ftw
  GO_FTW_VERSION: '2.7.0'
"""


def fake_crs(root: Path) -> Path:
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "lint.yaml").write_text(LINT_YAML)
    (root / ".github" / "workflows" / "test.yml").write_text(TEST_YML)
    (root / "rules").mkdir()
    (root / "rules" / "REQUEST-999-TEST.conf").write_text('SecAction "id:999999,phase:1,pass,nolog"\n')
    return root


class PinsTests(unittest.TestCase):
    def test_reads_pins_from_crs_workflows(self):
        with tempfile.TemporaryDirectory() as d:
            pins = crs_contrib_check.read_pins(fake_crs(Path(d)))
        self.assertEqual(pins, {"crs-toolchain": "2.10.0", "secrules-parsing": "0.4.2",
                                "crs-linter": "1.3.0", "go-ftw": "2.7.0"})


class MissingToolsTests(unittest.TestCase):
    def test_missing_required_tools_are_skipped_not_passed(self):
        with tempfile.TemporaryDirectory() as d:
            root = fake_crs(Path(d))
            env = dict(os.environ, PATH=str(Path(sys.executable).parent.parent / "no-such-bin"))
            proc = subprocess.run([sys.executable, str(SCRIPTS / "crs_contrib_check.py"), str(root)],
                                  capture_output=True, text=True, timeout=60, env=env)
        report = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(report["result"], "incomplete")
        status = {s["name"]: s["status"] for s in report["steps"]}
        self.assertEqual(status["secrules-parser"], "skipped")
        self.assertEqual(status["crs-linter"], "skipped")
        self.assertIn("0.4.2", report["steps"][0]["reason"])

    def test_not_a_crs_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            proc = subprocess.run([sys.executable, str(SCRIPTS / "crs_contrib_check.py"), d],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no rules", json.loads(proc.stdout)["error"])


class ExitCodeTests(unittest.TestCase):
    def test_exit_codes(self):
        ok = {"status": "passed", "required": True}
        self.assertEqual(crs_contrib_check.exit_code({"steps": [ok]}), 0)
        self.assertEqual(crs_contrib_check.exit_code({"steps": [ok, {"status": "failed", "required": False}]}), 1)
        self.assertEqual(crs_contrib_check.exit_code({"steps": [{"status": "skipped", "required": True}]}), 3)
        self.assertEqual(crs_contrib_check.exit_code({"steps": [ok, {"status": "skipped", "required": False}]}), 0)


if __name__ == "__main__":
    unittest.main()
