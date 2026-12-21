import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "src" / "waf-rule-management" / "scripts" / "validate_rule.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def validate(path, *extra):
    """Built-in checks only, so results do not depend on tools on PATH."""
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--no-crslang", "--no-legacy", "--no-secrules-parser", *extra, str(path)],
        capture_output=True, text=True, timeout=60,
    )
    return proc.returncode, json.loads(proc.stdout)["results"][0]


class BuiltinValidatorTests(unittest.TestCase):
    def test_multiline_crs_style_rules_are_valid(self):
        # Before: every continued rule was an error, because the joined line kept
        # the backslash and quoted patterns could not contain quotes.
        code, r = validate(FIXTURES / "multiline_rules.conf")
        self.assertEqual(r["errors"], [])
        self.assertEqual(r["warnings"], [], "chain links must not be asked for an id")
        self.assertEqual(code, 0)
        self.assertEqual(r["validator"], "builtin")

    def test_broken_rules_are_reported_at_their_first_line(self):
        # Checked against ModSecurity v3.0.16 (nginx) and v2 (Apache) in CRS CI's
        # pinned images: lines 8 and 12 fail to load; line 3 loads (an unclosed
        # final quote is accepted), so it is a warning, not an error.
        code, r = validate(FIXTURES / "broken_rules.conf")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(e["line"] for e in r["errors"]), [8, 12])
        msgs = " | ".join(e["message"] for e in r["errors"])
        self.assertIn("4 arguments", msgs)
        self.assertIn("chain", msgs)
        self.assertEqual([(w["line"], "unterminated" in w["message"]) for w in r["warnings"]], [(3, True)])

    def test_id_on_chain_link_is_an_error(self):
        path = FIXTURES / "_tmp_chain_id.conf"
        path.write_text('SecRule ARGS "@rx a" "id:100300,phase:2,deny,chain"\n'
                        'SecRule ARGS "@rx b" "id:100301"\n')
        try:
            code, r = validate(path)
        finally:
            path.unlink()
        self.assertEqual(code, 1)
        self.assertEqual([e["line"] for e in r["errors"]], [2])

    def test_missing_id_on_head_is_a_warning(self):
        path = FIXTURES / "_tmp_no_id.conf"
        path.write_text('SecRule ARGS "@rx a" \\\n    "phase:2,\\\n    deny"\n')
        try:
            code, r = validate(path)
        finally:
            path.unlink()
        self.assertEqual(code, 0)
        self.assertEqual([(w["line"], "id:" in w["message"]) for w in r["warnings"]], [(1, True)])


@unittest.skipUnless(os.environ.get("CRS_DIR"), "set CRS_DIR to a coreruleset checkout")
class CrsRulesTests(unittest.TestCase):
    def test_every_crs_rule_file_is_valid(self):
        rules = sorted(Path(os.environ["CRS_DIR"], "rules").glob("*.conf"))
        self.assertTrue(rules)
        for path in rules:
            with self.subTest(path.name):
                _, r = validate(path)
                self.assertEqual(r["errors"], [])
                self.assertEqual(r["warnings"], [])


if __name__ == "__main__":
    unittest.main()
