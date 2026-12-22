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


def validate_text(text, *extra):
    path = FIXTURES / "_tmp_case.conf"
    path.write_text(text)
    try:
        return validate(path, *extra)
    finally:
        path.unlink()


class EngineParityTests(unittest.TestCase):
    """Cases checked by loading them into CRS CI's pinned images
    (owasp/modsecurity-crs:nginx with libmodsecurity 3.0.16, :apache with v2)."""

    def test_space_after_backslash_is_not_a_continuation(self):
        # v2: "Unknown action: \"; v3: "Expecting an action". Both refuse to load.
        code, r = validate_text('SecRule ARGS "@rx x" \\  \n    "id:100601,phase:2,deny"\n')
        self.assertEqual(code, 1)
        self.assertEqual([e["line"] for e in r["errors"]], [1, 2])

    def test_chain_across_secmarker_loads(self):
        # v2 and v3 both load this, so it is not an error.
        code, r = validate_text('SecRule ARGS "@rx a" "id:100603,phase:2,deny,chain"\n'
                                'SecMarker FOO\n'
                                'SecRule ARGS "@rx b" "t:none"\n')
        self.assertEqual((code, r["errors"]), (0, []))

    def test_update_target_with_replacement_warns(self):
        # v2 loads it; v3 refuses ("Invalid input").
        code, r = validate_text('SecRuleUpdateTargetById 942100 "!ARGS:foo" "ARGS:bar"\n')
        self.assertEqual(code, 0)
        self.assertIn("v3 rejects", r["warnings"][0]["message"])

    def test_update_target_id_list_is_valid(self):
        code, r = validate_text('SecRuleUpdateTargetById 942100,942110 "!ARGS:foo"\n')
        self.assertEqual((code, r["errors"], r["warnings"]), (0, [], []))

    def test_comment_ending_in_backslash_warns(self):
        # v2 (Apache) comments out the next line too; v3 does not.
        code, r = validate_text('# disabled \\\nSecRule ARGS "@rx x" "id:100602,phase:2,deny"\n')
        self.assertEqual(code, 0)
        self.assertEqual([w["line"] for w in r["warnings"]], [1])


class SecrulesParserTests(unittest.TestCase):
    """secrules-parser only knows CRS rule directives: its failure must not fail a config file."""

    def test_config_directives_rejected_by_secrules_parser_stay_valid(self):
        bindir = FIXTURES / "_tmp_bin"
        bindir.mkdir(exist_ok=True)
        fake = bindir / "secrules-parser"
        fake.write_text("#!/bin/sh\necho 'Syntax invalid: Syntax error in line 1'\nexit 1\n")
        fake.chmod(0o755)
        path = FIXTURES / "_tmp_config.conf"
        path.write_text('SecRuleEngine On\nSecRule ARGS "@rx a" "id:100604,phase:2,deny"\n')
        try:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--no-crslang", "--no-legacy", str(path)],
                capture_output=True, text=True, timeout=60,
                env=dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", "")),
            )
        finally:
            path.unlink()
            fake.unlink()
            bindir.rmdir()
        r = json.loads(proc.stdout)["results"][0]
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(r["validator"], "builtin")
        self.assertIn("secrules-parser", r["warnings"][0]["message"])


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
