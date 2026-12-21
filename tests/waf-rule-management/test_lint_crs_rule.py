import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "src" / "waf-rule-management" / "scripts" / "lint_crs_rule.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def lint(text_or_path, *extra):
    path = text_or_path
    tmp = None
    if isinstance(text_or_path, str):
        tmp = path = FIXTURES / "_tmp_lint.conf"
        path.write_text(text_or_path)
    try:
        proc = subprocess.run([sys.executable, str(SCRIPT), *extra, str(path)],
                              capture_output=True, text=True, timeout=60)
    finally:
        if tmp:
            tmp.unlink()
    return proc.returncode, json.loads(proc.stdout)["results"][0]["violations"]


SCORE = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"


class LintTests(unittest.TestCase):
    def test_actions_on_separate_lines_are_seen(self):
        # Before: severity on its own line read as missing.
        code, v = lint(FIXTURES / "multiline_rules.conf")
        self.assertEqual(v, [])
        self.assertEqual(code, 0)

    def test_missing_severity_is_still_caught(self):
        code, v = lint('SecRule ARGS "@rx a" \\\n    "id:100400,\\\n    phase:2,\\\n    block,\\\n    %s"\n' % SCORE)
        self.assertEqual(code, 1)
        self.assertEqual([(x["line"], x["rule"]) for x in v], [(1, "severity_required")])

    def test_severity_on_chain_head_covers_the_chain(self):
        code, v = lint('SecRule ARGS "@rx a" "id:100401,phase:2,block,severity:\'ERROR\',chain"\n'
                       '    SecRule ARGS "@rx b" "%s"\n' % SCORE)
        self.assertEqual(v, [])

    def test_threshold_and_blocking_sums_need_no_severity(self):
        code, v = lint('SecAction "id:100402,phase:1,pass,nolog,setvar:\'tx.inbound_anomaly_score_threshold=5\'"\n'
                       'SecAction "id:100403,phase:2,pass,nolog,'
                       'setvar:\'tx.blocking_inbound_anomaly_score=+%{tx.inbound_anomaly_score_pl1}\'"\n')
        self.assertEqual(v, [])

    def test_reserved_id_flagged_by_default_but_not_in_crs_mode(self):
        rule = 'SecRule ARGS "@rx a" "id:934999,phase:2,block,severity:\'CRITICAL\'"\n'
        _, v = lint(rule)
        self.assertEqual([x["rule"] for x in v], ["id_reserved"])
        code, v = lint(rule, "--crs")
        self.assertEqual(v, [])
        self.assertEqual(code, 0)

    def test_crs_mode_flags_ids_outside_crs_range(self):
        _, v = lint('SecRule ARGS "@rx a" "id:100500,phase:2,pass"\n', "--crs")
        self.assertEqual([x["rule"] for x in v], ["id_crs_range"])

    def test_custom_range_is_honoured(self):
        _, v = lint('SecRule ARGS "@rx a" "id:100600,phase:2,pass"\n', "--custom-range", "200000-209999")
        self.assertEqual([x["rule"] for x in v], ["id_custom_range"])

    def test_operator_case(self):
        _, v = lint('SecRule REQUEST_URI "@beginswith /a" "id:100700,phase:1,pass"\n')
        self.assertEqual([x["rule"] for x in v], ["operator_case"])


# From the 921120 work (same bug, found independently).
def violations(rule: str):
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(rule)
    out = subprocess.run(
        [sys.executable, str(SCRIPT), f.name], capture_output=True, text=True, check=False,
    )
    return [v["rule"] for r in json.loads(out.stdout)["results"] for v in r["violations"]]


MULTILINE = (
    'SecRule ARGS "@rx foo" \\\n'
    '    "id:100010,\\\n'
    '    phase:2,\\\n'
    '    block,\\\n'
    "    {severity}"
    "    setvar:'tx.inbound_anomaly_score_pl1=+%{{tx.critical_anomaly_score}}'\"\n"
)


class SeverityRequiredTests921120(unittest.TestCase):
    def test_multiline_rule_with_severity_passes(self):
        # Before the fix the check ran per line, so a CRS-style rule with
        # severity on its own line was still flagged.
        rule = MULTILINE.format(severity="severity:'CRITICAL',\\\n")
        self.assertNotIn("severity_required", violations(rule))

    def test_multiline_rule_without_severity_is_flagged(self):
        self.assertIn("severity_required", violations(MULTILINE.format(severity="")))



@unittest.skipUnless(os.environ.get("CRS_DIR"), "set CRS_DIR to a coreruleset checkout")
class CrsRulesTests(unittest.TestCase):
    def test_crs_mode_is_clean_on_crs(self):
        for path in sorted(Path(os.environ["CRS_DIR"], "rules").glob("*.conf")):
            with self.subTest(path.name):
                _, v = lint(path, "--crs")
                self.assertEqual(v, [])


if __name__ == "__main__":
    unittest.main()
