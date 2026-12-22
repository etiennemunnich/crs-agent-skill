import json
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "src" / "waf-rule-management" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import pl_matrix as pm  # noqa: E402

# Log lines as each engine wrote them in a real run (trimmed).
V2 = ('[Tue Dec 22 22:46:37.097945 2026] [security2:error] [client 172.18.0.1:58458] ModSecurity: Warning. '
      'detected XSS using libinjection. [file "/x/REQUEST-941-APPLICATION-ATTACK-XSS.conf"] [line "102"] '
      '[id "941100"] [msg "XSS Attack Detected via libinjection"] [severity "CRITICAL"] '
      '[tag "attack-xss"] [tag "paranoia-level/1"] [tag "OWASP_CRS"]')
V3 = ('2026/12/22 22:46:24 [info] 572#572: *5 ModSecurity: Warning. detected XSS using libinjection. '
      '[id "941100"] [rev ""] [msg "XSS Attack Detected via libinjection"] [severity "2"] '
      '[tag "attack-xss"] [tag "paranoia-level/1"] [tag "OWASP_CRS"]')
CORAZA = ('2026/12/22 22:46:47.641\tERROR\thttp.handlers.waf\t[client "172.18.0.1"] Coraza: Warning. '
          '[id "941100"] [rev ""] [msg "XSS Attack Detected via libinjection"] [severity "critical"] '
          '[tag "attack-xss"] [tag "paranoia-level/1"]')


def hit(rid, pl, sev):
    return {"id": rid, "pl": pl, "severity": sev, "msg": ""}


class BuildRequestTest(unittest.TestCase):
    def test_query_is_url_encoded(self):
        r = pm.build_request({"id": "a", "payload": "<a b>"})
        self.assertEqual(r["method"], "GET")
        self.assertEqual(r["uri"], "/?q=" + urllib.parse.quote("<a b>", safe=""))

    def test_query_appends_to_existing_query(self):
        r = pm.build_request({"id": "a", "payload": "x", "uri": "/p?z=1", "param": "v"})
        self.assertEqual(r["uri"], "/p?z=1&v=x")

    def test_header_cookie_form_json_raw(self):
        self.assertEqual(pm.build_request({"id": "a", "payload": "x", "in": "header:User-Agent"})["headers"],
                         {"User-Agent": "x"})
        self.assertEqual(pm.build_request({"id": "a", "payload": "<x>", "in": "cookie", "param": "p"})["headers"],
                         {"Cookie": "p=%3Cx%3E"})
        form = pm.build_request({"id": "a", "payload": "a b", "in": "form"})
        self.assertEqual((form["method"], form["body"]), ("POST", "q=a%20b"))
        self.assertEqual(form["headers"]["Content-Type"], "application/x-www-form-urlencoded")
        js = pm.build_request({"id": "a", "payload": "x", "in": "json"})
        self.assertEqual(json.loads(js["body"]), {"q": "x"})
        raw = pm.build_request({"id": "a", "payload": "<r/>", "in": "raw", "headers": {"Content-Type": "text/xml"}})
        self.assertEqual((raw["body"], raw["headers"]["Content-Type"]), ("<r/>", "text/xml"))

    def test_explicit_request_is_kept_as_given(self):
        r = pm.build_request({"id": "a", "method": "PUT", "uri": "/%2e%2e/x", "body": "b"})
        self.assertEqual((r["method"], r["uri"], r["body"]), ("PUT", "/%2e%2e/x", "b"))

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            pm.build_request({"id": "a"})
        with self.assertRaises(ValueError):
            pm.build_request({"id": "a", "payload": "x", "in": "nowhere"})
        with self.assertRaises(ValueError):
            pm.build_request({"id": "a", "payload": "x", "in": "header:"})


class LoadCasesTest(unittest.TestCase):
    def write(self, name, text):
        d = tempfile.mkdtemp()
        p = Path(d) / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_json_list_and_legacy_grp(self):
        p = self.write("c.json", json.dumps([{"id": "a", "grp": "g", "method": "GET", "uri": "/", "headers": {},
                                              "body": ""}]))
        cases = pm.load_cases(p)
        self.assertEqual((cases[0]["id"], cases[0]["group"]), ("a", "g"))

    def test_yaml_dict_with_expectations(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed")
        p = self.write("c.yaml", "cases:\n  - id: a\n    payload: x\n    expect_block_at: 1\n")
        self.assertEqual(pm.load_cases(p)[0]["expect_block_at"], 1)

    def test_example_cases_file_loads(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML not installed")
        path = REPO_ROOT / "src" / "waf-rule-management" / "assets" / "pl-matrix" / "example-cases.yaml"
        self.assertGreaterEqual(len(pm.load_cases(path)), 5)

    def test_rejects_duplicates_missing_ids_and_bad_expectations(self):
        for data in ([{"id": "a", "payload": "x"}, {"id": "a", "payload": "y"}],
                     [{"payload": "x"}],
                     [{"id": "a", "payload": "x", "expect_pass_at": 5}],
                     [{"id": "a", "payload": "x", "expect_pass_at": "one"}],
                     [{"id": "a", "payload": "a\r\nX-Injected: 1", "in": "header:X-Foo"}],
                     [{"id": "a", "payload": "caf\u00e9\u2603", "in": "header:X-Foo"}],
                     [{"id": "a", "uri": "/?q=1 OR 1=1"}],
                     [{"id": "a", "uri": "/caf\u00e9"}],
                     []):
            with self.assertRaises(SystemExit):
                pm.load_cases(self.write("c.json", json.dumps(data)))


class MainErrorsTest(unittest.TestCase):
    def test_bad_input_exits_3(self):
        d = Path(tempfile.mkdtemp())
        (d / "tests").mkdir()
        (d / "tests" / "docker-compose.yml").write_text("services: {}\n")
        for cases in (d / "missing.json", d / "bad.json"):
            if cases.name == "bad.json":
                cases.write_text("{not json")
            with self.assertRaises(SystemExit) as cm:
                pm.main([str(d), "--cases", str(cases)])
            self.assertEqual(cm.exception.code, 3)


class SendTest(unittest.TestCase):
    def test_unsendable_request_returns_none(self):
        self.assertIsNone(pm.send({"method": "GET", "uri": "/", "headers": {"X": "a\r\nb"}, "body": ""},
                                  port=9, timeout=1))


class ParseTest(unittest.TestCase):
    def test_all_three_engine_formats(self):
        for line in (V2, V3, CORAZA):
            self.assertEqual(pm.parse_hits([line]),
                             [{"id": "941100", "pl": 1, "severity": "CRITICAL",
                               "msg": "XSS Attack Detected via libinjection"}])

    def test_only_detection_rules_once_each(self):
        lines = [V2, V2.replace("941100", "949110"), V2.replace("941100", "999999"), V2.replace("941100", "901001")]
        self.assertEqual([h["id"] for h in pm.parse_hits(lines)], ["941100"])

    def test_severity_numbers(self):
        self.assertEqual(pm.severity("4"), "WARNING")
        self.assertEqual(pm.severity("notice"), "NOTICE")

    def test_marker_number_inside_a_hit_is_kept(self):
        hitline = V2.replace("[severity", '[data "Matched Data: 99999999999 found"] [severity')
        lines = ['x [id "999999"] [msg "pl-start-1"]', hitline, 'x [id "999999"] [msg "pl-end-1"]']
        self.assertEqual(pm.between_markers(lines, "pl-start-1", "pl-end-1"), [hitline])

    def test_engine_total(self):
        line = 'ModSecurity: Warning. [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 13)"]'
        self.assertEqual(pm.engine_total(["x", line]), 13)
        self.assertIsNone(pm.engine_total(["x"]))

    def test_engine_scores_from_980170(self):
        line = ('[id "980170"] [msg "Anomaly Scores: (Inbound Scores: blocking=46, detection=46, '
                'per_pl=15-20-3-8, threshold=5) - (Outbound Scores: blocking=0"]')
        sc = pm.engine_scores([line])
        self.assertEqual(sc, {"PL1": 15, "PL2": 35, "PL3": 38, "PL4": 46})
        self.assertEqual(pm.block_from_scores(sc, 5), 1)
        self.assertEqual(pm.block_from_scores({"PL1": 0, "PL2": 3, "PL3": 3, "PL4": 6}, 5), 4)
        self.assertIsNone(pm.engine_scores(["x"]))

    def test_start_marker_transaction_is_excluded(self):
        lines = ['[id "999999"] [msg "pl-start-1"] [unique_id "M1"]', '[id "920300"] [unique_id "M1"]',
                 '[id "941100"] [unique_id "C1"]', '[id "999999"] [msg "pl-end-1"] [unique_id "M2"]']
        self.assertEqual(pm.between_markers(lines, "pl-start-1", "pl-end-1"), ['[id "941100"] [unique_id "C1"]'])

    def test_between_markers(self):
        lines = ['x [id "999999"] [msg "pl-start-1"]', "a", 'x [id "999999"] [msg "pl-end-1"]', "b"]
        self.assertEqual(pm.between_markers(lines, "pl-start-1", "pl-end-1"), ["a"])
        self.assertIsNone(pm.between_markers(lines[:2], "pl-start-1", "pl-end-1"))
        self.assertIsNone(pm.between_markers(lines, "pl-start-2", "pl-end-2"))


class ScoreTest(unittest.TestCase):
    def test_block_pl(self):
        self.assertEqual(pm.block_pl([hit("1", 1, "CRITICAL")], 5), 1)
        # two warnings at PL2 reach 6; one notice at PL1 alone does not
        self.assertEqual(pm.block_pl([hit("1", 1, "NOTICE"), hit("2", 2, "WARNING")], 5), 2)
        self.assertIsNone(pm.block_pl([hit("1", 3, "WARNING")], 5))
        self.assertIsNone(pm.block_pl([hit("1", None, "CRITICAL")], 5))
        self.assertEqual(pm.block_pl([hit("1", 4, "WARNING"), hit("2", 4, "NOTICE")], 5), 4)

    def test_scores_are_cumulative(self):
        self.assertEqual(pm.scores([hit("1", 1, "CRITICAL"), hit("2", 3, "NOTICE")]),
                         {"PL1": 5, "PL2": 5, "PL3": 7, "PL4": 7})


def side(engine_cases, status="ran"):
    return {"label": "x", "commit": "abc", "images": {e: "img" for e in engine_cases},
            "engines": {e: {"status": status, "cases": {cid: {"status": "ok", "hits": [hit(r, 1, "CRITICAL")
                                                                                     for r in rules],
                                                              "block_pl": pl}
                                                       for cid, (pl, rules) in cs.items()}}
                        for e, cs in engine_cases.items()}}


class CompareTest(unittest.TestCase):
    cases = [{"id": "a", "group": "g", "expect_block_at": 1}, {"id": "b", "group": "g", "expect_pass_at": 2}]

    def report(self, branch, base=None):
        engines = list(branch["engines"])
        r = {"branch": branch, "base": base, "base_ref": "main", "threshold": 5}
        r["comparison"] = pm.compare(self.cases, branch, base, engines)
        r["result"] = "x"
        return r

    def test_clean(self):
        r = self.report(side({"e1": {"a": (1, ["934230"]), "b": (None, [])},
                              "e2": {"a": (1, ["934230"]), "b": (4, [])}}))
        self.assertEqual(pm.exit_code(r), 2)  # b: none vs PL4 -> engines differ
        r = self.report(side({"e1": {"a": (1, ["934230"]), "b": (3, [])}}))
        self.assertEqual(pm.exit_code(r), 0)

    def test_expectations(self):
        r = self.report(side({"e1": {"a": (2, []), "b": (1, [])}}))
        flags = r["comparison"]
        self.assertIn("expect_block_at 1 failed", flags["a"]["flags"])
        self.assertIn("expect_pass_at 2 failed", flags["b"]["flags"])
        self.assertEqual(pm.exit_code(r), 1)

    def test_changes_against_base(self):
        r = self.report(side({"e1": {"a": (1, ["934230"]), "b": (None, [])}}),
                        side({"e1": {"a": (4, ["920273"]), "b": (None, [])}}))
        a = r["comparison"]["a"]
        self.assertEqual(a["engines"]["e1"], {"branch": 1, "base": 4, "added": ["934230"], "removed": ["920273"],
                                              "branch_approx": False, "base_approx": False})
        self.assertIn("changed", a["flags"])
        self.assertNotIn("changed", r["comparison"]["b"]["flags"])
        md = pm.markdown(r, self.cases, None)
        self.assertIn("| a | g | PL4 | PL1 | 934230 |", md)
        self.assertIn("+934230, -920273", md)

    def test_incomplete(self):
        r = self.report(side({"e1": {"a": (1, []), "b": (None, [])}}, status="incomplete"))
        self.assertEqual(pm.exit_code(r), 3)
        r = self.report(side({"e1": {"a": (1, []), "b": (None, [])}}),
                        {"label": "base", "commit": None, "images": {},
                         "engines": {"e1": {"status": "not_started", "reason": "no worktree"}}})
        self.assertEqual(pm.exit_code(r), 3)
        self.assertEqual(r["comparison"]["a"]["engines"]["e1"]["base"], "n/a")

    def test_rules_filter_in_markdown(self):
        r = self.report(side({"e1": {"a": (1, ["934230", "941100"]), "b": (None, [])}}))
        md = pm.markdown(r, self.cases, "^934")
        self.assertIn("| 934230 |", md)
        self.assertNotIn("941100", md)


if __name__ == "__main__":
    unittest.main()
