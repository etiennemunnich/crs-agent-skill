import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL = REPO_ROOT / "src" / "waf-rule-management"
sys.path.insert(0, str(SKILL / "scripts"))

import waf_probe as wp  # noqa: E402

V3_LINE = json.dumps({"transaction": {
    "request": {"headers": {"Host": "localhost", "X-WAF-Probe": "exploit"}},
    "messages": [{"details": {"ruleId": "100900"}}, {"details": {"ruleId": "949110"}}],
    "producer": {"modsecurity": "ModSecurity v3.0.19 (Linux)", "connector": "ModSecurity-nginx v1.0.5",
                 "components": ["OWASP_CRS/4.32.0\""]}}})
V2_LINE = json.dumps({"transaction": {}, "request": {"headers": {"X-WAF-Probe": "benign"}},
                      "audit_data": {"messages": ['Warning. [id "920350"] [msg "x"]', 'Access denied [id "100900"]']}})


class Obj:
    """A caller's request object with as_dict(), as cve-rule-triage passes."""

    def as_dict(self):
        return {"name": "o", "method": "POST", "uri": "/x", "headers": {"Host": "h", "Content-Type": "text/plain"},
                "body": "a=1"}


class RequestTest(unittest.TestCase):
    def test_as_request_defaults_and_objects(self):
        self.assertEqual(wp.as_request({"name": "a"}),
                         {"name": "a", "method": "GET", "uri": "/", "headers": {}, "body": ""})
        r = wp.as_request(Obj())
        self.assertEqual(r["headers"], {"Content-Type": "text/plain"})  # Host is the sender's
        with self.assertRaises(ValueError):
            wp.as_request({"name": "a", "expect": "maybe"})

    def test_wire_headers_add_body_headers_once(self):
        self.assertEqual(wp.wire_headers({"headers": {}, "body": "a=1"}),
                         {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "3"})
        self.assertEqual(wp.wire_headers({"headers": {"content-type": "text/xml"}, "body": "<x/>"}),
                         {"content-type": "text/xml", "Content-Length": "4"})
        self.assertEqual(wp.wire_headers({"headers": {}, "body": ""}), {})

    def test_raw_request_layout(self):
        raw = wp.raw_request(wp.as_request({"name": "n1", "uri": "/?q=1", "headers": {"A": "b"}}))
        self.assertEqual(raw, b"GET /?q=1 HTTP/1.1\r\nConnection: close\r\nHost: localhost\r\n"
                              b"X-WAF-Probe: n1\r\nA: b\r\n\r\n")


class ParseTest(unittest.TestCase):
    def test_fired_ids_both_audit_shapes(self):
        got = wp.fired_ids("\n".join(["noise", V3_LINE, V2_LINE]), [100900])
        self.assertEqual(got["exploit"], {"ours": [100900], "other": [949110]})
        self.assertEqual(got["benign"], {"ours": [100900], "other": [920350]})

    def test_engine_version(self):
        self.assertEqual(wp.engine_version(V3_LINE),
                         "ModSecurity v3.0.19 (Linux) / ModSecurity-nginx v1.0.5 / OWASP_CRS/4.32.0")
        self.assertEqual(wp.engine_version("x ModSecurity for Apache/2.9.17 (http://x) configured.\nmore"),
                         "ModSecurity for Apache/2.9.17 (http://x) configured.")
        self.assertEqual(wp.engine_version("nothing"), "unknown")

    def test_rule_ids_in(self):
        self.assertEqual(wp.rule_ids_in('SecRule A "x" "id:100900,chain"\nSecRule B "y" "id: 7"\n'
                                        "SecAction \"id:'42'\""), [7, 42, 100900])


class ExitAndExpectTest(unittest.TestCase):
    def test_exit_codes(self):
        ok = {"coraza": {"status": "ok", "results": []}}
        self.assertEqual(wp.exit_code(ok), 0)
        self.assertEqual(wp.exit_code({"coraza": {"status": "error: rules failed to load", "load_error": "x"}}), 1)
        self.assertEqual(wp.exit_code({"v3": {"status": "error: engine did not start (rules failed to load?)"}}), 1)
        self.assertEqual(wp.exit_code({"coraza": {"status": "skipped: go toolchain or harness source not available"}}),
                         3)
        bad = {"coraza": {"status": "ok", "results": [{"name": "a", "as_expected": False}]}}
        self.assertEqual(wp.exit_code(bad), 1)

    def test_unknown_engine_and_expectations(self):
        res = wp.probe('SecRule ARGS "x" "id:5,deny"', [{"name": "a", "expect": "match"}], engines=["nope"])
        self.assertTrue(res["nope"]["status"].startswith("error: unknown engine"))

    def test_main_bad_input_exits_3(self):
        d = Path(tempfile.mkdtemp())
        (d / "r.conf").write_text("")
        for body in ('{"not": "a list"}', '[{"name": "a"}, {"name": "a"}]', "not json"):
            (d / "q.json").write_text(body)
            with self.assertRaises(SystemExit) as cm:
                wp.main(["--rules", str(d / "r.conf"), "--requests", str(d / "q.json"), "--engines", "coraza"])
            self.assertEqual(cm.exception.code, 3)
        (d / "q.json").write_text("[]")
        with self.assertRaises(SystemExit) as cm:
            wp.main(["--rules", str(d / "r.conf"), "--requests", str(d / "q.json"), "--image", "nginx=x"])
        self.assertEqual(cm.exception.code, 3)


ENGINES = os.environ.get("WAF_PROBE_ENGINES") == "1"


@unittest.skipUnless(ENGINES and shutil.which("go"), "set WAF_PROBE_ENGINES=1 (needs Go) to build the Coraza harness")
class CorazaTest(unittest.TestCase):
    def test_example_rules_behave_as_expected_on_coraza(self):
        rules = (SKILL / "assets" / "probe" / "example-rules.conf").read_text()
        reqs = json.loads((SKILL / "assets" / "probe" / "example-requests.json").read_text())
        res = wp.probe(rules, reqs, engines=["coraza"], iterations=20)["coraza"]
        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(all(q["as_expected"] for q in res["results"]), res["results"])
        self.assertGreater(res["with_rules_ns_per_request"], 0)

    def test_failed_build_is_an_error_not_a_skip(self):
        d = Path(tempfile.mkdtemp())
        for name in ("go.mod", "go.sum"):
            (d / name).write_text((wp.HARNESS_SRC / name).read_text())
        (d / "main.go").write_text("package main\nfunc main() { undefined() }\n")
        old = wp.HARNESS_SRC
        try:
            wp.HARNESS_SRC = d
            res = wp.coraza("", [{"name": "a"}], cache=d / "cache", iterations=1)
        finally:
            wp.HARNESS_SRC = old
        self.assertTrue(res["status"].startswith("error: go build of the Coraza harness failed"), res)

    def test_load_error_is_reported(self):
        res = wp.coraza('SecRule ARGS "@rx (" "id:1,deny"', [{"name": "a"}], iterations=10)
        self.assertTrue(res.get("load_error"))
        self.assertEqual(wp.exit_code({"coraza": res}), 1)


@unittest.skipUnless(ENGINES and wp.docker_available(), "set WAF_PROBE_ENGINES=1 (needs Docker) to run ModSecurity")
class ModSecurityTest(unittest.TestCase):
    def test_example_rules_on_both_modsecurity_images(self):
        rules = (SKILL / "assets" / "probe" / "example-rules.conf").read_text()
        reqs = json.loads((SKILL / "assets" / "probe" / "example-requests.json").read_text())
        res = wp.probe(rules, reqs, engines=["modsecurity_v3", "modsecurity_v2"])
        for engine, r in res.items():
            self.assertEqual(r["status"], "ok", (engine, r))
            self.assertTrue(all(q["as_expected"] and q["logged"] for q in r["results"]), (engine, r["results"]))

    def test_rule_that_drops_the_connection_is_not_a_crash(self):
        rule = 'SecRule ARGS:x "@streq bye" "id:100901,phase:1,drop,log,msg:\'drop\'"'
        res = wp.modsec(rule, [{"name": "dropped", "uri": "/?x=bye"}], [100901], wp.DEFAULT_IMAGES["modsecurity_v3"])
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["results"][0]["matched_ids"], [100901])

    def test_duplicate_names_are_refused(self):
        res = wp.modsec("", [{"name": "a"}, {"name": "a"}], [], wp.DEFAULT_IMAGES["modsecurity_v3"])
        self.assertTrue(res["status"].startswith("error: request names must be unique"))


if __name__ == "__main__":
    unittest.main()
