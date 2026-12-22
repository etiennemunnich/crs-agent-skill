import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "src" / "waf-rule-management" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import crs_regression as cr  # noqa: E402

COMPOSE = """x-apache-env: &apache-env
  BACKEND: http://backend

services:
  modsec2-apache: &apache
    container_name: modsec2-apache
    image: owasp/modsecurity-crs:apache@sha256:aaa
    user: root

  modsec2-apache-debug:
    <<: *apache
    container_name: modsec2-apache-debug

  modsec3-nginx:
    container_name: modsec3-nginx
    image: owasp/modsecurity-crs:nginx@sha256:bbb

  backend:
    image: ghcr.io/coreruleset/albedo:0.3.0@sha256:ccc
    command: ["--port", "80"]
"""

TEST_YML = """env:
  GO_FTW_VERSION: '2.7.0'
jobs:
  regression:
    strategy:
      matrix:
        include:
          - target: modsec2-apache
            overrides: httpd-overrides.yaml
          - target: modsec3-nginx
            overrides: nginx-overrides.yaml
"""


def fake_crs(root: Path) -> Path:
    (root / "tests").mkdir()
    (root / "tests" / "docker-compose.yml").write_text(COMPOSE)
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "test.yml").write_text(TEST_YML)
    return root


def side(**engines):
    out = {"engines": {}}
    for name, (success, failed) in engines.items():
        out["engines"][name] = {"status": "ran", "success": success, "failed": failed,
                                "ignored": [], "forced_pass": [], "forced_fail": []}
    return out


class ReadCheckoutTests(unittest.TestCase):
    def test_reads_ci_matrix_and_go_ftw_pin(self):
        with tempfile.TemporaryDirectory() as d:
            overrides, pin = cr.read_ci_matrix(fake_crs(Path(d)))
        self.assertEqual(pin, "2.7.0")
        self.assertEqual(overrides, {"modsec2-apache": "httpd-overrides.yaml",
                                     "modsec3-nginx": "nginx-overrides.yaml"})

    def test_compose_images(self):
        self.assertEqual(cr.compose_images(COMPOSE), {
            "modsec2-apache": "owasp/modsecurity-crs:apache@sha256:aaa",
            "modsec2-apache-debug": "owasp/modsecurity-crs:apache@sha256:aaa",
            "modsec3-nginx": "owasp/modsecurity-crs:nginx@sha256:bbb",
            "backend": "ghcr.io/coreruleset/albedo:0.3.0@sha256:ccc",
        })

    def test_write_compose_swaps_only_the_named_service(self):
        with tempfile.TemporaryDirectory() as d:
            root = fake_crs(Path(d))
            path, images = cr.write_compose(root, {"backend": "local/albedo:0.3.0"})
            text = path.read_text()
        self.assertIn("image: local/albedo:0.3.0\n", text)
        self.assertIn("image: owasp/modsecurity-crs:nginx@sha256:bbb\n", text)
        self.assertEqual(images["backend"], "local/albedo:0.3.0")
        self.assertEqual(path.name, cr.GENERATED_COMPOSE)

    def test_write_compose_swaps_a_merged_debug_service_alone(self):
        with tempfile.TemporaryDirectory() as d:
            root = fake_crs(Path(d))
            path, images = cr.write_compose(root, {"modsec2-apache-debug": "local/apache:dbg"})
        self.assertEqual(images["modsec2-apache-debug"], "local/apache:dbg")
        self.assertEqual(images["modsec2-apache"], "owasp/modsecurity-crs:apache@sha256:aaa")

    def test_write_compose_rejects_unknown_service(self):
        with tempfile.TemporaryDirectory() as d:
            root = fake_crs(Path(d))
            with self.assertRaises(SystemExit):
                cr.write_compose(root, {"no-such": "x"})


class CompareTests(unittest.TestCase):
    def test_branch_vs_base(self):
        base = side(e=(["a-1", "a-2", "b-1"], ["c-1"]))
        branch = side(e=(["a-1", "c-1", "n-1"], ["a-2", "n-2"]))
        row = cr.compare(branch, base)["e"]
        self.assertEqual(row["regressions"], ["a-2"])
        self.assertEqual(row["new_failing"], ["n-2"])
        self.assertEqual(row["fixed"], ["c-1"])
        self.assertEqual(row["new_passing"], ["n-1"])
        self.assertEqual(row["removed"], ["b-1"])
        self.assertEqual(row["both_failing"], [])
        self.assertEqual(cr.exit_code({"e": row}, True), 1)

    def test_failure_of_a_test_the_base_ignored_still_fails(self):
        base = {"engines": {"e": {"status": "ran", "success": [], "failed": [], "ignored": ["1-1"],
                                  "forced_pass": [], "forced_fail": []}}}
        row = cr.compare(side(e=([], ["1-1"])), base)["e"]
        self.assertEqual(row["other_failing"], ["1-1"])
        self.assertEqual(cr.exit_code({"e": row}, True), 1)

    def test_timeout_is_returned_not_raised(self):
        res = cr.run([sys.executable, "-c", "import time; time.sleep(5)"], Path("."), timeout=1)
        self.assertEqual(res.returncode, 124)

    def test_failing_on_both_is_investigate_not_pass(self):
        row = cr.compare(side(e=(["a-1"], ["x-1"])), side(e=(["a-1"], ["x-1"])))["e"]
        self.assertEqual(row["both_failing"], ["x-1"])
        self.assertEqual(cr.exit_code({"e": row}, True), 2)

    def test_clean(self):
        row = cr.compare(side(e=(["a-1", "n-1"], [])), side(e=(["a-1"], [])))["e"]
        self.assertEqual(cr.exit_code({"e": row}, True), 0)

    def test_single_run(self):
        comp = cr.compare(side(e=(["a-1"], ["x-1"])), None)
        self.assertEqual(comp["e"]["failing"], ["x-1"])
        self.assertEqual(cr.exit_code(comp, False), 1)

    def test_engine_not_started_is_incomplete(self):
        branch = {"engines": {"e": {"status": "not_started", "reason": "image pull failed"}}}
        comp = cr.compare(branch, None)
        self.assertEqual(cr.exit_code(comp, False), 3)
        report = {"crs_dir": "/x", "branch": {"commit": "abc", "images": {"e": "img"}, "engines": branch["engines"]},
                  "comparison": comp, "go_ftw_pin": "2.7.0", "result": "incomplete"}
        self.assertIn("image pull failed", cr.markdown(report))

    def test_engine_versions_from_logs(self):
        logs = "nginx: ModSecurity-nginx v1.0.4 (rules loaded ...)\nlibmodsecurity3 version 3.0.16\n"
        self.assertEqual(cr.engine_versions(logs), ["libmodsecurity3 version 3.0.16", "ModSecurity-nginx v1.0.4"])
        apache = ("[security2:notice] ModSecurity for Apache/2.9.12 (http://www.modsecurity.org/) configured.\n"
                  "AH00489: Apache/2.4.66 (Unix) OpenSSL/3.5.5 configured\n")
        self.assertEqual(cr.engine_versions(apache), ["ModSecurity for Apache/2.9.12", "Apache/2.4.66"])
        caddy = "dep\tgithub.com/corazawaf/coraza/v3\tv3.8.2\th1:x=\n"
        self.assertEqual(cr.engine_versions(caddy), ["github.com/corazawaf/coraza/v3 v3.8.2"])

    def test_test_ids_sort_naturally(self):
        self.assertEqual(cr.ordered(["934100-10", "934100-2", "920100-1"]), ["920100-1", "934100-2", "934100-10"])


if __name__ == "__main__":
    unittest.main()
