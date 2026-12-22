#!/usr/bin/env python3
"""
Run CRS's full regression suite on each engine CRS CI tests, and compare a
branch with its base, so you can show a change introduces no regressions.

It uses the CRS checkout's own tests/docker-compose.yml (digest-pinned images
for ModSecurity v2 on Apache, libmodsecurity v3 on nginx and Coraza on Caddy,
plus the albedo backend) and the go-ftw version and override files CRS CI uses,
read from the checkout's .github/workflows/test.yml.

  crs_regression.py ~/coreruleset                       # branch only
  crs_regression.py ~/coreruleset --base origin/main    # branch vs base
  crs_regression.py ~/coreruleset --base main --include '^9342'
  crs_regression.py ~/coreruleset --image backend=local/albedo:0.3.0-go1.23.4 \\
      --image coraza-caddy=local/coraza-caddy:2.7.1-caddy2.11.9

--image swaps a service's image, for example local stand-ins built with
build_local_engine_images.sh when ghcr.io cannot be pulled. The report lists
every image used, so say so when you share results.

The base is checked out as a temporary git worktree (git worktree add), and
removed afterwards (git worktree remove). Nothing in the checkout is changed
except tests/logs/ and a generated compose file that is deleted at the end.

Per engine the report lists, branch against base:
  regressions   pass on base, fail on the branch
  new_failing   tests only on the branch that fail
  other_failing fail on the branch, ignored or forced on base (e.g. an overrides file changed)
  both_failing  fail on base and branch: investigate, they are not "fine"
  fixed         fail on base, pass on the branch
  new_passing   tests only on the branch that pass

Exit code: 0 nothing fails on the branch; 1 regressions, new failing tests or
(without --base) any failing test; 2 only tests that also fail on base;
3 an engine could not be started or go-ftw is missing.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DEFAULT_ENGINES = ["modsec2-apache", "modsec3-nginx", "coraza-caddy"]
# Used only if the checkout's test.yml has no matrix to read.
FALLBACK_OVERRIDES = {
    "modsec2-apache": "httpd-overrides.yaml",
    "modsec3-nginx": "nginx-overrides.yaml",
    "coraza-caddy": "coraza-overrides.yaml",
}
GENERATED_COMPOSE = "docker-compose.crs-regression.yml"
VERSION_PATTERNS = [
    re.compile(r"libmodsecurity3 version (\S+)"),
    re.compile(r"ModSecurity for Apache/(\S+)"),
    re.compile(r"ModSecurity-nginx (v\S+)"),
    re.compile(r"Apache/\d[\d.]*(?= \((?:Unix|Win))"),
    re.compile(r"github.com/corazawaf/coraza/v3\s+(v\S+)"),
    re.compile(r"github.com/corazawaf/coraza-caddy/v2\s+(v\S+)"),
    re.compile(r"github.com/caddyserver/caddy/v2\s+(v\S+)"),
]


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run CRS's regression suite on ModSecurity v2, v3 and Coraza with CRS CI's pinned "
                    "images, and compare a branch with its base. Outputs JSON and Markdown reports."
    )
    parser.add_argument("crs_dir", type=Path, help="CRS checkout with your change (the branch)")
    parser.add_argument("--base", help="Git ref to compare against (e.g. origin/main); omit for a single run")
    parser.add_argument("--engines", default=",".join(DEFAULT_ENGINES),
                        help="Comma-separated compose services (default: %(default)s)")
    parser.add_argument("--include", help="go-ftw --include regex, e.g. '^9342' (default: whole suite)")
    parser.add_argument("--image", action="append", default=[], metavar="SERVICE=IMAGE",
                        help="Use IMAGE for a compose service (repeatable), e.g. backend=local/albedo:0.3.0")
    parser.add_argument("--go-ftw", dest="go_ftw", help="Path to go-ftw (default: go-ftw or ftw on PATH)")
    parser.add_argument("--out", type=Path, help="Report directory (default: ./crs-regression/<UTC time>)")
    parser.add_argument("--startup-timeout", type=int, default=90,
                        help="Seconds to wait for an engine to answer on port 80 (default: %(default)s)")
    parser.add_argument("--output", "-o", choices=["json", "text"], default="text",
                        help="What to print to stdout (default: text summary)")
    return parser.parse_args()


# ── Reading the checkout ────────────────────────────────────────────────────

def read_ci_matrix(crs_dir: Path) -> Tuple[Dict[str, str], Optional[str]]:
    """Return ({target: overrides file}, go-ftw pin) from .github/workflows/test.yml."""
    overrides: Dict[str, str] = {}
    pin = None
    for name in ("test.yml", "test.yaml"):
        path = crs_dir / ".github" / "workflows" / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^\s*GO_FTW_VERSION:\s*['\"]?([0-9][^'\"\s]*)", text, re.MULTILINE)
        if m:
            pin = m.group(1)
        for target, ov in re.findall(r"-\s*target:\s*([\w.-]+)\s*\n\s*overrides:\s*([\w.-]+)", text):
            overrides[target] = ov
        break
    return overrides, pin


def _services(compose_text: str) -> Dict[str, Dict[str, Optional[str]]]:
    """Per service: its image line (if any), the anchor it defines and the anchor it merges."""
    services: Dict[str, Dict[str, Optional[str]]] = {}
    service = None
    in_services = False
    for line in compose_text.splitlines():
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if in_services and re.match(r"^\S", line):
            in_services = False
        if not in_services:
            continue
        m = re.match(r"^  ([\w.-]+):\s*(?:&([\w.-]+))?\s*$", line)
        if m:
            service = m.group(1)
            services[service] = {"image": None, "anchor": m.group(2), "merge": None}
            continue
        if not service:
            continue
        m = re.match(r"^\s{4}image:\s*(\S+)", line)
        if m:
            services[service]["image"] = m.group(1)
        m = re.match(r"^\s{4}<<:\s*\*([\w.-]+)", line)
        if m:
            services[service]["merge"] = m.group(1)
    return services


def compose_images(compose_text: str) -> Dict[str, str]:
    """Map compose service name -> image, following `<<: *anchor` merges (e.g. *-debug services)."""
    services = _services(compose_text)
    by_anchor = {v["anchor"]: k for k, v in services.items() if v["anchor"]}
    images: Dict[str, str] = {}
    for name in services:
        seen = set()
        cur: Optional[str] = name
        while cur and cur not in seen:
            seen.add(cur)
            if services[cur]["image"]:
                images[name] = services[cur]["image"]  # type: ignore[assignment]
                break
            cur = by_anchor.get(services[cur]["merge"] or "")
    return images


def write_compose(crs_dir: Path, image_overrides: Dict[str, str]) -> Tuple[Path, Dict[str, str]]:
    """Copy tests/docker-compose.yml with image swaps; return (path, images used).

    A service that inherits its image through a merge (e.g. modsec2-apache-debug)
    gets an image line of its own, so the swap applies to it alone.
    """
    src = crs_dir / "tests" / "docker-compose.yml"
    text = src.read_text(encoding="utf-8")
    images = compose_images(text)
    unknown = [s for s in image_overrides if s not in images]
    if unknown:
        raise SystemExit("Error: --image for unknown service(s): %s (known: %s)"
                         % (", ".join(unknown), ", ".join(sorted(images))))
    services = _services(text)
    out_lines: List[str] = []
    service = None
    in_services = False
    for line in text.splitlines(keepends=True):
        if re.match(r"^services:\s*$", line):
            in_services = True
            out_lines.append(line)
            continue
        if in_services and re.match(r"^\S", line):
            in_services = False
        m = re.match(r"^  ([\w.-]+):", line) if in_services else None
        if m:
            service = m.group(1)
            out_lines.append(line)
            if service in image_overrides and not services[service]["image"]:
                out_lines.append("    image: %s\n" % image_overrides[service])
            continue
        if in_services and service in image_overrides and re.match(r"^\s{4}image:\s*\S+", line):
            line = re.sub(r"(image:\s*)\S+", lambda mm: mm.group(1) + image_overrides[service], line)
        out_lines.append(line)
    out = crs_dir / "tests" / GENERATED_COMPOSE
    out.write_text("".join(out_lines), encoding="utf-8")
    images = compose_images("".join(out_lines))
    return out, images


def go_ftw_version(exe: str) -> Optional[str]:
    go = shutil.which("go")
    if not go:
        return None
    try:
        out = subprocess.run([go, "version", "-m", exe], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"^\s*mod\s+github.com/coreruleset/go-ftw/v2\s+v?(\S+)", out, re.MULTILINE)
    return m.group(1) if m else None


# ── Running one side ────────────────────────────────────────────────────────

def run(cmd: List[str], cwd: Path, timeout: int = 600) -> subprocess.CompletedProcess:
    """Run a command; a timeout comes back as returncode 124 instead of an exception."""
    try:
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return subprocess.CompletedProcess(cmd, 124, out, "timed out after %ds: %s" % (timeout, " ".join(cmd)))


def wait_ready(seconds: int) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            urllib.request.urlopen("http://localhost:80/", timeout=3)
            return True
        except urllib.error.HTTPError:
            return True  # the engine answered, even with an error status
        except (urllib.error.URLError, OSError):
            time.sleep(2)
    return False


def engine_versions(logs: str) -> List[str]:
    found = []
    for pat in VERSION_PATTERNS:
        m = pat.search(logs)
        if m:
            found.append(re.sub(r"\s+", " ", m.group(0)))
    return found


def collect_versions(crs_dir: Path, engine: str) -> List[str]:
    """Engine versions from the container's logs, its error log and, for Caddy, build-info."""
    text = ""
    logs = run(["docker", "logs", engine], crs_dir)
    text += logs.stdout + logs.stderr
    err = crs_dir / "tests" / "logs" / engine / "error.log"
    if err.exists():
        with err.open(encoding="utf-8", errors="replace") as fh:
            text += "".join(fh.readline() for _ in range(300))
    info = run(["docker", "exec", engine, "caddy", "build-info"], crs_dir)
    if info.returncode == 0:
        text += info.stdout
    return engine_versions(text)


def run_engine(crs_dir: Path, compose: Path, project: str, engine: str, overrides_file: str,
               go_ftw: str, include: Optional[str], startup_timeout: int) -> Dict:
    result: Dict = {"engine": engine}
    log_dir = crs_dir / "tests" / "logs" / engine
    log_dir.mkdir(parents=True, exist_ok=True)
    log_dir.chmod(0o777)
    (log_dir / "error.log").write_text("")
    dc = ["docker", "compose", "-p", project, "-f", str(compose)]
    run(dc + ["down", "-t", "2"], crs_dir)
    try:
        up = run(dc + ["up", "-d", engine], crs_dir, timeout=900)
        if up.returncode != 0:
            result.update(status="not_started", reason=(up.stderr or up.stdout).strip()[-1500:])
            return result
        ready = wait_ready(startup_timeout)
        state = run(["docker", "inspect", "-f", "{{.State.Running}}", engine], crs_dir).stdout.strip()
        logs = run(["docker", "logs", engine], crs_dir)
        if not ready or state != "true":
            result.update(status="not_started",
                          reason="engine did not answer on port 80; last log lines:\n"
                                 + "\n".join((logs.stdout + logs.stderr).splitlines()[-15:]))
            return result
        tests_dir = "tests/regression/tests"
        check = run([go_ftw, "check", "-d", tests_dir], crs_dir)
        if check.returncode != 0:
            result.update(status="not_started", reason="go-ftw check failed:\n" + (check.stdout + check.stderr)[-1500:])
            return result
        cmd = [go_ftw, "run", "-d", tests_dir, "--log-file", "tests/logs/%s/error.log" % engine,
               "--overrides", "tests/regression/%s" % overrides_file, "-o", "json"]
        if include:
            cmd += ["-i", include]
        started = time.time()
        ftw = run(cmd, crs_dir, timeout=7200)
        result["seconds"] = round(time.time() - started, 1)
        result["engine_versions"] = collect_versions(crs_dir, engine)
        try:
            data = json.loads(ftw.stdout)
        except ValueError:
            result.update(status="not_started", reason="go-ftw gave no JSON:\n" + (ftw.stdout + ftw.stderr)[-1500:])
            return result
        result.update(
            status="ran",
            success=sorted(data.get("success") or []),
            failed=sorted(data.get("failed") or []),
            ignored=sorted(data.get("ignored") or []),
            forced_pass=sorted(data.get("forced-pass") or []),
            forced_fail=sorted(data.get("forced-fail") or []),
            skipped_count=len(data.get("skipped") or []),
            triggered_rules={k: v for k, v in (data.get("triggered-rules") or {}).items()
                             if k in set(data.get("failed") or [])},
        )
        return result
    finally:
        run(dc + ["down", "-t", "2"], crs_dir)


def run_side(crs_dir: Path, label: str, engines: List[str], overrides: Dict[str, str], image_overrides: Dict[str, str],
             go_ftw: str, include: Optional[str], startup_timeout: int) -> Dict:
    compose, images = write_compose(crs_dir, image_overrides)
    head = run(["git", "rev-parse", "HEAD"], crs_dir).stdout.strip() or None
    side: Dict = {"label": label, "commit": head, "images": {}, "engines": {}}
    try:
        for engine in engines:
            if engine not in images:
                side["engines"][engine] = {"engine": engine, "status": "not_started",
                                           "reason": "no such service in tests/docker-compose.yml"}
                continue
            side["images"][engine] = images[engine]
            side["images"]["backend"] = images.get("backend")
            ov = overrides.get(engine) or FALLBACK_OVERRIDES.get(engine)
            if not ov:
                side["engines"][engine] = {"engine": engine, "status": "not_started",
                                           "reason": "no overrides file known for this engine"}
                continue
            print("[%s] %s ..." % (label, engine), file=sys.stderr)
            side["engines"][engine] = run_engine(crs_dir, compose, "crsreg-" + label, engine, ov,
                                                 go_ftw, include, startup_timeout)
    finally:
        compose.unlink()
    return side


# ── Comparing ───────────────────────────────────────────────────────────────

def test_key(name: str):
    """Sort test ids like 934100-2 before 934100-10."""
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name)]


def ordered(items) -> List[str]:
    return sorted(items, key=test_key)


def compare(branch: Dict, base: Optional[Dict]) -> Dict:
    out: Dict = {}
    for engine, b in branch["engines"].items():
        row: Dict = {"status": b["status"]}
        if b["status"] != "ran":
            row["reason"] = b.get("reason")
            out[engine] = row
            continue
        b_fail, b_pass = set(b["failed"]), set(b["success"])
        row.update(branch_passed=len(b_pass), branch_failed=len(b_fail))
        a = base["engines"].get(engine) if base else None
        if base is None:
            row["failing"] = ordered(b_fail)
        elif not a or a["status"] != "ran":
            row["status"] = "base_not_run"
            row["reason"] = (a or {}).get("reason")
            row["failing"] = ordered(b_fail)
        else:
            a_fail, a_pass = set(a["failed"]), set(a["success"])
            a_all = a_fail | a_pass | set(a["ignored"]) | set(a["forced_pass"]) | set(a["forced_fail"])
            b_all = b_fail | b_pass | set(b["ignored"]) | set(b["forced_pass"]) | set(b["forced_fail"])
            regressions = a_pass & b_fail
            new_failing = b_fail - a_all
            both_failing = a_fail & b_fail
            row.update(
                base_passed=len(a_pass),
                base_failed=len(a_fail),
                regressions=ordered(regressions),
                new_failing=ordered(new_failing),
                both_failing=ordered(both_failing),
                # e.g. ignored or forced on base by an overrides file the branch changed
                other_failing=ordered(b_fail - regressions - new_failing - both_failing),
                fixed=ordered(a_fail & b_pass),
                new_passing=ordered(b_pass - a_all),
                removed=ordered(a_all - b_all),
            )
        out[engine] = row
    return out


def exit_code(comparison: Dict, with_base: bool) -> int:
    code = 0
    for row in comparison.values():
        if row["status"] not in ("ran", "base_not_run"):
            return 3
        if row["status"] == "base_not_run":
            code = max(code, 3)
        if not with_base or row["status"] == "base_not_run":
            if row.get("failing"):
                code = max(code, 1)
            continue
        if row["regressions"] or row["new_failing"] or row["other_failing"]:
            code = max(code, 1)
        elif row["both_failing"]:
            code = max(code, 2)
    return code


def markdown(report: Dict) -> str:
    lines = ["# CRS regression run", "",
             "- CRS checkout: `%s` at `%s`" % (report["crs_dir"], report["branch"]["commit"])]
    if report.get("base"):
        lines.append("- Base: `%s` at `%s`" % (report["base_ref"], report["base"]["commit"]))
    lines.append("- go-ftw: %s (CRS pins %s)" % (report.get("go_ftw_version") or "unknown", report.get("go_ftw_pin")))
    if report.get("include"):
        lines.append("- Include: `%s`" % report["include"])
    lines += ["", "| Engine | Image | Versions seen | Branch pass/fail | Base pass/fail | Regressions | New failing | Fail on both |",
              "|---|---|---|---|---|---|---|---|"]
    for engine, row in report["comparison"].items():
        b = report["branch"]["engines"].get(engine, {})
        img = report["branch"]["images"].get(engine, "")
        vers = "; ".join(b.get("engine_versions", []))
        if row["status"] not in ("ran", "base_not_run"):
            lines.append("| %s | `%s` | %s | not run | | | | |" % (engine, img, vers))
            continue
        base_pf = ("%s/%s" % (row["base_passed"], row["base_failed"])) if "base_passed" in row else "-"
        lines.append("| %s | `%s` | %s | %s/%s | %s | %s | %s | %s |" % (
            engine, img, vers, row["branch_passed"], row["branch_failed"], base_pf,
            len(row.get("regressions", [])), len(row.get("new_failing", [])), len(row.get("both_failing", []))))
    for engine, row in report["comparison"].items():
        details = [(k, row.get(k)) for k in ("reason", "regressions", "new_failing", "other_failing", "both_failing",
                                            "failing", "fixed")]
        details = [(k, v) for k, v in details if v]
        if details:
            lines += ["", "## %s" % engine]
            for k, v in details:
                if isinstance(v, list):
                    lines.append("- **%s** (%d): %s" % (k, len(v), ", ".join(v[:60]) + (" …" if len(v) > 60 else "")))
                else:
                    lines.append("- **%s**: %s" % (k, str(v).replace("\n", " ")[:600]))
    lines += ["", "Result: **%s**" % report["result"], ""]
    return "\n".join(lines)


def main():
    args = parse_args()
    crs_dir = args.crs_dir.resolve()
    if not (crs_dir / "tests" / "docker-compose.yml").exists():
        print("Error: %s has no tests/docker-compose.yml; is it a CRS checkout?" % crs_dir, file=sys.stderr)
        sys.exit(1)
    go_ftw = args.go_ftw or shutil.which("go-ftw") or shutil.which("ftw")
    if not go_ftw:
        print("Error: go-ftw not found (go install github.com/coreruleset/go-ftw/v2@v<CRS pin>)", file=sys.stderr)
        sys.exit(3)
    if not shutil.which("docker"):
        print("Error: docker not found", file=sys.stderr)
        sys.exit(3)
    image_overrides: Dict[str, str] = {}
    for item in args.image:
        if "=" not in item:
            print("Error: --image expects SERVICE=IMAGE, got %r" % item, file=sys.stderr)
            sys.exit(1)
        k, v = item.split("=", 1)
        image_overrides[k] = v
    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    overrides, pin = read_ci_matrix(crs_dir)
    have = go_ftw_version(go_ftw)

    report: Dict = {
        "crs_dir": str(crs_dir),
        "base_ref": args.base,
        "include": args.include,
        "go_ftw_pin": pin,
        "go_ftw_version": have,
        "started": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image_overrides": image_overrides,
    }
    if pin and have and have.lstrip("v") != pin.lstrip("v"):
        report["warning"] = "go-ftw %s installed, CRS pins %s" % (have, pin)
        print("Warning: " + report["warning"], file=sys.stderr)

    report["branch"] = run_side(crs_dir, "branch", engines, overrides, image_overrides, go_ftw,
                                args.include, args.startup_timeout)
    base = None
    if args.base:
        wt = Path(tempfile.mkdtemp(prefix="crs-base-"))
        wt.rmdir()  # git worktree add wants to create it
        add = run(["git", "worktree", "add", "--detach", str(wt), args.base], crs_dir)
        if add.returncode != 0:
            reason = "git worktree add %s failed: %s" % (args.base, add.stderr.strip())
            print("Error: " + reason, file=sys.stderr)
            base = {"label": "base", "commit": None, "images": {}, "engines": {
                e: {"engine": e, "status": "not_started", "reason": reason} for e in engines}}
        else:
            try:
                base_overrides, _ = read_ci_matrix(wt)
                base = run_side(wt, "base", engines, base_overrides or overrides, image_overrides, go_ftw,
                                args.include, args.startup_timeout)
            finally:
                run(["git", "worktree", "remove", "--force", str(wt)], crs_dir)
        report["base"] = base

    report["comparison"] = compare(report["branch"], base)
    code = exit_code(report["comparison"], bool(args.base))
    report["result"] = {0: "no failures on the branch", 1: "regressions or failing tests",
                        2: "only tests that also fail on base (investigate)", 3: "incomplete"}[code]

    out = args.out or Path("crs-regression") / report["started"].replace(":", "")
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = markdown(report)
    (out / "report.md").write_text(md, encoding="utf-8")
    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print(md)
        print("Reports: %s" % out)
    sys.exit(code)


if __name__ == "__main__":
    main()
