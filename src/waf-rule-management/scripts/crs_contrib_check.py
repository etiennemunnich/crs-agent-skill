#!/usr/bin/env python3
"""
Run the checks CRS CI runs on a CRS checkout, with the tool versions CRS pins.

CRS contributor mode for the skill. Point it at a coreruleset/coreruleset
checkout (your branch). It reads the pinned versions from the checkout's own
.github/workflows/lint.yaml and test.yml, warns when the installed tools differ,
and runs:

  1. secrules-parser -c -f rules/*.conf            (syntax, as CRS CI)
  2. crs-linter ... -c crs-linter.toml             (formatting/conventions, as CRS CI)
  3. crs-toolchain regex format -a -c              (optional: .ra formatting)
  4. crs-toolchain regex compare -a                (optional: rules match .ra sources)
  5. crs-toolchain util renumber-tests -c -a       (optional: test numbering)

A tool that is not installed is reported as "skipped" with the reason, never as
a pass. Exit code: 0 all run checks passed and both required checks ran,
1 a check failed, 3 a required check was skipped.

Install the pinned tools:
  pip install secrules-parsing==<pin> crs-linter==<pin>
  go install github.com/coreruleset/crs-toolchain/v2@v<pin>
"""
import argparse
import glob
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

try:
    from importlib import metadata as importlib_metadata
except ImportError:  # pragma: no cover - Python < 3.8
    importlib_metadata = None  # type: ignore

PIN_KEYS = {
    "CRS_LINTER_VERSION": "crs-linter",
    "SECRULES_PARSING_VERSION": "secrules-parsing",
    "CRS_TOOLCHAIN_VERSION": "crs-toolchain",
    "GO_FTW_VERSION": "go-ftw",
}
TAIL_LINES = 40


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run CRS CI's lint checks (secrules-parser, crs-linter, crs-toolchain) on a CRS "
                    "checkout with the versions it pins. Outputs a JSON report."
    )
    parser.add_argument("crs_dir", type=Path, help="Path to a coreruleset/coreruleset checkout")
    parser.add_argument(
        "--version",
        dest="crs_version",
        help="CRS version string for crs-linter -v (e.g. 4.32.0-dev). Needed when the checkout "
             "has no git tags (shallow clone); otherwise crs-linter detects it.",
    )
    parser.add_argument("--head-ref", help="Branch name, passed to crs-linter --head-ref as CRS CI does")
    parser.add_argument("--commit-message", help="Commit message, passed to crs-linter --commit-message")
    parser.add_argument("--skip-toolchain", action="store_true", help="Skip the crs-toolchain checks")
    parser.add_argument("--output", "-o", choices=["json", "text"], default="json",
                        help="Output format (default: json)")
    return parser.parse_args()


def read_pins(crs_dir: Path) -> Dict[str, str]:
    """Read tool pins from the checkout's workflows (env: KEY: 'x.y.z')."""
    pins: Dict[str, str] = {}
    for wf in ("lint.yaml", "lint.yml", "test.yml", "test.yaml"):
        path = crs_dir / ".github" / "workflows" / wf
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for key, tool in PIN_KEYS.items():
            m = re.search(r"^\s*%s:\s*['\"]?([0-9][^'\"\s]*)" % key, text, re.MULTILINE)
            if m and tool not in pins:
                pins[tool] = m.group(1)
    return pins


def python_tool_version(dist: str) -> Optional[str]:
    if importlib_metadata is None:
        return None
    try:
        return importlib_metadata.version(dist)
    except importlib_metadata.PackageNotFoundError:
        return None


def go_tool_version(exe: str, module: str) -> Optional[str]:
    """Read the module version embedded in a Go binary (go version -m)."""
    go = shutil.which("go")
    if not go:
        return None
    try:
        out = subprocess.run([go, "version", "-m", exe], capture_output=True, text=True, timeout=30).stdout
    except (subprocess.TimeoutExpired, OSError):
        return None
    m = re.search(r"^\s*mod\s+%s\s+v?(\S+)" % re.escape(module), out, re.MULTILINE)
    return m.group(1) if m else None


def tail(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-TAIL_LINES:])


def run_step(name: str, cmd: List[str], cwd: Path, required: bool, timeout: int = 1800) -> Dict:
    step = {"name": name, "required": required, "command": " ".join(cmd)}
    try:
        result = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        step.update(status="failed", reason="timed out after %ds" % timeout)
        return step
    output = result.stdout + "\n" + result.stderr
    step["status"] = "passed" if result.returncode == 0 else "failed"
    step["returncode"] = result.returncode
    warnings = [ln.strip() for ln in output.splitlines() if ln.strip().lower().startswith("warning")]
    if warnings:
        step["warnings"] = warnings
    if result.returncode != 0:
        step["output_tail"] = tail(output)
    return step


def skipped(name: str, required: bool, reason: str) -> Dict:
    return {"name": name, "required": required, "status": "skipped", "reason": reason}


def check(crs_dir: Path, crs_version: Optional[str], head_ref: Optional[str],
          commit_message: Optional[str], skip_toolchain: bool) -> Dict:
    report: Dict = {"crs_dir": str(crs_dir), "pins": read_pins(crs_dir), "installed": {}, "steps": []}
    pins = report["pins"]

    rules = sorted(glob.glob(str(crs_dir / "rules" / "*.conf")))
    if not rules:
        report["error"] = "no rules/*.conf under %s; is this a CRS checkout?" % crs_dir
        return report
    rel_rules = [str(Path(r).relative_to(crs_dir)) for r in rules]

    # 1. secrules-parser
    sp = shutil.which("secrules-parser")
    report["installed"]["secrules-parsing"] = python_tool_version("secrules-parsing")
    if sp:
        report["steps"].append(run_step("secrules-parser", [sp, "-c", "-f"] + rel_rules, crs_dir, True))
    else:
        report["steps"].append(skipped("secrules-parser", True, "secrules-parser not installed (pip install "
                                       "secrules-parsing==%s)" % pins.get("secrules-parsing", "<pin>")))

    # 2. crs-linter, with the arguments CRS CI passes
    linter = shutil.which("crs-linter")
    report["installed"]["crs-linter"] = python_tool_version("crs-linter")
    if linter:
        cmd = [linter, "-r", "crs-setup.conf.example"]
        for r in rel_rules:
            cmd += ["-r", r]
        if (crs_dir / "crs-linter.toml").exists():
            # CRS 4.26+: one TOML config replaces the three util/ and tests/ lists.
            cmd += ["-c", "crs-linter.toml"]
        else:
            # CRS 4.25 LTS and older pass the lists separately.
            if (crs_dir / "util" / "APPROVED_TAGS").exists():
                cmd += ["-t", "util/APPROVED_TAGS"]
            if (crs_dir / "util" / "FILENAME_EXCLUSIONS").exists():
                cmd += ["-f", "util/FILENAME_EXCLUSIONS"]
        if (crs_dir / "tests" / "regression" / "tests").is_dir():
            cmd += ["-T", "tests/regression/tests/"]
        if not (crs_dir / "crs-linter.toml").exists() and (crs_dir / "tests" / "TESTS_EXCLUSIONS").exists():
            cmd += ["-E", "tests/TESTS_EXCLUSIONS"]
        cmd += ["-d", str(crs_dir)]
        if crs_version:
            cmd += ["-v", crs_version]
        if head_ref:
            cmd += ["--head-ref", head_ref]
        if commit_message:
            cmd += ["--commit-message", commit_message]
        report["steps"].append(run_step("crs-linter", cmd, crs_dir, True))
    else:
        report["steps"].append(skipped("crs-linter", True, "crs-linter not installed (pip install "
                                       "crs-linter==%s)" % pins.get("crs-linter", "<pin>")))

    # 3-5. crs-toolchain
    toolchain_steps = [
        ("crs-toolchain regex format", ["regex", "format", "-a", "-c"]),
        ("crs-toolchain regex compare", ["regex", "compare", "-a"]),
        ("crs-toolchain renumber-tests", ["util", "renumber-tests", "-c", "-a"]),
    ]
    tc = shutil.which("crs-toolchain")
    if tc:
        report["installed"]["crs-toolchain"] = go_tool_version(tc, "github.com/coreruleset/crs-toolchain/v2")
    for name, args in toolchain_steps:
        if skip_toolchain:
            report["steps"].append(skipped(name, False, "--skip-toolchain"))
        elif not tc:
            report["steps"].append(skipped(name, False, "crs-toolchain not installed (go install "
                                           "github.com/coreruleset/crs-toolchain/v2@v%s)"
                                           % pins.get("crs-toolchain", "<pin>")))
        else:
            report["steps"].append(run_step(name, [tc] + args, crs_dir, False))

    ftw = shutil.which("go-ftw") or shutil.which("ftw")
    if ftw:
        report["installed"]["go-ftw"] = go_tool_version(ftw, "github.com/coreruleset/go-ftw/v2")

    mismatches = []
    for tool, pin in pins.items():
        have = report["installed"].get(tool)
        if have and have.lstrip("v") != pin.lstrip("v"):
            mismatches.append("%s %s installed, CRS pins %s" % (tool, have, pin))
    report["version_mismatches"] = mismatches
    return report


def exit_code(report: Dict) -> int:
    if report.get("error"):
        return 1
    steps = report["steps"]
    if any(s["status"] == "failed" for s in steps):
        return 1
    if any(s["required"] and s["status"] == "skipped" for s in steps):
        return 3
    return 0


def main():
    args = parse_args()
    crs_dir = args.crs_dir.resolve()
    if not crs_dir.is_dir():
        print("Error: not a directory: %s" % crs_dir, file=sys.stderr)
        sys.exit(1)
    report = check(crs_dir, args.crs_version, args.head_ref, args.commit_message, args.skip_toolchain)
    code = exit_code(report)
    report["result"] = {0: "passed", 1: "failed", 3: "incomplete"}[code]

    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print("CRS checkout: %s" % report["crs_dir"])
        if report.get("error"):
            print("ERROR: %s" % report["error"])
        for tool, pin in sorted(report["pins"].items()):
            print("  pin %-16s %-10s installed %s" % (tool, pin, report["installed"].get(tool) or "-"))
        for m in report.get("version_mismatches", []):
            print("  WARN version: %s" % m)
        for s in report["steps"]:
            print("%-8s %s%s" % (s["status"].upper(), s["name"], (" (%s)" % s["reason"]) if s.get("reason") else ""))
            for w in s.get("warnings", [])[:10]:
                print("    %s" % w)
            if s.get("output_tail"):
                for ln in s["output_tail"].splitlines():
                    print("    | %s" % ln)
        print("RESULT: %s" % report["result"])
    sys.exit(code)


if __name__ == "__main__":
    main()
