#!/usr/bin/env python3
"""
Validate ModSecurity SecRule/SecAction syntax.
Uses crslang (https://github.com/coreruleset/crslang) when available for accurate parsing.
Uses secrules-parser (secrules-parsing on PyPI, the parser CRS CI runs) when available.
Uses official legacy ModSecurity rules-check tools when available.
Falls back to a built-in SecLang reader (seclang_parse.py) only when parser tools are
unavailable. The fallback understands line continuations, quoted arguments with escaped
quotes and chained rules, and reports physical line numbers.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))  # sibling modules, also under python -I
import seclang_parse


def parse_args():
    parser = argparse.ArgumentParser(
        description="Validate ModSecurity SecRule/SecAction syntax. Outputs JSON report."
    )
    parser.add_argument(
        "files",
        nargs="+",
        type=Path,
        help="Path(s) to .conf rule file(s)",
    )
    parser.add_argument(
        "--output",
        "-o",
        choices=["json", "text"],
        default="json",
        help="Output format (default: json)",
    )
    parser.add_argument(
        "--no-crslang",
        action="store_true",
        help="Skip crslang validation",
    )
    parser.add_argument(
        "--no-secrules-parser",
        action="store_true",
        help="Skip secrules-parser validation (the parser CRS CI uses)",
    )
    parser.add_argument(
        "--no-legacy",
        action="store_true",
        help="Skip legacy ModSecurity rules-check validation",
    )
    return parser.parse_args()


def validate_with_crslang(path: Path) -> tuple:
    # Returns (valid|None, errors). None = crslang not available
    """Use crslang for validation when available. Returns (valid, errors). None = not available."""
    crslang = shutil.which("crslang")
    if not crslang:
        return None, []

    try:
        with tempfile.TemporaryDirectory(prefix="crslang_validate_") as tmpdir:
            result = subprocess.run(
                [crslang, "-o", tmpdir, str(path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
        if result.returncode == 0:
            return True, []
        return False, [{"line": 0, "severity": "error", "message": result.stderr.strip() or "crslang parse failed"}]
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, []


def validate_with_secrules_parser(path: Path) -> tuple:
    """Use secrules-parser -c (as CRS CI does). Returns (valid, errors). None = not available."""
    exe = shutil.which("secrules-parser")
    if not exe:
        return None, []
    try:
        result = subprocess.run(
            [exe, "-c", "-f", str(path)],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, []
    if result.returncode == 0:
        return True, []
    message = (result.stdout + "\n" + result.stderr).strip() or "secrules-parser failed"
    return False, [{"line": 0, "severity": "error", "message": message}]


def get_legacy_validator() -> str:
    """
    Return an installed official legacy validator executable name/path.
    Common names:
      - modsec-rules-check (packaged libmodsecurity tool)
      - rules-check (tool from ModSecurity source tree)
    """
    for name in ("modsec-rules-check", "rules-check"):
        exe = shutil.which(name)
        if exe:
            return exe
    return ""


def validate_with_legacy_tool(path: Path) -> tuple:
    # Returns (valid|None, errors, validator_name). None = tool not available
    validator = get_legacy_validator()
    if not validator:
        return None, [], ""

    try:
        result = subprocess.run(
            [validator, str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0:
            return True, [], Path(validator).name
        message = (result.stderr or result.stdout or "").strip()
        if not message:
            message = f"{Path(validator).name} validation failed"
        return (
            False,
            [{"line": 0, "severity": "error", "message": message}],
            Path(validator).name,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, [], ""


UPDATE_TARGET_DIRECTIVES = (
    "SecRuleUpdateTargetById",
    "SecRuleUpdateTargetByTag",
    "SecRuleUpdateTargetByMsg",
)


def _issue(line: int, severity: str, message: str) -> Dict:
    return {"line": line, "severity": severity, "message": message}


def validate_directive(d: "seclang_parse.Directive", chain_link: bool) -> List[Dict]:
    """Check one logical directive. chain_link: this SecRule follows a `chain`."""
    issues: List[Dict] = []
    if d.error:
        # ModSecurity v2/v3 and secrules-parser load a directive whose last quote
        # is never closed, so this is a warning: almost always a typo, not a load failure.
        issues.append(_issue(
            d.line, "warning",
            "%s: %s (engines accept it, but the quote is probably missing)" % (d.name or "directive", d.error),
        ))

    if d.text[:1] in ("'", '"'):
        issues.append(_issue(
            d.line, "error",
            "Line starts with a quoted argument: the previous line's continuation is broken "
            "(a space after the backslash?)",
        ))
        return issues

    if any(a == "\\" for a in d.args):
        issues.append(_issue(
            d.line, "error",
            "Backslash followed by whitespace is not a line continuation; ModSecurity reads it as an argument",
        ))
        return issues

    if d.name == "SecRule":
        if len(d.args) < 2:
            issues.append(_issue(
                d.line, "error",
                'Invalid SecRule syntax. Expected: SecRule VARIABLE "@OPERATOR pattern" "ACTIONS"',
            ))
            return issues
        if len(d.args) > 3:
            issues.append(_issue(
                d.line, "error",
                "SecRule has %d arguments; expected VARIABLE, OPERATOR and ACTIONS "
                "(an unquoted space or a missing line continuation?)" % len(d.args),
            ))
            return issues
        operator = d.args[1].strip()
        if not (operator.startswith("@") or operator.startswith("!@")):
            issues.append(_issue(
                d.line, "warning",
                "Operator should start with @ (e.g. @rx, @pm); without it the engine assumes @rx",
            ))
        actions = seclang_parse.split_actions(d.args[2]) if len(d.args) == 3 else []
        names = [n for n, _ in actions]
        if len(d.args) == 2 and not chain_link:
            issues.append(_issue(d.line, "warning", "SecRule has no actions; it relies on SecDefaultAction"))
        if not chain_link and "id" not in names:
            issues.append(_issue(d.line, "warning", "SecRule should include id: action"))
        if chain_link and "id" in names:
            issues.append(_issue(d.line, "error", "id: is not allowed in a chained rule (only on the chain head)"))

    elif d.name == "SecAction":
        if len(d.args) != 1:
            issues.append(_issue(d.line, "error", 'Invalid SecAction syntax. Expected: SecAction "ACTIONS"'))
        elif "id" not in [n for n, _ in seclang_parse.split_actions(d.args[0])]:
            issues.append(_issue(d.line, "warning", "SecAction should include id: action"))

    elif d.name in UPDATE_TARGET_DIRECTIVES:
        if len(d.args) not in (2, 3):
            issues.append(_issue(d.line, "error", "Invalid %s syntax" % d.name))
        elif len(d.args) == 3:
            issues.append(_issue(
                d.line, "warning",
                "%s with a replacement target: ModSecurity v2 accepts it, libmodsecurity v3 rejects it" % d.name,
            ))
        elif d.name == "SecRuleUpdateTargetById" and not all(
            part.isdigit() or ("-" in part and all(x.isdigit() for x in part.split("-", 1)))
            for part in d.args[0].split(",")
        ):
            issues.append(_issue(d.line, "error", "SecRuleUpdateTargetById needs a rule ID or ID range"))

    return issues


def validate_text(content: str) -> List[Dict]:
    """Run the built-in checks over a whole file's text."""
    issues: List[Dict] = []
    pending_chain = False
    last_rule = None
    for d in seclang_parse.directives(content):
        # ModSecurity v2 and v3 attach a chain to the next SecRule even when another
        # directive (e.g. SecMarker) sits between them, so only a chain at EOF is an error.
        chain_link = pending_chain and d.name == "SecRule"
        issues.extend(validate_directive(d, chain_link))
        if d.name in seclang_parse.RULE_DIRECTIVES:
            last_rule = d
            actions_arg = d.args[2] if d.name == "SecRule" and len(d.args) == 3 else (
                d.args[0] if d.name == "SecAction" and d.args else "")
            pending_chain = "chain" in [n for n, _ in seclang_parse.split_actions(actions_arg)]
    if pending_chain and last_rule is not None:
        issues.append(_issue(last_rule.line, "error", "Rule ends with chain but no chained SecRule follows"))
    for num in seclang_parse.continued_comments(content):
        issues.append(_issue(
            num, "warning",
            "Comment ends with a backslash: ModSecurity v2 (Apache) also comments out the next line, "
            "libmodsecurity v3 does not",
        ))
    return sorted(issues, key=lambda i: i["line"])


def validate_file(path: Path, use_crslang: bool = True, use_legacy: bool = True,
                  use_secrules: bool = True) -> dict:
    """Validate a rule file, return report dict."""
    report = {"file": str(path), "valid": True, "errors": [], "warnings": [], "validator": "builtin"}

    # Prefer parser-based validation:
    # 1) crslang
    # 2) secrules-parser (what CRS CI runs)
    # 3) official legacy ModSecurity rules-check
    # If none is available, fall back to the built-in SecLang reader.
    parser_validators_used = []

    if use_crslang:
        crslang_result, crslang_errors = validate_with_crslang(path)
        if crslang_result is not None:
            parser_validators_used.append("crslang")
            if not crslang_result:
                report["errors"].extend(crslang_errors)
                report["validator"] = "crslang"
                report["valid"] = False
                return report
        else:
            report["warnings"].append({
                "line": 0,
                "severity": "warning",
                "message": "crslang not found; continuing with other validators",
            })

    if use_secrules:
        # secrules-parser's grammar covers what CRS rule files use (SecRule, SecAction,
        # SecMarker, a few update/remove directives). Engine config such as SecRuleEngine,
        # SecDefaultAction or SecRuleUpdateActionById fails it although the engines load it,
        # so a failure is reported as a warning and the other validators still decide.
        sp_result, sp_errors = validate_with_secrules_parser(path)
        if sp_result:
            parser_validators_used.append("secrules-parser")
        elif sp_result is False:
            for e in sp_errors:
                report["warnings"].append({
                    "line": 0,
                    "severity": "warning",
                    "message": "secrules-parser (CRS's grammar, CRS rule directives only) rejected the file: "
                               + e["message"],
                })

    if use_legacy:
        legacy_result, legacy_errors, legacy_name = validate_with_legacy_tool(path)
        if legacy_result is not None:
            parser_validators_used.append(legacy_name)
            if not legacy_result:
                report["errors"].extend(legacy_errors)
                report["validator"] = "+".join(parser_validators_used) if parser_validators_used else legacy_name
                report["valid"] = False
                return report
        else:
            report["warnings"].append({
                "line": 0,
                "severity": "warning",
                "message": "legacy ModSecurity rules-check tool not found; continuing",
            })

    # If at least one parser validator passed, accept parser result.
    if parser_validators_used:
        report["validator"] = "+".join(parser_validators_used)
        report["valid"] = True
        return report

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        report["valid"] = False
        report["errors"].append({"line": 0, "message": f"Could not read file: {e}"})
        return report

    report["validator"] = "builtin"
    for issue in validate_text(content):
        if issue["severity"] == "error":
            report["errors"].append(issue)
        else:
            report["warnings"].append(issue)

    report["valid"] = len(report["errors"]) == 0
    return report


def main():
    args = parse_args()
    results = []

    for f in args.files:
        if not f.exists():
            print(f"Error: File not found: {f}", file=sys.stderr)
            sys.exit(1)
        results.append(
            validate_file(
                f,
                use_crslang=not args.no_crslang,
                use_legacy=not args.no_legacy,
                use_secrules=not args.no_secrules_parser,
            )
        )

    output = {
        "valid": all(r["valid"] for r in results),
        "results": results,
    }

    if args.output == "json":
        print(json.dumps(output, indent=2))
    else:
        for r in results:
            print(f"\n{r['file']}: {'VALID' if r['valid'] else 'INVALID'}")
            for e in r["errors"]:
                print(f"  ERROR L{e.get('line', '?')}: {e.get('message', '')}")
            for w in r["warnings"]:
                print(f"  WARN  L{w.get('line', '?')}: {w.get('message', '')}")

    sys.exit(0 if output["valid"] else 1)


if __name__ == "__main__":
    main()
