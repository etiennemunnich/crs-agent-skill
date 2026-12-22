#!/usr/bin/env python3
"""
Lint ModSecurity rules for CRS convention compliance.

Default mode is for custom rules (100000-199999): it flags IDs in CRS reserved
ranges. --crs mode is for rules written for the CRS repository itself: reserved
IDs are expected there, so only CRS-wide checks run. For the full set of checks
CRS CI runs, use crs_contrib_check.py (crs-linter + secrules-parser).

Rules are read as logical directives (line continuations joined, chains
resolved), so actions on separate lines are seen as part of their rule.
"""
import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))  # sibling modules, also under python -I
import seclang_parse


def parse_args():
    parser = argparse.ArgumentParser(
        description="Lint ModSecurity rules for CRS conventions. Use crs-linter for full CRS repo."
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
        "--custom-range",
        default="100000-199999",
        help="Expected rule ID range for custom rules (default: 100000-199999)",
    )
    parser.add_argument(
        "--crs",
        action="store_true",
        help="CRS contributor mode: rules are for the CRS repo, so CRS reserved IDs are expected. "
             "Run crs_contrib_check.py for the full CRS CI checks.",
    )
    return parser.parse_args()


CRS_RESERVED_RANGES = [
    (920000, 920999),
    (921000, 921999),
    (930000, 930999),
    (931000, 931999),
    (932000, 932999),
    (933000, 933999),
    (934000, 934999),
    (941000, 941999),
    (942000, 942999),
    (943000, 943999),
    (944000, 944999),
]


# A detection rule adds to the inbound score (per paranoia level in CRS v4).
# Threshold setup (..._threshold=5) and 949's blocking sums
# (tx.blocking_inbound_anomaly_score=+...) are not detections and need no severity.
SCORE_INCREMENT_RE = re.compile(r"(?:^|[^a-z0-9_])tx\.inbound_anomaly_score(?:_pl[1-4])?\s*=\s*\+", re.IGNORECASE)


def parse_custom_range(s: str) -> Tuple[int, int]:
    lo, hi = s.split("-")
    return int(lo), int(hi)


def lint_file(path: Path, custom_lo: int, custom_hi: int, crs_mode: bool = False) -> dict:
    """Lint a rule file for CRS conventions, one logical rule at a time."""
    report = {"file": str(path), "violations": []}

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        report["violations"].append({
            "line": 0,
            "rule": "file_read",
            "message": str(e),
        })
        return report

    def add(line: int, rule: str, message: str) -> None:
        report["violations"].append({"line": line, "rule": rule, "message": message})

    # Group chain links with their head so actions on the head count for the chain.
    groups: List[List[seclang_parse.Rule]] = []
    for r in seclang_parse.rules(content):
        if r.is_chain_link and groups:
            groups[-1].append(r)
        else:
            groups.append([r])

    for group in groups:
        head = group[0]
        line = head.line

        rid_text = head.action_value("id")
        if rid_text is not None:
            if not rid_text.isdigit():
                add(line, "id_format", "Rule ID %r is not a number" % rid_text)
            else:
                rid = int(rid_text)
                if rid < 100000 or rid > 999999:
                    add(line, "id_range", f"Rule ID {rid} outside valid range (100000-999999)")
                elif crs_mode:
                    if rid < 900000:
                        add(line, "id_crs_range",
                            f"Rule ID {rid} is outside the CRS range (900000-999999)")
                elif any(lo <= rid <= hi for lo, hi in CRS_RESERVED_RANGES):
                    add(line, "id_reserved",
                        f"Rule ID {rid} is in CRS reserved range. Use {custom_lo}-{custom_hi} for custom rules.")
                elif rid < custom_lo or rid > custom_hi:
                    add(line, "id_custom_range",
                        f"Custom rule ID {rid} outside recommended range {custom_lo}-{custom_hi}")

        for r in group:
            op = r.operator
            if "@beginswith" in op.lower() and "@beginsWith" not in op:
                add(r.line, "operator_case", "Use @beginsWith (camelCase) not @beginswith")

        # Severity when setting anomaly score: severity belongs on the chain head.
        sets_score = any(
            name == "setvar" and SCORE_INCREMENT_RE.search(value)
            for r in group for name, value in r.actions
        )
        if sets_score and head.action_value("severity") is None:
            add(line, "severity_required", "Rules setting anomaly score should include severity: action")

    return report


def main():
    args = parse_args()
    custom_lo, custom_hi = parse_custom_range(args.custom_range)

    results = []
    for f in args.files:
        if not f.exists():
            print(f"Error: File not found: {f}", file=sys.stderr)
            sys.exit(1)
        results.append(lint_file(f, custom_lo, custom_hi, crs_mode=args.crs))

    output = {
        "passed": all(len(r["violations"]) == 0 for r in results),
        "results": results,
    }

    if args.output == "json":
        print(json.dumps(output, indent=2))
    else:
        for r in results:
            print(f"\n{r['file']}: {len(r['violations'])} violation(s)")
            for v in r["violations"]:
                print(f"  L{v.get('line', '?')} [{v.get('rule', '')}]: {v.get('message', '')}")

    sys.exit(0 if output["passed"] else 1)


if __name__ == "__main__":
    main()
