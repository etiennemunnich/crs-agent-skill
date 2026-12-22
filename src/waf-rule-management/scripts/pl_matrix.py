#!/usr/bin/env python3
"""Paranoia-level matrix: which CRS rules fire at PL1-PL4, on each engine, branch vs base.

Sends each request in a cases file through the engines CRS CI tests (ModSecurity v2 on
Apache, libmodsecurity v3 on nginx, Coraza on Caddy), using the CRS checkout's own
tests/docker-compose.yml. That setup runs at paranoia level 4 in DetectionOnly mode, so
every request rule is evaluated and logged. For each request the tool records the rules
that matched (id, paranoia-level tag, severity) and works out the lowest paranoia level
at which the inbound anomaly score reaches the threshold (default 5, CRS's default).
The per-PL scores come from the engine itself when it logs them (CRS rule 980170, which
ModSecurity v2 and Coraza write to the error log); otherwise they are summed from the
logged rules, which undercounts a rule that adds points more than once per request (a
chained rule such as 932200 adds once per matched variable). Such cells are marked "*":
the engine's own 949110 total was higher, so the real blocking PL may be lower.

With --base REF the same cases run against REF in a temporary git worktree, and the
report shows what the change moves: the blocking PL and the rules that fire.

Usage:
  pl_matrix.py <crs-checkout> --cases cases.yaml [--base main] [--rules '^934']
               [--engines modsec2-apache,modsec3-nginx,coraza-caddy]
               [--image SERVICE=IMAGE ...] [--threshold 5] [--out DIR] [-o text|json]

Cases file (YAML needs PyYAML; JSON always works). Either a list, or {"cases": [...]}:
  - id: esi-include            # required, unique
    group: published           # optional, used to group the table ("grp" also accepted)
    payload: '<esi:include src="http://a.example/x"/>'
    in: query                  # query (default) | header:<Name> | cookie | form | json | raw
    param: q                   # query/cookie/form/json field name (default q)
    expect_block_at: 1         # optional: branch must block at PL<=1
    expect_pass_at: 2          # optional: branch must not block at PL<=2 (false-positive check)
  - id: raw-post               # or give the request yourself
    method: POST
    uri: /upload?x=1
    headers: {Content-Type: text/xml}
    body: '<r/>'

How a request is attributed: before and after each case the tool sends a request with an
X-CRS-Test header (CRS_ENABLE_TEST_MARKER, as go-ftw does) and reads the log lines between
the two markers.

Exit codes: 0 ran and every expectation held; 1 an expectation failed;
2 expectations held but engines disagree on the branch (investigate);
3 incomplete (an engine did not start, a request could not be sent, a marker never
appeared, bad input).

Limits: requests go through Python's http.client, so a header value with CR/LF or
non-Latin-1 text, or a URI with non-ASCII text, is refused when the cases file is read
(send raw CRLF tests with go-ftw instead). The engines-differ flag needs two or more
engines in one run.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import sys
import tempfile
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import crs_regression as cr  # noqa: E402  (shared compose, worktree and engine helpers)

# Anomaly points per severity, CRS defaults (crs-setup.conf.example, tx.*_anomaly_score).
POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
# libmodsecurity v3 logs severity as its syslog number.
SYSLOG = {"0": "EMERGENCY", "1": "ALERT", "2": "CRITICAL", "3": "ERROR", "4": "WARNING", "5": "NOTICE",
          "6": "INFO", "7": "DEBUG"}
# Detection rules only: 911-948 (949 is the blocking evaluation, 95x-98x are response/reporting).
RULE_MIN, RULE_MAX = 911000, 949000
MARKER_RE = re.compile(r'\[id "999999"\]')
TOTAL_RE = re.compile(r'\[id "949110"\].*?Total Score: (\d+)')
PER_PL_RE = re.compile(r'\[id "980170"\].*?Inbound Scores: blocking=\d+, detection=\d+, '
                       r'per_pl=(\d+)-(\d+)-(\d+)-(\d+)')
UNIQUE_RE = re.compile(r'\[unique_id "([^"]+)"\]')
BODY_METHODS = ("POST", "PUT", "PATCH")
PLACES = ("query", "cookie", "form", "json", "raw")

RE_ID = re.compile(r'\[id "(\d+)"\]')
RE_SEV = re.compile(r'\[severity "([^"]*)"\]')
RE_PL = re.compile(r'\[tag "paranoia-level/(\d)"\]')
RE_MSG = re.compile(r'\[msg "([^"]*)"\]')


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("crs_dir", type=Path, help="CRS checkout (the branch to test)")
    p.add_argument("--cases", type=Path, required=True, help="cases file (.yaml/.yml/.json)")
    p.add_argument("--base", help="git ref to compare against (run in a temporary worktree)")
    p.add_argument("--engines", default=",".join(cr.DEFAULT_ENGINES), help="comma-separated compose services")
    p.add_argument("--rules", help="regex on rule id: only these rules are listed (blocking PL still uses all)")
    p.add_argument("--image", action="append", default=[], metavar="SERVICE=IMAGE",
                   help="swap a compose service's image (repeatable)")
    p.add_argument("--threshold", type=int, default=5, help="inbound anomaly threshold (default 5)")
    p.add_argument("--startup-timeout", type=int, default=120)
    p.add_argument("--out", type=Path, help="report directory (default pl-matrix/<timestamp>)")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    return p.parse_args(argv)


# ---------------------------------------------------------------- cases

def _load_file(path: Path):
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit("Error: %s is YAML; install PyYAML (pip install 'pyyaml>=6.0') or use JSON" % path)
        return yaml.safe_load(text)
    return json.loads(text)


def build_request(case: Dict) -> Dict:
    """Normalise one case into method/uri/headers/body."""
    headers = {str(k): str(v) for k, v in (case.get("headers") or {}).items()}
    if "payload" not in case:
        if "uri" not in case:
            raise ValueError("case %r needs either payload or uri" % case.get("id"))
        return {"method": case.get("method", "GET"), "uri": case["uri"], "headers": headers,
                "body": case.get("body") or ""}
    payload = str(case["payload"])
    place = str(case.get("in", "query"))
    param = str(case.get("param", "q"))
    uri = str(case.get("uri", "/"))
    method, body = case.get("method"), ""
    if place == "query":
        sep = "&" if "?" in uri else "?"
        uri = uri + sep + param + "=" + urllib.parse.quote(payload, safe="")
    elif place.startswith("header:"):
        name = place.split(":", 1)[1].strip()
        if not name:
            raise ValueError("case %r: in: header:<Name> needs a header name" % case.get("id"))
        headers[name] = payload
    elif place == "cookie":
        headers["Cookie"] = param + "=" + urllib.parse.quote(payload, safe="")
    elif place == "form":
        body = param + "=" + urllib.parse.quote(payload, safe="")
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif place == "json":
        body = json.dumps({param: payload})
        headers.setdefault("Content-Type", "application/json")
    elif place == "raw":
        body = payload
    else:
        raise ValueError("case %r: unknown in: %r (use %s or header:<Name>)" % (case.get("id"), place,
                                                                                 ", ".join(PLACES)))
    return {"method": method or ("POST" if body else "GET"), "uri": uri, "headers": headers, "body": body}


def check_sendable(cid: str, req: Dict) -> None:
    """Refuse what http.client cannot send as written, instead of failing mid-run."""
    try:
        req["uri"].encode("ascii")
        req["method"].encode("ascii")
    except UnicodeError:
        raise ValueError("case %r: method and uri must be ASCII (percent-encode the payload)" % cid)
    if any(c in req["uri"] for c in " \r\n\t"):
        raise ValueError("case %r: uri contains whitespace; percent-encode it" % cid)
    for k, v in req["headers"].items():
        if any(c in k + v for c in "\r\n"):
            raise ValueError("case %r: header %r contains CR/LF, which http.client cannot send" % (cid, k))
        try:
            (k + v).encode("latin-1")
        except UnicodeError:
            raise ValueError("case %r: header %r is not Latin-1; percent-encode it" % (cid, k))


def load_cases(path: Path) -> List[Dict]:
    try:
        data = _load_file(path)
    except (OSError, ValueError) as e:  # missing file, bad JSON
        raise SystemExit("Error: cannot read %s: %s" % (path, e))
    except Exception as e:  # yaml.YAMLError without importing yaml here
        raise SystemExit("Error: cannot parse %s: %s" % (path, e))
    if isinstance(data, dict):
        data = data.get("cases")
    if not isinstance(data, list) or not data:
        raise SystemExit("Error: %s has no cases (expected a list, or {cases: [...]})" % path)
    cases, seen = [], set()
    for i, raw in enumerate(data, 1):
        if not isinstance(raw, dict) or not raw.get("id"):
            raise SystemExit("Error: case %d in %s has no id" % (i, path))
        cid = str(raw["id"])
        if cid in seen:
            raise SystemExit("Error: duplicate case id %r in %s" % (cid, path))
        seen.add(cid)
        try:
            req = build_request(raw)
            check_sendable(cid, req)
        except ValueError as e:
            raise SystemExit("Error: %s" % e)
        case = {"id": cid, "group": str(raw.get("group", raw.get("grp", ""))), "note": str(raw.get("note", "")),
                "request": req}
        for key in ("expect_block_at", "expect_pass_at"):
            if raw.get(key) is not None:
                try:
                    val = int(raw[key])
                except (TypeError, ValueError):
                    raise SystemExit("Error: case %r: %s must be 1-4" % (cid, key))
                if not 1 <= val <= 4:
                    raise SystemExit("Error: case %r: %s must be 1-4" % (cid, key))
                case[key] = val
        cases.append(case)
    return cases


# ---------------------------------------------------------------- log parsing

def severity(raw: str) -> str:
    s = raw.strip().upper()
    return SYSLOG.get(s, s)


def parse_hits(lines: List[str]) -> List[Dict]:
    """Detection-rule matches in a block of error-log lines, one entry per rule id."""
    hits: Dict[str, Dict] = {}
    for line in lines:
        m = RE_ID.search(line)
        if not m:
            continue
        rid = int(m.group(1))
        if not RULE_MIN <= rid < RULE_MAX:
            continue
        pl = RE_PL.search(line)
        sev = RE_SEV.search(line)
        msg = RE_MSG.search(line)
        hits.setdefault(str(rid), {
            "id": str(rid),
            "pl": int(pl.group(1)) if pl else None,
            "severity": severity(sev.group(1)) if sev else "",
            "msg": msg.group(1) if msg else "",
        })
    return [hits[k] for k in sorted(hits)]


def engine_total(lines: List[str]) -> Optional[int]:
    """The inbound total the engine itself logged in 949110 (it fires in DetectionOnly too)."""
    for line in lines:
        m = TOTAL_RE.search(line)
        if m:
            return int(m.group(1))
    return None


def engine_scores(lines: List[str]) -> Optional[Dict[str, int]]:
    """Cumulative per-PL inbound scores as the engine computed them (CRS 980170), if logged."""
    for line in lines:
        m = PER_PL_RE.search(line)
        if m:
            per = [int(x) for x in m.groups()]
            return {"PL%d" % (i + 1): sum(per[:i + 1]) for i in range(4)}
    return None


def block_from_scores(sc: Dict[str, int], threshold: int) -> Optional[int]:
    for level in range(1, 5):
        if sc["PL%d" % level] >= threshold:
            return level
    return None


def block_pl(hits: List[Dict], threshold: int) -> Optional[int]:
    """Lowest PL at which the summed points of rules tagged at or below it reach the threshold."""
    for level in range(1, 5):
        score = sum(POINTS.get(h["severity"], 0) for h in hits if h["pl"] is not None and h["pl"] <= level)
        if score >= threshold:
            return level
    return None


def scores(hits: List[Dict]) -> Dict[str, int]:
    return {"PL%d" % lv: sum(POINTS.get(h["severity"], 0) for h in hits if h["pl"] is not None and h["pl"] <= lv)
            for lv in range(1, 5)}


def between_markers(lines: List[str], start: str, end: str) -> Optional[List[str]]:
    """Lines after the start marker and before the end marker; None if either is missing."""
    s = e = None
    for i, line in enumerate(lines):
        if not MARKER_RE.search(line):
            continue
        if s is None and start in line:
            s = i
        elif s is not None and end in line:
            e = i
            break
    if s is None or e is None:
        return None
    # Drop the start marker request's own later lines (same transaction id), if any.
    u = UNIQUE_RE.search(lines[s])
    own = u.group(1) if u else None
    return [ln for ln in lines[s + 1:e] if not MARKER_RE.search(ln)
            and not (own and ('[unique_id "%s"]' % own) in ln)]


# ---------------------------------------------------------------- sending

def send(req: Dict, port: int = 80, timeout: int = 30) -> Optional[int]:
    """Send one request as given (URI not re-encoded). Returns the status, or None on error."""
    conn = http.client.HTTPConnection("localhost", port, timeout=timeout)
    try:
        conn.putrequest(req["method"], req["uri"], skip_host=True, skip_accept_encoding=True)
        headers = {"Host": "localhost", "Accept": "*/*", "User-Agent": "Mozilla/5.0 (pl_matrix)"}
        given = {k.lower() for k in req["headers"]}
        headers = {k: v for k, v in headers.items() if k.lower() not in given}  # the case's own wins
        headers.update(req["headers"])
        body = req["body"].encode("utf-8") if req["body"] else b""
        if not ({"content-length", "transfer-encoding"} & given) and (body or req["method"].upper() in BODY_METHODS):
            headers["Content-Length"] = str(len(body))
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders(body or None)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def probe_case(case: Dict, log_file: Path, wait: float = 10.0) -> Tuple[Optional[List[str]], Optional[int]]:
    tag = uuid.uuid4().hex
    start, end = "pl-start-" + tag, "pl-end-" + tag
    marker = {"method": "GET", "uri": "/", "body": ""}
    send(dict(marker, headers={"X-CRS-Test": start}))
    status = send(case["request"])
    send(dict(marker, headers={"X-CRS-Test": end}))
    deadline = time.time() + wait
    while True:
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        block = between_markers(lines, start, end)
        if block is not None or time.time() > deadline:
            return block, status
        time.sleep(0.2)


def run_engine(crs_dir: Path, compose: Path, project: str, engine: str, cases: List[Dict],
               threshold: int, startup_timeout: int) -> Dict:
    result: Dict = {"engine": engine}
    log_dir = crs_dir / "tests" / "logs" / engine
    log_dir.mkdir(parents=True, exist_ok=True)
    log_dir.chmod(0o777)
    log_file = log_dir / "error.log"
    log_file.write_text("")
    dc = ["docker", "compose", "-p", project, "-f", str(compose)]
    cr.run(dc + ["down", "-t", "2"], crs_dir)
    try:
        up = cr.run(dc + ["up", "-d", engine], crs_dir, timeout=900)
        if up.returncode != 0:
            result.update(status="not_started", reason=(up.stderr or up.stdout).strip()[-1500:])
            return result
        if not cr.wait_ready(startup_timeout):
            logs = cr.run(["docker", "logs", engine], crs_dir)
            result.update(status="not_started", reason="engine did not answer on port 80; last log lines:\n"
                          + "\n".join((logs.stdout + logs.stderr).splitlines()[-15:]))
            return result
        result["engine_versions"] = cr.collect_versions(crs_dir, engine)
        per_case: Dict[str, Dict] = {}
        missing: List[str] = []
        unsent: List[str] = []
        mismatched: List[str] = []
        for case in cases:
            block, status = probe_case(case, log_file)
            if status is None:
                unsent.append(case["id"])
                per_case[case["id"]] = {"status": "send_failed", "http_status": None}
                continue
            if block is None:
                missing.append(case["id"])
                per_case[case["id"]] = {"status": "no_marker", "http_status": status}
                continue
            hits = parse_hits(block)
            computed = scores(hits)
            from_engine = engine_scores(block)
            total = engine_total(block)
            sc = from_engine or computed
            entry = {"status": "ok", "http_status": status, "hits": hits, "scores": sc,
                     "scores_source": "engine" if from_engine else "computed",
                     "computed_scores": computed, "engine_total": total,
                     "block_pl": block_from_scores(sc, threshold),
                     "approximate": bool(not from_engine and total is not None and total != computed["PL4"])}
            if entry["approximate"]:
                mismatched.append("%s (engine %d, computed %d)" % (case["id"], total, computed["PL4"]))
            per_case[case["id"]] = entry
        result.update(status="ran" if not (missing or unsent) else "incomplete", cases=per_case)
        reasons = []
        if unsent:
            reasons.append("requests not sent (connection error or refused by the client) for: %s"
                           % ", ".join(unsent))
        if missing:
            reasons.append("markers not found in the log for: %s" % ", ".join(missing))
        if reasons:
            result["reason"] = "; ".join(reasons)
        if mismatched:
            result["score_mismatch"] = mismatched
        return result
    finally:
        cr.run(dc + ["down", "-t", "2"], crs_dir)


def run_side(crs_dir: Path, label: str, engines: List[str], image_overrides: Dict[str, str], cases: List[Dict],
             threshold: int, startup_timeout: int) -> Dict:
    commit = cr.run(["git", "rev-parse", "HEAD"], crs_dir).stdout.strip() or None
    try:
        compose, images = cr.write_compose(crs_dir, image_overrides)
    except SystemExit as e:  # unknown --image service on this side
        return {"label": label, "commit": commit, "images": {}, "engines": {
            eng: {"engine": eng, "status": "not_started", "reason": str(e.code)} for eng in engines}}
    side: Dict = {"label": label, "commit": commit, "images": {e: images.get(e) for e in engines}, "engines": {}}
    try:
        for engine in engines:
            print("[%s] %s ..." % (label, engine), file=sys.stderr)
            side["engines"][engine] = run_engine(crs_dir, compose, "plmatrix-%s" % label, engine, cases,
                                                 threshold, startup_timeout)
    finally:
        compose.unlink()
    return side


# ---------------------------------------------------------------- comparison and report

def _ids(entry: Optional[Dict]) -> List[str]:
    return [h["id"] for h in (entry or {}).get("hits", [])]


def compare(cases: List[Dict], branch: Dict, base: Optional[Dict], engines: List[str]) -> Dict:
    """Per case: blocking PL per engine on each side, rule changes, and flags."""
    rows: Dict[str, Dict] = {}
    for case in cases:
        cid = case["id"]
        row: Dict = {"group": case["group"], "engines": {}, "flags": []}
        for engine in engines:
            b = branch["engines"].get(engine, {}).get("cases", {}).get(cid)
            a = base["engines"].get(engine, {}).get("cases", {}).get(cid) if base else None
            cell: Dict = {"branch": b.get("block_pl") if b and b.get("status") == "ok" else "n/a",
                          "branch_approx": bool(b and b.get("approximate"))}
            if base is not None:
                cell["base"] = a.get("block_pl") if a and a.get("status") == "ok" else "n/a"
                cell["base_approx"] = bool(a and a.get("approximate"))
                bi, ai = set(_ids(b)), set(_ids(a))
                cell["added"] = sorted(bi - ai)
                cell["removed"] = sorted(ai - bi)
            row["engines"][engine] = cell
        ran = [c for c in row["engines"].values() if c["branch"] != "n/a"]
        if len({str(c["branch"]) for c in ran}) > 1:
            row["flags"].append("engines-differ")
        if base is not None and any(c.get("base") != c["branch"] or c.get("added") or c.get("removed")
                                    for c in row["engines"].values()):
            row["flags"].append("changed")
        got = [c["branch"] for c in ran]
        if "expect_block_at" in case and any(g is None or g > case["expect_block_at"] for g in got):
            row["flags"].append("expect_block_at %d failed" % case["expect_block_at"])
        if "expect_pass_at" in case and any(g is not None and g <= case["expect_pass_at"] for g in got):
            row["flags"].append("expect_pass_at %d failed" % case["expect_pass_at"])
        rows[cid] = row
    return rows


def exit_code(report: Dict) -> int:
    sides = [report["branch"]] + ([report["base"]] if report.get("base") else [])
    if any(e.get("status") != "ran" for s in sides for e in s["engines"].values()):
        return 3
    flags = [f for r in report["comparison"].values() for f in r["flags"]]
    if any(f.startswith("expect_") for f in flags):
        return 1
    if "engines-differ" in flags:
        return 2
    return 0


def _pl(value) -> str:
    if value == "n/a":
        return "n/a"
    return "none" if value is None else "PL%d" % value


SHORT = {"modsec2-apache": "v2", "modsec3-nginx": "v3", "coraza-caddy": "Coraza"}


def _blocks(cells: Dict[str, Dict], key: str) -> str:
    vals = {e: _pl(c.get(key)) for e, c in cells.items()}
    star = {e: "*" if c.get(key + "_approx") else "" for e, c in cells.items()}
    if len(set(vals.values())) == 1:
        return next(iter(vals.values())) + ("*" if any(star.values()) else "")
    return ", ".join("%s %s%s" % (SHORT.get(e, e), v, star[e]) for e, v in vals.items())


def markdown(report: Dict, cases: List[Dict], rules_re: Optional[str]) -> str:
    engines = list(report["branch"]["engines"])
    with_base = report.get("base") is not None
    keep = re.compile(rules_re) if rules_re else None
    lines = ["# Paranoia-level matrix", ""]
    lines.append("CRS %s%s. Threshold %d. Blocks at = lowest PL whose summed anomaly points reach it."
                 % ((report["branch"]["commit"] or "?")[:9],
                    " vs base %s (%s)" % (report["base_ref"], (report["base"]["commit"] or "?")[:9])
                    if with_base else "", report["threshold"]))
    lines.append("")
    lines.append("| Engine | Image | Versions seen | Status |")
    lines.append("|---|---|---|---|")
    for e in engines:
        st = report["branch"]["engines"][e]
        status = st.get("status")
        if with_base:
            status += " / base " + report["base"]["engines"].get(e, {}).get("status", "?")
        lines.append("| %s | `%s` | %s | %s |" % (e, report["branch"]["images"].get(e) or "?",
                                                 "; ".join(st.get("engine_versions") or []) or "-", status))
    lines.append("")
    first = next((e for e in engines if report["branch"]["engines"][e].get("status") in ("ran", "incomplete")), None)
    head = ["Case", "Group"] + (["Base blocks at"] if with_base else []) + ["Blocks at"]
    head += ["PL%d rules" % i for i in range(1, 5)]
    head += (["Rule changes"] if with_base else []) + ["Flags"]
    lines.append("| " + " | ".join(head) + " |")
    lines.append("|" + "---|" * len(head))
    for case in cases:
        row = report["comparison"][case["id"]]
        entry = report["branch"]["engines"].get(first, {}).get("cases", {}).get(case["id"], {}) if first else {}
        per_pl = []
        for lv in range(1, 5):
            ids = [h["id"] for h in entry.get("hits", []) if h["pl"] == lv and (not keep or keep.search(h["id"]))]
            per_pl.append(", ".join(ids) or "-")
        cols = [case["id"], case["group"] or "-"]
        if with_base:
            cols.append(_blocks(row["engines"], "base"))
        cols.append(_blocks(row["engines"], "branch"))
        cols += per_pl
        if with_base:
            cell = row["engines"].get(first, {}) if first else {}
            ch = ["+" + i for i in cell.get("added", []) if not keep or keep.search(i)]
            ch += ["-" + i for i in cell.get("removed", []) if not keep or keep.search(i)]
            cols.append(", ".join(ch) or "-")
        cols.append(", ".join(row["flags"]) or "-")
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cols) + " |")
    lines.append("")
    if first:
        lines.append("Rule columns show %s on the branch%s; a rule sits under its own paranoia-level tag."
                     % (first, ", filtered by --rules %s" % rules_re if rules_re else ""))
    for side in [report["branch"]] + ([report["base"]] if with_base else []):
        for e, st in side["engines"].items():
            if st.get("reason"):
                lines.append("")
                lines.append("**%s %s:** %s" % (side["label"], e, st["reason"].replace("\n", " ")[:600]))
            if st.get("score_mismatch"):
                lines.append("")
                lines.append("**%s %s:** no per-PL scores in the log; the computed total is below the "
                             "engine's 949110 total for %s, so those cells (*) may block at a lower PL"
                             % (side["label"], e, ", ".join(st["score_mismatch"][:20])))
    lines.append("")
    lines.append("Result: **%s**" % report["result"])
    return "\n".join(lines) + "\n"


def main(argv=None):
    try:
        _main(argv)
    except SystemExit as e:
        if isinstance(e.code, str):  # an error message, not an exit code
            print(e.code, file=sys.stderr)
            sys.exit(3)
        raise


def _main(argv=None):
    args = parse_args(argv)
    crs_dir = args.crs_dir.resolve()
    if not (crs_dir / "tests" / "docker-compose.yml").exists():
        print("Error: %s has no tests/docker-compose.yml; is it a CRS checkout?" % crs_dir, file=sys.stderr)
        sys.exit(3)
    if args.rules:
        try:
            re.compile(args.rules)
        except re.error as e:
            print("Error: --rules is not a valid regex: %s" % e, file=sys.stderr)
            sys.exit(3)
    cases = load_cases(args.cases)
    image_overrides: Dict[str, str] = {}
    for item in args.image:
        if "=" not in item:
            print("Error: --image expects SERVICE=IMAGE, got %r" % item, file=sys.stderr)
            sys.exit(3)
        k, v = item.split("=", 1)
        image_overrides[k] = v
    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    report: Dict = {"crs_dir": str(crs_dir), "cases_file": str(args.cases), "base_ref": args.base,
                    "threshold": args.threshold, "rules": args.rules, "image_overrides": image_overrides,
                    "started": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    report["branch"] = run_side(crs_dir, "branch", engines, image_overrides, cases, args.threshold,
                                args.startup_timeout)
    report["base"] = None
    if args.base:
        wt = Path(tempfile.mkdtemp(prefix="crs-base-"))
        wt.rmdir()
        add = cr.run(["git", "worktree", "add", "--detach", str(wt), args.base], crs_dir)
        if add.returncode != 0:
            reason = "git worktree add %s failed: %s" % (args.base, add.stderr.strip())
            print("Error: " + reason, file=sys.stderr)
            report["base"] = {"label": "base", "commit": None, "images": {}, "engines": {
                e: {"engine": e, "status": "not_started", "reason": reason} for e in engines}}
        else:
            try:
                report["base"] = run_side(wt, "base", engines, image_overrides, cases, args.threshold,
                                          args.startup_timeout)
            finally:
                rm = cr.run(["git", "worktree", "remove", "--force", str(wt)], crs_dir)
                if rm.returncode != 0:
                    print("Warning: could not remove worktree %s: %s" % (wt, rm.stderr.strip()), file=sys.stderr)
                cr.run(["git", "worktree", "prune"], crs_dir)
    report["comparison"] = compare(cases, report["branch"], report["base"], engines)
    code = exit_code(report)
    report["result"] = {0: "every expectation held", 1: "an expectation failed",
                        2: "engines disagree on the branch (investigate)", 3: "incomplete"}[code]
    out = args.out or Path("pl-matrix") / report["started"].replace(":", "")
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = markdown(report, cases, args.rules)
    (out / "report.md").write_text(md, encoding="utf-8")
    if args.output == "json":
        print(json.dumps(report, indent=2))
    else:
        print(md)
        print("Reports: %s" % out)
    sys.exit(code)


if __name__ == "__main__":
    main()
