#!/usr/bin/env python3
"""Probe custom SecLang rules on real engines: load them, replay requests, report what fired.

One tool, one JSON shape, for any caller that has to show a rule works (the CVE-to-rule
pipeline, a hand-written virtual patch, a CRS exclusion):

- coraza: OWASP Coraza through the Go harness in scripts/coraza-harness. The rules are
  loaded alone (no CRS), each request is replayed, and evaluation is timed with and
  without the rules (median of 7 interleaved rounds).
- modsecurity_v3 / modsecurity_v2: the official OWASP CRS images (nginx + libmodsecurity v3,
  Apache + ModSecurity v2). The rules go in the REQUEST-900 slot, so they load after
  crs-setup and before CRS, at the paranoia level asked for. Each request is sent over a
  raw socket, and the JSON audit log says which rules fired (ours, and every CRS rule).

Usage:
  waf_probe.py --rules rules.conf --requests requests.json [--engines coraza,modsecurity_v3,modsecurity_v2]
               [--rule-ids 100100,100101] [--paranoia 1] [--iterations 3000]
               [--image modsecurity_v3=IMAGE] [--cache DIR] [-o json|text]

requests.json is a list of {"name", "method", "uri", "headers": {}, "body", "expect"}; names
must be unique. "expect" is "match" or "no-match" for the rules under test (optional). --rule-ids splits the ModSecurity results into the rules under test and the rest
(default: every id in the rules file).

"Matched" means the engine reported the rule: for ModSecurity a logged audit message, for
Coraza any rule the transaction matched (nolog rules included). Give "expect" only for rules
that log, and leave setup rules (SecAction, nolog) out of --rule-ids. A Host header from the
caller is not sent: every engine gets Host: localhost.

Default images are the CRS 4.32.0 release builds, pinned by digest (as in assets/docker);
pass --image to test another build, such as the latest tag.

Exit codes: 0 every engine ran and every expectation held; 1 the rules failed to load on an
engine, or a request did not match as expected; 3 an engine could not run (Go or Docker
missing, bad input). Library use: import waf_probe and call
coraza(), modsec(), crs_container() or probe().
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
HARNESS_SRC = HERE / "coraza-harness"
MARKER = "X-WAF-Probe"
ENGINES = ("coraza", "modsecurity_v3", "modsecurity_v2")
# The CRS 4.32.0 release images (22 Dec 2026), as in assets/docker: rules load next to the CRS the
# image ships. Not CRS CI's digests: those ship CRS 3.3.x, because CI mounts its own rules.
DEFAULT_IMAGES = {
    "modsecurity_v3": "owasp/modsecurity-crs:nginx@sha256:"
                      "c24784ea3b4f440b885892b57ed9754775d6094538f32af20e61323ae208e1ab",
    "modsecurity_v2": "owasp/modsecurity-crs:apache@sha256:"
                      "99e897a125017937227ff8ecbae4310aa63638a5e2bad36aab060cbb1edb2230",
}


# ---------------------------------------------------------------- requests

def as_request(r: Any) -> Dict[str, Any]:
    """A request as a dict: name, method, uri, headers, body. Takes a dict or an object with as_dict()."""
    d = r.as_dict() if hasattr(r, "as_dict") else dict(r)
    out = {"name": str(d["name"]), "method": str(d.get("method") or "GET"), "uri": str(d.get("uri") or "/"),
           "headers": {str(k): str(v) for k, v in (d.get("headers") or {}).items() if str(k).lower() != "host"},
           "body": str(d.get("body") or "")}
    if d.get("expect") is not None:
        if d["expect"] not in ("match", "no-match"):
            raise ValueError("request %r: expect must be match or no-match" % out["name"])
        out["expect"] = d["expect"]
    return out


def wire_headers(req: Dict[str, Any]) -> Dict[str, str]:
    """Headers as sent, the same for every engine (Host is added by each engine's sender)."""
    hdrs = dict(req["headers"])
    if req["body"]:
        if not any(k.lower() == "content-type" for k in hdrs):
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        if not any(k.lower() == "content-length" for k in hdrs):
            hdrs["Content-Length"] = str(len(req["body"].encode()))
    return hdrs


def raw_request(req: Dict[str, Any], marker: bool = True) -> bytes:
    head = "%s %s HTTP/1.1\r\nConnection: close\r\nHost: localhost\r\n" % (req["method"], req["uri"])
    if marker:
        head += "%s: %s\r\n" % (MARKER, req["name"])
    head += "".join("%s: %s\r\n" % (k, v) for k, v in wire_headers(req).items()) + "\r\n"
    return head.encode() + req["body"].encode()


def send(port: int, req: Any, timeout: int = 10) -> int:
    """Send one request over a raw socket; returns the HTTP status (0 when none came back)."""
    r = as_request(req)
    data = b""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(raw_request(r))
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > 200_000:
                    break
        except (ConnectionResetError, socket.timeout):  # e.g. a rule that drops the connection
            pass
    try:
        return int(data.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


# ---------------------------------------------------------------- Coraza

def _harness_hash() -> str:
    h = hashlib.sha256()
    for name in ("main.go", "go.mod", "go.sum"):
        h.update((HARNESS_SRC / name).read_bytes())
    return h.hexdigest()[:12]


_BUILD_LOCK = threading.Lock()
LAST_BUILD_ERROR = ""


def coraza_binary(cache: Optional[Path] = None) -> Optional[Path]:
    """Build the harness once per source version; None when Go or the source is missing, or the
    build failed (then LAST_BUILD_ERROR holds why). Safe to call from several threads."""
    global LAST_BUILD_ERROR
    if not (HARNESS_SRC / "main.go").exists():
        return None
    cache = cache or Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "crs-agent-skill"
    exe = cache / "bin" / ("coraza-harness-" + _harness_hash())
    with _BUILD_LOCK:
        if exe.exists():
            return exe
        go = shutil.which("go")
        if not go:
            return None
        exe.parent.mkdir(parents=True, exist_ok=True)
        tmp = exe.with_name("%s.%d.%s.tmp" % (exe.name, os.getpid(), uuid.uuid4().hex[:6]))
        try:
            out = subprocess.run([go, "build", "-o", str(tmp), "."], cwd=str(HARNESS_SRC), capture_output=True,
                                 text=True, timeout=900)
        except subprocess.TimeoutExpired:
            LAST_BUILD_ERROR = "go build timed out"
            return None
        if out.returncode != 0 or not tmp.exists():
            LAST_BUILD_ERROR = (out.stderr or out.stdout).strip()[-300:]
            return None
        os.replace(str(tmp), str(exe))  # atomic, so another process never runs a half-written file
        return exe


def coraza(rules: str, requests: List[Any], cache: Optional[Path] = None, iterations: int = 3000) -> Dict[str, Any]:
    """Load the rules in Coraza (alone), replay the requests, time them. Missing tools give status skipped."""
    exe = coraza_binary(cache)
    if not exe:
        if shutil.which("go") and (HARNESS_SRC / "main.go").exists():
            return {"status": "error: go build of the Coraza harness failed: %s" % LAST_BUILD_ERROR}
        return {"status": "skipped: go toolchain or harness source not available"}
    reqs = []
    for r in requests:
        d = as_request(r)
        reqs.append({"name": d["name"], "method": d["method"], "uri": d["uri"], "headers": wire_headers(d),
                     "body": d["body"]})
    payload = json.dumps({"rules": rules, "requests": reqs, "iterations": iterations})
    try:
        out = subprocess.run([str(exe)], input=payload, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return {"status": "error: coraza harness timed out"}
    except OSError as exc:
        return {"status": "error: cannot run the Coraza harness: %s" % exc}
    if out.returncode != 0:
        return {"status": "error: %s" % out.stderr.strip()[:300]}
    res = json.loads(out.stdout)
    res.setdefault("status", "error: rules failed to load" if res.get("load_error") else "ok")
    return res


# ---------------------------------------------------------------- ModSecurity in the CRS images

def docker_available() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def _mapped_port(name: str) -> int:
    out = subprocess.run(["docker", "port", name, "8080/tcp"], capture_output=True, text=True)
    m = re.search(r"127\.0\.0\.1:(\d+)", out.stdout)
    return int(m.group(1)) if m else 0


@contextmanager
def crs_container(rules: str, image: str, paranoia: int = 1) -> Iterator[Tuple[str, int]]:
    """Run the official CRS image with ``rules`` in the REQUEST-900 slot (after crs-setup, before CRS;
    the image's before-crs folder is not included by its setup). Yields (container name, port);
    raises RuntimeError when the engine does not start (rules that fail to load do this)."""
    with tempfile.TemporaryDirectory() as d:
        conf = Path(d) / "waf-probe.conf"
        conf.write_text(rules + "\n")
        os.chmod(d, 0o755)
        os.chmod(conf, 0o644)
        name = "waf-probe-%d-%s" % (os.getpid(), uuid.uuid4().hex[:10])
        cmd = (
            ["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::8080",
             "-e", "BACKEND=http://127.0.0.1:9", "-e", "MODSEC_AUDIT_LOG=/dev/stdout",
             "-e", "MODSEC_AUDIT_LOG_FORMAT=JSON", "-e", "MODSEC_AUDIT_LOG_RELEVANT_STATUS=.",
             # No backend runs, so every request that passes gets a 502/503. At PL2+ CRS 950100 scores that
             # 5xx as an outbound anomaly and blocks after the headers are sent, breaking the connection.
             # These checks are about inbound detection, so the outbound threshold is moved out of the way.
             "-e", "ANOMALY_OUTBOUND=10000",
             "-e", "BLOCKING_PARANOIA=%d" % paranoia, "-e", "DETECTION_PARANOIA=%d" % paranoia,
             "-e", "PARANOIA=%d" % paranoia,
             "-v", "%s:/etc/modsecurity.d/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf:ro" % conf,
             image]
        )
        try:
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            raise RuntimeError("docker run timed out (image pull?)")
        if run.returncode != 0:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            raise RuntimeError(run.stderr.strip()[:300])
        try:
            port = _mapped_port(name)
            ready = False
            for _ in range(60):
                time.sleep(1)
                state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                                       capture_output=True, text=True)
                if state.stdout.strip() != "true":
                    break
                try:  # docker-proxy accepts before the engine listens, so wait for a real HTTP answer
                    if send(port, {"name": "readiness-probe"}) > 0:
                        ready = True
                        break
                except OSError:
                    continue
            if not ready:
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                logs = (logs.stdout + logs.stderr)[-600:]
                raise RuntimeError("engine did not start (rules failed to load?): %s" % logs.strip())
            yield name, port
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def fired_ids(log: str, rule_ids: List[int]) -> Dict[str, Dict[str, List[int]]]:
    """Request name -> {"ours": ids in rule_ids, "other": every other id}, from JSON audit lines
    (libmodsecurity v3 and ModSecurity v2 write different JSON shapes)."""
    out: Dict[str, Dict[str, List[int]]] = {}
    for line in log.splitlines():
        line = line.strip()
        if not line.startswith("{") or MARKER not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        tx = ev.get("transaction", {})
        req = tx.get("request") or ev.get("request") or {}
        name = (req.get("headers") or {}).get(MARKER)
        if not name:
            continue
        ids: List[int] = []
        for m in tx.get("messages", []):  # v3
            rid = (m.get("details") or {}).get("ruleId")
            if rid and str(rid).isdigit():
                ids.append(int(rid))
        for m in (ev.get("audit_data") or {}).get("messages", []):  # v2
            k = m.find('[id "')
            if k >= 0:
                rid = m[k + 5:].split('"')[0]
                if rid.isdigit():
                    ids.append(int(rid))
        entry = out.setdefault(name, {"ours": [], "other": []})
        for rid in ids:
            bucket = "ours" if rid in rule_ids else "other"
            if rid not in entry[bucket]:
                entry[bucket].append(rid)
    return out


def engine_version(log: str) -> str:
    for line in log.splitlines():
        if '"producer"' in line:
            try:
                p = json.loads(line)["transaction"]["producer"]
                return ("%s / %s / %s" % (p.get("modsecurity"), p.get("connector"),
                                          ",".join(p.get("components", [])))).replace('"', "")
            except (ValueError, KeyError, TypeError):
                pass
    for token in ("ModSecurity for Apache", "ModSecurity-nginx"):
        k = log.find(token)
        if k >= 0:
            return log[k:k + 80].split("\n")[0]
    return "unknown"


def modsec(rules: str, requests: List[Any], rule_ids: List[int], image: str, paranoia: int = 1) -> Dict[str, Any]:
    """Load the rules next to CRS in the official image, replay the requests, read the JSON audit log."""
    if not docker_available():
        return {"status": "skipped: docker not available"}
    reqs = [as_request(r) for r in requests]
    names = [r["name"] for r in reqs]
    if len(set(names)) != len(names) or "readiness-probe" in names:
        return {"status": "error: request names must be unique and not readiness-probe", "image": image}
    try:
        with crs_container(rules, image, paranoia) as (name, port):
            results = [{"name": r["name"], "status": send(port, r)} for r in reqs]
            fired: Dict[str, Dict[str, List[int]]] = {}
            text = ""
            deadline = time.time() + 15
            while True:  # every request is audit-logged (RELEVANT_STATUS=.); wait until all are in
                time.sleep(1)
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                text = "\n".join([logs.stdout, logs.stderr])
                fired = fired_ids(text, rule_ids)
                if all(n in fired for n in names) or time.time() > deadline:
                    break
            for res in results:
                got = fired.get(res["name"], {"ours": [], "other": []})
                res["matched_ids"], res["other_rules_fired"] = got["ours"], sorted(got["other"])
                res["logged"] = res["name"] in fired
            out = {"status": "ok", "image": image, "paranoia": paranoia, "engine": engine_version(text),
                   "results": results}
            missing = [r["name"] for r in results if not r["logged"]]
            if missing:  # no entry means we cannot tell what fired, never that nothing did
                out["status"] = "error: no audit-log entry for %s" % ", ".join(missing)
            return out
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error: %s" % exc, "image": image}


# ---------------------------------------------------------------- all engines

def rule_ids_in(rules: str) -> List[int]:
    return sorted({int(x) for x in re.findall(r"\bid:\s*'?(\d+)", rules)})


def probe(rules: str, requests: List[Any], engines=ENGINES, images: Optional[Dict[str, str]] = None,
          rule_ids: Optional[List[int]] = None, paranoia: int = 1, iterations: int = 3000,
          cache: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    images = dict(DEFAULT_IMAGES, **(images or {}))
    ids = rule_ids if rule_ids is not None else rule_ids_in(rules)
    reqs = [as_request(r) for r in requests]
    requests = reqs
    out: Dict[str, Dict[str, Any]] = {}
    for engine in engines:
        if engine == "coraza":
            out[engine] = coraza(rules, requests, cache, iterations)
        elif engine in DEFAULT_IMAGES:
            out[engine] = modsec(rules, requests, ids, images[engine], paranoia)
        else:
            out[engine] = {"status": "error: unknown engine %r (use %s)" % (engine, ", ".join(ENGINES))}
    expect = {r["name"]: r["expect"] for r in reqs if "expect" in r}
    for res in out.values():
        for q in res.get("results", []):
            if q["name"] in expect:
                hit = bool(set(q.get("matched_ids", [])) & set(ids))
                q["expected"] = expect[q["name"]]
                q["as_expected"] = hit == (expect[q["name"]] == "match")
    return out


def exit_code(results: Dict[str, Dict[str, Any]]) -> int:
    """1 when the rules did not load on some engine, 3 when an engine could not run, else 0."""
    if any(r.get("load_error") or str(r.get("status", "")).startswith("error: engine did not start")
           for r in results.values()):
        return 1
    if any(q.get("as_expected") is False for r in results.values() for q in r.get("results", [])):
        return 1
    if any(r.get("status") != "ok" for r in results.values()):
        return 3
    return 0


def text_report(results: Dict[str, Dict[str, Any]]) -> str:
    lines = []
    for engine, r in results.items():
        head = "%s: %s" % (engine, r.get("status"))
        if r.get("engine") or r.get("coraza_version"):
            head += " (%s)" % (r.get("engine") or "Coraza " + str(r.get("coraza_version")))
        if r.get("load_error"):
            head += " - " + r["load_error"][:200]
        lines.append(head)
        for q in r.get("results", []):
            extra = ""
            if q.get("other_rules_fired"):
                extra = " other: %s" % ", ".join(str(i) for i in q["other_rules_fired"])
            if "as_expected" in q:
                extra += "  (expected %s: %s)" % (q["expected"], "ok" if q["as_expected"] else "MISMATCH")
            lines.append("  %-30s status %-4s ours: %s%s" % (q["name"], q.get("status"),
                                                           ", ".join(str(i) for i in q.get("matched_ids", [])) or "-",
                                                           extra))
        if r.get("with_rules_ns_per_request"):
            lines.append("  added cost: %.0f ns per request (median of %s rounds)"
                         % (r["with_rules_ns_per_request"] - r["baseline_ns_per_request"], r.get("rounds")))
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--rules", type=Path, required=True, help="SecLang rules file")
    p.add_argument("--requests", type=Path, required=True, help="JSON list of requests")
    p.add_argument("--engines", default=",".join(ENGINES))
    p.add_argument("--rule-ids", help="comma-separated ids under test (default: every id in the rules file)")
    p.add_argument("--paranoia", type=int, default=1, choices=[1, 2, 3, 4])
    p.add_argument("--iterations", type=int, default=3000, help="Coraza timing iterations per round")
    p.add_argument("--image", action="append", default=[], metavar="ENGINE=IMAGE")
    p.add_argument("--cache", type=Path, help="where the Coraza harness binary is built")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    args = p.parse_args(argv)
    try:
        rules = args.rules.read_text(encoding="utf-8")
        requests = json.loads(args.requests.read_text(encoding="utf-8"))
        if not isinstance(requests, list):
            raise ValueError("requests file must hold a JSON list")
        reqs = [as_request(r) for r in requests]
        names = [r["name"] for r in reqs]
        if len(set(names)) != len(names):
            raise ValueError("request names must be unique")
        images = {}
        for item in args.image:
            k, sep, v = item.partition("=")
            if not sep or k not in DEFAULT_IMAGES:
                raise ValueError("--image expects modsecurity_v3=IMAGE or modsecurity_v2=IMAGE, got %r" % item)
            images[k] = v
        ids = [int(x) for x in args.rule_ids.split(",")] if args.rule_ids else None
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("Error: %s" % e, file=sys.stderr)
        sys.exit(3)
    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    try:
        results = probe(rules, reqs, engines, images, ids, args.paranoia, args.iterations, args.cache)
    except Exception as e:  # an engine broke in a way we did not foresee: incomplete, not a rule failure
        print("Error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        sys.exit(3)
    print(json.dumps(results, indent=2) if args.output == "json" else text_report(results))
    sys.exit(exit_code(results))


if __name__ == "__main__":
    main()
