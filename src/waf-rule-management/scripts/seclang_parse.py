#!/usr/bin/env python3
"""
Small SecLang reader shared by validate_rule.py and lint_crs_rule.py.

It turns a .conf file into logical directives the way ModSecurity and Coraza
read them: a backslash at the end of a line joins the next line, quoted
arguments may contain escaped quotes, and a rule with the `chain` action owns
the SecRule that follows it. Line numbers always point at the physical line
where a directive starts, so reports match what an editor shows.

This is not a full parser. For a parse that matches CRS CI use
secrules-parser (secrules-parsing on PyPI) or crs_contrib_check.py.

Run directly to print the directives of a file as JSON.
"""
import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

RULE_DIRECTIVES = ("SecRule", "SecAction")


@dataclass
class Directive:
    line: int                      # physical line where the directive starts
    end_line: int                  # physical line where it ends
    name: str
    args: List[str]
    text: str                      # joined logical line, continuations removed
    error: Optional[str] = None    # tokenizer problem, e.g. unterminated quote


@dataclass
class Rule:
    directive: Directive
    variables: str = ""
    operator: str = ""
    actions: List[Tuple[str, str]] = field(default_factory=list)
    chain_head: Optional["Rule"] = None   # set when this rule is a chain link

    @property
    def line(self) -> int:
        return self.directive.line

    @property
    def is_chain_link(self) -> bool:
        return self.chain_head is not None

    def action_names(self) -> List[str]:
        return [n for n, _ in self.actions]

    def action_value(self, name: str) -> Optional[str]:
        for n, v in self.actions:
            if n == name:
                return v
        return None


def logical_lines(text: str) -> Iterator[Tuple[int, int, str]]:
    """Yield (start_line, end_line, joined_text) for each non-comment directive.

    A trailing backslash joins the next physical line; the backslash and the
    newline are removed and the next line is kept as written. Blank and
    comment lines outside a continuation are skipped.
    """
    buf: List[str] = []
    start = 0
    lines = text.split("\n")
    for num, raw in enumerate(lines, 1):
        line = raw.rstrip("\r")
        if not buf:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            start = num
        # The backslash must be the last character: ModSecurity v2 and v3
        # treat "\ " (backslash then whitespace) as text, not a continuation.
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, num, "".join(buf).strip()
        buf = []
    if buf:
        yield start, len(lines), "".join(buf).strip()


def continued_comments(text: str) -> List[int]:
    """Line numbers of comment lines that end in a backslash.

    ModSecurity v2 (Apache's config reader) continues the comment onto the
    next line, so the next directive is commented out; libmodsecurity v3 does
    not. logical_lines() follows v3; callers can warn about the difference.

    Only comments followed by a line that is not itself a comment count:
    a commented-out multi-line example (every line starting with #) reads the
    same in both engines.
    """
    out: List[int] = []
    lines = [raw.rstrip("\r") for raw in text.split("\n")]
    for num, line in enumerate(lines, 1):
        if line.strip().startswith("#") and line.endswith("\\"):
            nxt = lines[num] if num < len(lines) else ""
            if nxt.strip() and not nxt.strip().startswith("#"):
                out.append(num)
    return out


def tokenize(text: str) -> Tuple[List[str], Optional[str]]:
    """Split a directive into arguments.

    Arguments are separated by whitespace outside quotes. A quoted argument
    may use either quote character; inside it a backslash before the same
    quote keeps the quote, and any other backslash is kept as written, so
    regex escapes such as \\d survive. Returns (tokens, error).

    An unterminated quote runs to the end of the directive, as Apache,
    ModSecurity and secrules-parser read it; the token is kept and error says so.
    """
    tokens: List[str] = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            i += 1
            out: List[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == quote:
                        out.append(nxt)
                    else:
                        out.append(c + nxt)
                    i += 2
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                out.append(c)
                i += 1
            tokens.append("".join(out))
            if not closed:
                return tokens, "unterminated %s quote" % quote
        else:
            start = i
            while i < n and not text[i].isspace():
                i += 1
            tokens.append(text[start:i])
    return tokens, None


def split_actions(actions: str) -> List[Tuple[str, str]]:
    """Split an action list on commas outside single quotes.

    Returns (name, value) pairs; value has its single quotes removed.
    """
    parts: List[str] = []
    buf: List[str] = []
    in_quote = False
    i = 0
    while i < len(actions):
        c = actions[i]
        if c == "\\" and i + 1 < len(actions):
            buf.append(actions[i:i + 2])
            i += 2
            continue
        if c == "'":
            in_quote = not in_quote
        if c == "," and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf))

    result: List[Tuple[str, str]] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            name, value = part.split(":", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
                value = value[1:-1]
            result.append((name.strip().lower(), value))
        else:
            result.append((part.lower(), ""))
    return result


def directives(text: str) -> Iterator[Directive]:
    for start, end, joined in logical_lines(text):
        tokens, error = tokenize(joined)
        name = tokens[0] if tokens else ""
        yield Directive(start, end, name, tokens[1:], joined, error)


def rules(text: str) -> Iterator[Rule]:
    """Yield SecRule/SecAction directives with chain links resolved."""
    head: Optional[Rule] = None
    pending_chain = False
    for d in directives(text):
        if d.name not in RULE_DIRECTIVES:
            continue
        rule = Rule(directive=d)
        if d.name == "SecRule":
            if len(d.args) >= 1:
                rule.variables = d.args[0]
            if len(d.args) >= 2:
                rule.operator = d.args[1]
            if len(d.args) >= 3:
                rule.actions = split_actions(d.args[2])
        elif d.args:
            rule.actions = split_actions(d.args[0])
        if pending_chain and d.name == "SecRule" and head is not None:
            rule.chain_head = head
        else:
            head = rule
        pending_chain = "chain" in rule.action_names()
        yield rule


def dangling_chain(text: str) -> Optional[Rule]:
    """Return the last rule if it asks for a chain that never comes."""
    last: Optional[Rule] = None
    for rule in rules(text):
        last = rule
    if last is not None and "chain" in last.action_names():
        return last
    return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Print the SecLang directives of a .conf file as JSON (logical lines, "
                    "physical start lines, chain links)."
    )
    parser.add_argument("file", type=Path, help=".conf rule file")
    args = parser.parse_args()
    text = args.file.read_text(encoding="utf-8", errors="replace")
    out = []
    for r in rules(text):
        out.append({
            "line": r.line,
            "directive": r.directive.name,
            "id": r.action_value("id"),
            "chain_link": r.is_chain_link,
            "chain_head_line": r.chain_head.line if r.chain_head else None,
            "error": r.directive.error,
        })
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
